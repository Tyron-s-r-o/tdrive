// SPDX-License-Identifier: AGPL-3.0-or-later
//! `tdrive-server shares …`: takedown and its undo, inspection, reports and
//! account blocks. Runs against the database while the server may be running; a running server
//! notices a takedown or block at its next re-check (every `shares.recheck_secs` and
//! `recheck_bytes`) and at every new request.
//!
//! `<share id>` is accepted as in the link (22 base64url) or as 32 hex digits. Nothing here needs
//! or reveals a key: `show` prints neither the record nor the access hash.

use std::fmt::Write as _;

use anyhow::{Context, bail, ensure};
use sqlx::SqlitePool;

use super::{ShareRow, TAKEDOWN_REASONS, share_id_text};
use crate::clock::{Clock, SystemClock};

/// One `shares` subcommand.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// `disable <id> --reason <code>`.
    Disable {
        /// Share id (link form or hex).
        id: String,
        /// Takedown reason code.
        reason: String,
    },
    /// `enable <id>`.
    Enable {
        /// Share id.
        id: String,
    },
    /// `show <id>`.
    Show {
        /// Share id.
        id: String,
    },
    /// `reports [--since <days>] [--share <id>]`.
    Reports {
        /// Only reports of the last this many days.
        since_days: Option<i64>,
        /// Only reports about this share.
        share: Option<String>,
    },
    /// `block-account <account id> --reason <code>`.
    BlockAccount {
        /// Account id (UUID).
        account: String,
        /// Reason code.
        reason: String,
    },
    /// `unblock-account <account id>`.
    UnblockAccount {
        /// Account id (UUID).
        account: String,
    },
}

/// Parses the arguments after `shares`.
///
/// # Errors
///
/// A usage message.
pub fn parse(args: &mut impl Iterator<Item = String>) -> Result<Command, String> {
    let sub = args.next().ok_or("shares needs a subcommand")?;
    let mut positional = Vec::new();
    let mut reason = None;
    let mut since = None;
    let mut share = None;
    let mut rest: Vec<String> = args.collect();
    rest.reverse();
    while let Some(a) = rest.pop() {
        match a.as_str() {
            "--reason" => reason = Some(rest.pop().ok_or("--reason needs a code")?),
            "--since" => {
                since = Some(
                    rest.pop()
                        .and_then(|d| d.parse::<i64>().ok())
                        .filter(|d| *d > 0)
                        .ok_or("--since needs a number of days")?,
                );
            }
            "--share" => share = Some(rest.pop().ok_or("--share needs a share id")?),
            // A share id in link form may itself start with a dash.
            other if other.starts_with('-') && super::parse_share_id(other).is_none() => {
                return Err(format!("unexpected option {other}"));
            }
            other => positional.push(other.to_owned()),
        }
    }
    let one = |what: &str| -> Result<String, String> {
        match positional.as_slice() {
            [x] => Ok(x.clone()),
            _ => Err(format!("shares {sub} needs exactly one {what}")),
        }
    };
    let code = |r: Option<String>| -> Result<String, String> {
        let r = r.ok_or_else(|| {
            format!("--reason is required: one of {}", TAKEDOWN_REASONS.join(", "))
        })?;
        if TAKEDOWN_REASONS.contains(&r.as_str()) {
            Ok(r)
        } else {
            Err(format!("unknown reason {r:?}: one of {}", TAKEDOWN_REASONS.join(", ")))
        }
    };
    Ok(match sub.as_str() {
        "disable" => Command::Disable { id: one("share id")?, reason: code(reason)? },
        "enable" => Command::Enable { id: one("share id")? },
        "show" => Command::Show { id: one("share id")? },
        "reports" => {
            if !positional.is_empty() {
                return Err("shares reports takes no positional argument".into());
            }
            Command::Reports { since_days: since, share }
        }
        "block-account" => {
            Command::BlockAccount { account: one("account id")?, reason: code(reason)? }
        }
        "unblock-account" => Command::UnblockAccount { account: one("account id")? },
        other => return Err(format!("unknown shares subcommand {other:?}")),
    })
}

/// A share id in the link form or as 32 hex digits.
fn parse_id(text: &str) -> anyhow::Result<[u8; 16]> {
    if let Some(id) = super::parse_share_id(text) {
        return Ok(id);
    }
    if text.len() == 32 && text.bytes().all(|b| b.is_ascii_hexdigit()) {
        let mut id = [0u8; 16];
        for (i, pair) in text.as_bytes().chunks(2).enumerate() {
            id[i] = u8::from_str_radix(std::str::from_utf8(pair)?, 16)?;
        }
        return Ok(id);
    }
    bail!("not a share id (22 base64url characters or 32 hex digits)")
}

fn when(t: i64) -> String {
    format!("{t} (unix)")
}

/// Runs a command; returns what to print.
///
/// # Errors
///
/// Unknown share or account, a share in a state that does not allow the change, database errors.
#[allow(clippy::too_many_lines)] // one subcommand after another
pub async fn run(pool: &SqlitePool, command: Command) -> anyhow::Result<String> {
    let now = SystemClock.now();
    match command {
        Command::Disable { id, reason } => {
            let id = parse_id(&id)?;
            let n = sqlx::query(
                "UPDATE shares SET taken_down_at = ?, takedown_reason = ? WHERE id = ? AND taken_down_at IS NULL",
            )
            .bind(now)
            .bind(&reason)
            .bind(&id[..])
            .execute(pool)
            .await?
            .rows_affected();
            if n == 0 {
                let row = ShareRow::load(pool, &id).await?.context("no share with that id")?;
                bail!(
                    "share {} is already taken down ({})",
                    share_id_text(&row.id),
                    row.takedown_reason.unwrap_or_default()
                );
            }
            Ok(format!(
                "share {} taken down ({reason}); public requests answer 451 and open streams stop at the next re-check",
                share_id_text(&id)
            ))
        }
        Command::Enable { id } => {
            let id = parse_id(&id)?;
            let row = ShareRow::load(pool, &id).await?.context("no share with that id")?;
            ensure!(row.taken_down_at.is_some(), "share {} is not taken down", share_id_text(&id));
            ensure!(
                row.revoked_at.is_none(),
                "share {} was revoked by its owner",
                share_id_text(&id)
            );
            ensure!(row.expires_at > now, "share {} has expired", share_id_text(&id));
            sqlx::query(
                "UPDATE shares SET taken_down_at = NULL, takedown_reason = NULL WHERE id = ?",
            )
            .bind(&id[..])
            .execute(pool)
            .await?;
            Ok(format!("share {} is served again", share_id_text(&id)))
        }
        Command::Show { id } => {
            let id = parse_id(&id)?;
            let row = ShareRow::load(pool, &id).await?;
            let Some(row) = row else {
                let tomb: Option<i64> =
                    sqlx::query_scalar("SELECT 1 FROM share_tombstones WHERE id = ?")
                        .bind(&id[..])
                        .fetch_optional(pool)
                        .await?;
                bail!(if tomb.is_some() {
                    "share ended and was removed from the database (tombstone: the id cannot be reused)"
                } else {
                    "no share with that id"
                });
            };
            let reports: i64 =
                sqlx::query_scalar("SELECT count(*) FROM share_reports WHERE share_id = ?")
                    .bind(&id[..])
                    .fetch_one(pool)
                    .await?;
            let st = row.state(now);
            let mut out = String::new();
            let _ = writeln!(out, "share      {}", share_id_text(&row.id));
            let _ = writeln!(out, "hex        {}", crate::crypto::hex(&row.id));
            let _ = writeln!(out, "state      {}", st.as_str());
            if let super::ShareState::Removed(reason) = &st {
                let _ = writeln!(out, "reason     {reason}");
            }
            let _ = writeln!(out, "kind       {}", row.kind.as_str());
            let _ = writeln!(out, "created    {}", when(row.created_at));
            let _ = writeln!(out, "expires    {}", when(row.expires_at));
            if let Some(r) = row.revoked_at {
                let _ = writeln!(out, "revoked    {}", when(r));
            }
            if let Some(t) = row.taken_down_at {
                let _ = writeln!(out, "taken down {}", when(t));
            }
            let _ = writeln!(out, "account    {}", crate::crypto::uuid_string(&row.account_id));
            let _ = write!(out, "reports    {reports}");
            Ok(out)
        }
        Command::Reports { since_days, share } => {
            let share = share.as_deref().map(parse_id).transpose()?;
            let since = since_days.map_or(0, |d| now - d * 86_400);
            #[allow(clippy::type_complexity)]
            let rows: Vec<(i64, Vec<u8>, i64, String, Option<String>, Option<String>, i64)> = sqlx::query_as(
                "SELECT id, share_id, created_at, category, text, contact, token_valid FROM share_reports \
                 WHERE created_at >= ?1 AND (?2 IS NULL OR share_id = ?2) ORDER BY created_at DESC, id DESC LIMIT 1000",
            )
            .bind(since)
            .bind(share.as_ref().map(|s| &s[..]))
            .fetch_all(pool)
            .await?;
            if rows.is_empty() {
                return Ok("no reports".to_owned());
            }
            let mut out = String::new();
            for (rid, sid, at, category, text, contact, valid) in rows {
                let sid: [u8; 16] = sid.as_slice().try_into().unwrap_or([0; 16]);
                let _ = writeln!(
                    out,
                    "#{rid}  {}  share {}  {category}  token {}",
                    when(at),
                    share_id_text(&sid),
                    if valid == 1 { "valid" } else { "none" }
                );
                if let Some(t) = text {
                    for line in t.lines() {
                        let _ = writeln!(out, "    {line}");
                    }
                }
                if let Some(c) = contact {
                    let _ = writeln!(out, "    contact: {c}");
                }
            }
            Ok(out.trim_end().to_owned())
        }
        Command::BlockAccount { account, reason } => {
            let id = crate::crypto::parse_uuid(&account).context("not an account id (UUID)")?;
            let exists: Option<i64> = sqlx::query_scalar("SELECT 1 FROM accounts WHERE id = ?")
                .bind(&id[..])
                .fetch_optional(pool)
                .await?;
            ensure!(exists.is_some(), "no account with that id");
            sqlx::query(
                "INSERT INTO share_account_blocks (account_id, created_at, reason) VALUES (?, ?, ?) \
                 ON CONFLICT (account_id) DO UPDATE SET reason = excluded.reason",
            )
            .bind(&id[..])
            .bind(now)
            .bind(&reason)
            .execute(pool)
            .await?;
            Ok(format!(
                "account {account} blocked from sharing ({reason}); its live links answer 451"
            ))
        }
        Command::UnblockAccount { account } => {
            let id = crate::crypto::parse_uuid(&account).context("not an account id (UUID)")?;
            let n = sqlx::query("DELETE FROM share_account_blocks WHERE account_id = ?")
                .bind(&id[..])
                .execute(pool)
                .await?
                .rows_affected();
            ensure!(n == 1, "account {account} is not blocked");
            Ok(format!("account {account} may share again"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(s: &str) -> impl Iterator<Item = String> {
        s.split_whitespace().map(str::to_owned).collect::<Vec<_>>().into_iter()
    }

    #[test]
    fn parses_the_subcommands() {
        assert_eq!(
            parse(&mut args("disable PlwpqHamaT3csS6VKi80Vw --reason copyright")).unwrap(),
            Command::Disable { id: "PlwpqHamaT3csS6VKi80Vw".into(), reason: "copyright".into() }
        );
        assert_eq!(
            parse(&mut args("disable -XhYfxq9RWROsVk8gIJ7Bg --reason abuse")).unwrap(),
            Command::Disable { id: "-XhYfxq9RWROsVk8gIJ7Bg".into(), reason: "abuse".into() },
            "one share id in 64 starts with a dash"
        );
        assert!(parse(&mut args("disable --force --reason abuse")).is_err(), "unknown option");
        assert!(parse(&mut args("disable x")).is_err(), "reason required");
        assert!(parse(&mut args("disable x --reason nope")).is_err(), "unknown code");
        assert_eq!(parse(&mut args("enable x")).unwrap(), Command::Enable { id: "x".into() });
        assert_eq!(
            parse(&mut args("reports --since 7 --share x")).unwrap(),
            Command::Reports { since_days: Some(7), share: Some("x".into()) }
        );
        assert!(parse(&mut args("reports --since 0")).is_err());
        assert_eq!(
            parse(&mut args("block-account 3f1c6a52-6f0e-4c8e-9a51-0b8e4f1d2c3a --reason abuse"))
                .unwrap(),
            Command::BlockAccount {
                account: "3f1c6a52-6f0e-4c8e-9a51-0b8e4f1d2c3a".into(),
                reason: "abuse".into()
            }
        );
        assert!(parse(&mut args("frobnicate")).is_err());
        assert!(parse(&mut args("show a b")).is_err());
    }

    #[test]
    fn share_ids_in_both_forms() {
        let id = parse_id("PlwpqHamaT3csS6VKi80Vw").unwrap();
        assert_eq!(parse_id("3e5c29a876a6693ddcb12e952a2f3457").unwrap(), id);
        assert!(parse_id("3e5c29a876a6693ddcb12e952a2f345").is_err());
        assert!(parse_id("../../etc").is_err());
    }
}
