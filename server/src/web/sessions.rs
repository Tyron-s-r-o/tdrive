// SPDX-License-Identifier: AGPL-3.0-or-later
//! Web sessions: every session of a `web` device — paired by QR code or signed
//! in with a passkey — ends `web_app.session_absolute_secs` (12 h) after it was created and
//! `web_app.session_idle_secs` (30 min) after its last request, whatever `expires_at` says. The
//! device-session extractor applies [`effective_expiry`] on every request; [`prune`] deletes such
//! sessions and the web devices left without a session every minute (a closed tab cannot always
//! delete its device).

use crate::AppState;
use crate::config::WebAppConfig;

/// Requests within this many seconds of the stored `last_used_at` do not write it again.
pub const TOUCH_EVERY_SECS: i64 = 5;

/// When a web session expires at `now`, or `None` if it already has: the earliest of its stored
/// `expires_at`, `created_at + absolute` and `last_used_at (or created_at) + idle`.
#[must_use]
pub fn effective_expiry(
    config: &WebAppConfig,
    now: i64,
    created_at: i64,
    last_used_at: Option<i64>,
    expires_at: i64,
) -> Option<i64> {
    let absolute = created_at.saturating_add(config.session_absolute_secs);
    let last = last_used_at.unwrap_or(created_at).max(created_at);
    if now >= absolute || now.saturating_sub(last) >= config.session_idle_secs || now >= expires_at
    {
        return None;
    }
    // The next request slides the idle limit; report the expiry as of this one.
    Some(expires_at.min(absolute).min(now.saturating_add(config.session_idle_secs)))
}

/// Deletes expired web sessions, then web devices without any session and without a passkey that
/// reuses them (a passkey's device survives a Lock; at most one per passkey; their sockets close with
/// `4401`, other devices get `device_removed`). Returns `(sessions, devices)` removed.
///
/// # Errors
///
/// Database errors.
pub async fn prune(state: &AppState) -> Result<(u64, usize), sqlx::Error> {
    let c = &state.config.web_app;
    let now = state.now();
    let mut tx = crate::db::begin_immediate(&state.db).await?;
    let expired: Vec<(Vec<u8>, Vec<u8>)> = sqlx::query_as(
        "DELETE FROM sessions WHERE kind = 'device' \
         AND device_id IN (SELECT id FROM devices WHERE platform = 'web') \
         AND (expires_at <= ?1 OR created_at + ?2 <= ?1 OR max(coalesce(last_used_at, created_at), created_at) + ?3 <= ?1) \
         RETURNING account_id, id",
    )
    .bind(now)
    .bind(c.session_absolute_secs)
    .bind(c.session_idle_secs)
    .fetch_all(&mut *tx)
    .await?;
    let orphans: Vec<(Vec<u8>, Vec<u8>)> = sqlx::query_as(
        "DELETE FROM devices WHERE platform = 'web' \
         AND NOT EXISTS (SELECT 1 FROM sessions s WHERE s.device_id = devices.id) \
         AND NOT EXISTS (SELECT 1 FROM web_credentials c WHERE c.device_id = devices.id) \
         RETURNING account_id, id",
    )
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    for (account, session) in &expired {
        if let (Ok(a), Ok(s)) =
            (<[u8; 16]>::try_from(account.as_slice()), <[u8; 16]>::try_from(session.as_slice()))
        {
            state.hub.close_sessions(&a, &[s], crate::realtime::close::SESSION_REVOKED);
        }
    }
    let mut by_account: std::collections::HashMap<[u8; 16], Vec<[u8; 16]>> =
        std::collections::HashMap::new();
    for (account, device) in &orphans {
        if let (Ok(a), Ok(d)) =
            (<[u8; 16]>::try_from(account.as_slice()), <[u8; 16]>::try_from(device.as_slice()))
        {
            by_account.entry(a).or_default().push(d);
        }
    }
    for (account, devices) in &by_account {
        crate::api::after_devices_removed(
            state,
            account,
            devices,
            crate::realtime::close::SESSION_REVOKED,
        );
    }
    Ok((expired.len() as u64, orphans.len()))
}

/// `DELETE /v1/session` (every device, viewer included): ends only the calling session; the
/// device stays (the web app's Lock; a passkey sign-in later reuses the device). Its sockets close
/// with `4401`. Routed whether or not the web client is on. `204`.
///
/// # Errors
///
/// Database errors.
pub async fn end_current(
    axum::extract::State(state): axum::extract::State<AppState>,
    auth: crate::api::AuthSession,
) -> crate::error::ApiResult<axum::http::StatusCode> {
    sqlx::query("DELETE FROM sessions WHERE id = ? AND account_id = ?")
        .bind(&auth.session_id[..])
        .bind(&auth.account_id[..])
        .execute(&state.db)
        .await?;
    state.hub.close_sessions(
        &auth.account_id,
        &[auth.session_id],
        crate::realtime::close::SESSION_REVOKED,
    );
    Ok(axum::http::StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn idle_and_absolute_limits() {
        let c = WebAppConfig::default();
        let (abs, idle) = (c.session_absolute_secs, c.session_idle_secs);
        let far = i64::MAX / 2;
        assert_eq!(effective_expiry(&c, 100, 100, None, far), Some(100 + idle));
        assert_eq!(effective_expiry(&c, 100 + idle - 1, 100, None, far), Some(100 + 2 * idle - 1));
        assert_eq!(effective_expiry(&c, 100 + idle, 100, None, far), None, "idle since creation");
        assert_eq!(
            effective_expiry(&c, 100 + idle, 100, Some(100 + 60), far),
            Some(100 + 2 * idle)
        );
        // active all the time, but the absolute limit holds
        assert_eq!(
            effective_expiry(&c, 100 + abs - 1, 100, Some(100 + abs - 2), far),
            Some(100 + abs)
        );
        assert_eq!(effective_expiry(&c, 100 + abs, 100, Some(100 + abs - 1), far), None);
        // a stored expiry that is sooner wins
        assert_eq!(effective_expiry(&c, 100, 100, None, 150), Some(150));
        assert_eq!(effective_expiry(&c, 150, 100, None, 150), None);
        // a last_used_at before creation (clock skew) counts as creation
        assert_eq!(effective_expiry(&c, 100 + idle, 100, Some(0), far), None);
    }
}
