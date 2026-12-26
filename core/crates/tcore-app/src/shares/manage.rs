// SPDX-License-Identifier: Apache-2.0
//! Listing, extending, revoking and cleaning up links (`shares.md` §9.2).

use std::collections::BTreeSet;
use std::time::SystemTime;

use tcore_api::{ApiError, ShareListing, ShareState};
use tcore_share::{ShareId, ShareRecord};
use tcore_store::{EntryKind, Lane, StoreError};

use super::create::link_url;
use super::{
    ORPHAN_MIN_AGE, ShareCleanup, ShareKind, ShareStatus, ShareSummary, folder_path, now_secs,
    owner_error, pending,
};
use crate::error::{AppError, AppResult};
use crate::profile::Profile;

/// Probe files older than this are left-overs of an interrupted reader set-up.
const PROBE_MAX_AGE: std::time::Duration = std::time::Duration::from_hours(1);

fn status_of(row: &ShareListing) -> ShareStatus {
    match row.state {
        ShareState::Active => ShareStatus::Active,
        ShareState::Expired => ShareStatus::Expired,
        ShareState::Revoked => ShareStatus::Revoked,
        ShareState::Removed => ShareStatus::Removed {
            reason: row
                .taken_down
                .as_ref()
                .map_or_else(|| "other".to_owned(), |t| t.reason.as_str().to_owned()),
        },
    }
}

impl Profile {
    pub(crate) async fn share_public_url(&self) -> AppResult<String> {
        let meta = self.inner.api.server_meta(&tcore_api::CancelToken::new()).await?;
        Ok(meta.shares.ok_or(AppError::SharesUnsupported)?.public_url)
    }

    /// Every link of the account the server lists (newest first, all kinds and states: active,
    /// and ended ones for the server's retention period), with records opened — so every
    /// device of the account sees the same links and can copy them. Rows whose record does not
    /// open under this account's keys are skipped. Also reconciles this profile's pending
    /// links.
    ///
    /// # Errors
    ///
    /// [`AppError::SharesUnsupported`], [`AppError::NotSignedIn`], network and server errors.
    pub async fn list_shares(&self) -> AppResult<Vec<ShareSummary>> {
        let (account, _) = self.identity().ok_or(AppError::NotSignedIn)?;
        let public_url = self.share_public_url().await?;
        let rows = self
            .inner
            .api
            .list_all_shares(&tcore_api::CancelToken::new())
            .await
            .map_err(owner_error)?;
        let _ = self.reconcile_with(&rows).await;
        let mk = self.inner.master_key()?;
        let metadata = mk.metadata_key();
        let mut out = Vec::with_capacity(rows.len());
        for row in &rows {
            let id = ShareId(row.share_id);
            let Ok(record) =
                ShareRecord::open(&metadata, &account, &id, row.record_version, &row.record)
            else {
                continue;
            };
            out.push(ShareSummary {
                id: row.share_id,
                url: link_url(&public_url, record.kind, id, &record.secret)?,
                kind: ShareKind::from_format(record.kind),
                title: (!record.title.is_empty()).then(|| record.title.clone()),
                item_count: u32::try_from(record.refs.len()).unwrap_or(u32::MAX),
                includes_originals: record.originals,
                created_at: row.created_at,
                expires_at: row.expires_at,
                status: status_of(row),
                record_version: row.record_version,
                item_refs: super::drive_node_refs(&record.refs),
            });
        }
        Ok(out)
    }

    /// Revokes a link: the server stops serving it at once (idempotent), then its folder is
    /// deleted from the storage (best effort; the cleanup retries).
    ///
    /// # Errors
    ///
    /// [`AppError::NotFound`] (no such link of this account), [`AppError::SharesUnsupported`],
    /// network and server errors.
    pub async fn revoke_share(&self, id: &[u8; 16]) -> AppResult<()> {
        self.ensure_writable()?;
        let r = self.inner.running()?;
        match self.inner.api.revoke_share(id, &tcore_api::CancelToken::new()).await {
            Ok(()) => {}
            Err(ApiError::NotFound) => {
                // Unknown to the server: no such link (or links are off on this server).
                if self
                    .inner
                    .api
                    .server_meta(&tcore_api::CancelToken::new())
                    .await?
                    .shares
                    .is_none()
                {
                    return Err(AppError::SharesUnsupported);
                }
                return Err(AppError::NotFound);
            }
            Err(e) => return Err(super::refusal(e)),
        }
        self.drop_folder(&r.store, id).await;
        Ok(())
    }

    /// Changes a link's expiry. Lengthening it needs the account password (a stolen session
    /// must not turn a one-day link into a year); shortening does not.
    ///
    /// # Errors
    ///
    /// [`AppError::PasswordRequired`] (lengthening without a password),
    /// [`AppError::InvalidCredentials`], [`AppError::NotFound`], [`AppError::ShareGone`],
    /// [`AppError::ShareRemoved`], [`AppError::Changed`] (another device changed it meanwhile),
    /// [`AppError::ShareRefused`], network and server errors.
    pub async fn extend_share(
        &self,
        id: &[u8; 16],
        expires_at: u64,
        password: Option<String>,
    ) -> AppResult<i64> {
        self.ensure_writable()?;
        let api = &self.inner.api;
        let cancel = tcore_api::CancelToken::new();
        let rows = api.list_all_shares(&cancel).await.map_err(owner_error)?;
        let row = rows.iter().find(|r| r.share_id == *id).ok_or(AppError::NotFound)?;
        let expires =
            i64::try_from(expires_at).map_err(|_| AppError::InvalidInput("expiry".into()))?;
        let reauth = if expires > row.expires_at {
            let password = password.ok_or(AppError::PasswordRequired)?;
            let password = tcore_api::Password::new(password)?;
            Some(api.reauthenticate(&password, &cancel).await?)
        } else {
            None
        };
        let update = tcore_api::ShareUpdate {
            expected_version: row.record_version,
            expires_at: Some(expires),
            record: None,
            reauth,
        };
        match api.update_share(id, &update, &cancel).await {
            Ok(u) => Ok(u.expires_at),
            Err(ApiError::VersionConflict { .. }) => Err(AppError::Changed),
            Err(e) => Err(super::refusal(e)),
        }
    }

    /// Deletes the folders the account no longer needs (`shares.md` §9.2): expired and revoked
    /// links' folders; folders the server does not list (orphans) once every file in them is
    /// older than 24 hours; pending links the server does not know. Removed links keep their
    /// folders until they leave the server's list, so an operator's mistake can be undone.
    /// Runs at most daily from the profile's maintenance; the app may call it any time.
    ///
    /// # Errors
    ///
    /// [`AppError::SharesUnsupported`], network, server and storage errors.
    pub async fn clean_up_shares(&self) -> AppResult<ShareCleanup> {
        self.ensure_writable()?;
        let r = self.inner.running()?;
        let rows = self
            .inner
            .api
            .list_all_shares(&tcore_api::CancelToken::new())
            .await
            .map_err(owner_error)?;
        let mut done = ShareCleanup::default();
        done.orphans += self.reconcile_with(&rows).await?;
        let listed: BTreeSet<[u8; 16]> = rows.iter().map(|r| r.share_id).collect();
        for row in &rows {
            match row.state {
                ShareState::Expired | ShareState::Revoked => {
                    let folder = folder_path(&row.share_id)?;
                    match r.store.stat(Lane::Bulk, &folder).await {
                        Ok(_) => {
                            tcore_store::delete_tree(r.store.as_ref(), Lane::Bulk, &folder).await?;
                            done.ended += 1;
                        }
                        Err(StoreError::NotFound) => {}
                        Err(e) => return Err(e.into()),
                    }
                }
                ShareState::Removed => done.kept_removed += 1,
                ShareState::Active => {}
            }
        }
        // Orphans: folders of ids the server does not list (another device may be creating one
        // right now: only when every file in it is older than 24 hours).
        let pending_ids = pending::load(self.directory());
        let root =
            tcore_store::BlobPath::new("shares").map_err(|e| AppError::Internal(e.to_string()))?;
        let entries = match tcore_store::list_all(r.store.as_ref(), Lane::Bulk, &root).await {
            Ok(e) => e,
            Err(StoreError::NotFound) => Vec::new(),
            Err(e) => return Err(e.into()),
        };
        let now = SystemTime::now();
        let old = |m: Option<SystemTime>, age| {
            m.and_then(|t| now.duration_since(t).ok()).is_some_and(|d| d >= age)
        };
        for e in entries {
            if e.kind == EntryKind::File && e.name.starts_with("probe-") {
                if old(e.modified, PROBE_MAX_AGE)
                    && let Ok(p) = root.join(&e.name)
                {
                    let _ = r.store.delete(Lane::Bulk, &p).await;
                }
                continue;
            }
            if e.kind != EntryKind::Dir {
                continue;
            }
            let Some(id) = tcore_meta::sealed::parse_id_hex(&e.name) else { continue };
            if listed.contains(&id) || pending_ids.contains_key(&id) {
                continue;
            }
            let folder = root.join(&e.name).map_err(|e| AppError::Internal(e.to_string()))?;
            let files = match tcore_store::list_all(r.store.as_ref(), Lane::Bulk, &folder).await {
                Ok(f) => f,
                Err(StoreError::NotFound) => continue,
                Err(e) => return Err(e.into()),
            };
            if files.iter().all(|f| old(f.modified, ORPHAN_MIN_AGE)) {
                tcore_store::delete_tree(r.store.as_ref(), Lane::Bulk, &folder).await?;
                done.orphans += 1;
            }
        }
        pending::set_last_maintenance(self.directory(), now_secs());
        Ok(done)
    }

    /// Pending links (recorded before their folder was written) that the server does not list,
    /// at least the grace period after they were recorded: their folders are deleted. Listed
    /// ones are no longer pending.
    pub(crate) async fn reconcile_pending(&self) -> AppResult<u32> {
        if pending::load(self.directory()).is_empty() {
            return Ok(0);
        }
        let rows = self
            .inner
            .api
            .list_all_shares(&tcore_api::CancelToken::new())
            .await
            .map_err(owner_error)?;
        self.reconcile_with(&rows).await
    }

    async fn reconcile_with(&self, rows: &[ShareListing]) -> AppResult<u32> {
        let ids = pending::load(self.directory());
        if ids.is_empty() {
            return Ok(0);
        }
        let r = self.inner.running()?;
        let listed: BTreeSet<[u8; 16]> = rows.iter().map(|r| r.share_id).collect();
        let now = now_secs();
        let mut deleted = 0;
        for (id, at) in ids {
            if listed.contains(&id) {
                pending::remove(self.directory(), &id)?;
            } else if now.saturating_sub(at) >= pending::PENDING_GRACE_SECS
                && !pending::in_flight(&id)
            {
                self.drop_folder(&r.store, &id).await;
                deleted += 1;
            }
        }
        Ok(deleted)
    }

    /// The maintenance: key lines of the server that still have to leave the box, then at most
    /// daily [`clean_up_shares`](Self::clean_up_shares) when this profile ever
    /// used links and the last run is a day old. Errors are ignored (next time).
    pub(crate) async fn share_maintenance(&self) {
        let _ = self.retire_server_keys(None, "").await;
        let dir = self.directory();
        if !pending::used(dir) {
            return;
        }
        if !pending::load(dir).is_empty() {
            let _ = self.reconcile_pending().await;
        }
        let due = pending::last_maintenance(dir)
            .is_none_or(|t| now_secs().saturating_sub(t) >= super::MAINTENANCE_INTERVAL.as_secs());
        if due {
            let _ = self.clean_up_shares().await;
        }
    }

    /// Account deletion: the server turned every link into a tombstone; delete the share
    /// folders on the storage too (best effort).
    pub(crate) async fn delete_share_folders(&self) {
        let Ok(r) = self.inner.running() else { return };
        if let Ok(root) = tcore_store::BlobPath::new("shares") {
            let _ = tcore_store::delete_tree(r.store.as_ref(), Lane::Bulk, &root).await;
        }
    }
}
