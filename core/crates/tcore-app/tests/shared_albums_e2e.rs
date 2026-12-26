// SPDX-License-Identifier: Apache-2.0
//! Shared albums end to end, accounts against the real
//! `tdrive-server` and a local `sshd` as the owner's box:
//!
//! - the owner sets up album storage, shares a library album (a segmented photo hard-linked, a
//!   packed one re-encrypted), invites; the member asks to join and is **Pending** until the
//!   owner allows it (one tap); both sides show the same safety code; the owner's code the link
//!   shows equals what the owner's app shows;
//! - a request is declined: nothing is granted;
//! - a link with a substituted owner key: the album is blocked, the new key's safety code is
//!   shown, unblocking needs that account; a changed key at a join needs an explicit accept and
//!   resets "verified";
//! - the member reads both photos byte for byte; the library blob is not re-encrypted;
//! - a contribution is adopted into the owner's library album (stored once: the inbox copy is
//!   deleted, the limit released); the same photo contributed again adds nothing;
//! - the owner deletes a library photo and the member sees it gone **without anyone opening
//!   Shared albums** on the owner's side (background upkeep);
//! - a member leaves → the owner's device rotates the album key; the owner removes a member →
//!   refused at once;
//! - no plaintext in the album folders.

mod common;

use std::os::unix::fs::MetadataExt as _;
use std::path::Path;
use std::time::Duration;

use common::*;
use tcore_app::{AppError, AssetDraft, ContributionInput, Profile, SharedAlbumStatus};
use tcore_meta::photo::{CaptureTime, ResourceRole, TimeSource, kind};
use tcore_store::testing::LocalSshd;

const PW: &str = "correct horse battery staple";
const WAIT: Duration = Duration::from_secs(90);
const MARKER: &[u8] = b"SHARED-ALBUM-PLAINTEXT-MARKER";

fn home(sshd: &LocalSshd) -> String {
    std::fs::canonicalize(sshd.root()).unwrap().to_string_lossy().into_owned()
}

fn draft(source: &str, t: i64) -> AssetDraft {
    AssetDraft {
        source_key: Some(source.to_owned()),
        role: Some(ResourceRole::Original),
        capture: Some(CaptureTime {
            utc_ms: t,
            tz_offset_min: Some(60),
            source: TimeSource::Embedded,
        }),
        kind: kind::PHOTO,
        width: 4032,
        height: 3024,
        duration_ms: 0,
        favorite: false,
        uti: Some("public.jpeg".into()),
        hidden: false,
    }
}

fn walk(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() { walk(&p, out) } else { out.push(p) }
        }
    }
}

/// Polls an async check until it holds.
async fn until<F, Fut>(timeout: Duration, mut f: F) -> bool
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if f().await {
            return true;
        }
        if tokio::time::Instant::now() > deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// Allows the (single) waiting request of `account` for album `id`.
async fn allow(owner: &Profile, id: &str, account_hint: Option<&str>) -> String {
    let reqs = owner.shared_album_join_requests().await.unwrap();
    let r = reqs
        .iter()
        .find(|r| r.album_id == id && account_hint.is_none_or(|a| r.account == a))
        .unwrap_or_else(|| panic!("a request for {id}: {reqs:?}"));
    owner.allow_shared_album_join(id, &r.account, false).await.unwrap();
    r.account.clone()
}

/// Kinds of the entries in a device's verified log of an album.
fn kinds(p: &Profile, id: &str) -> Vec<tcore_space::entry::Kind> {
    let bytes = std::fs::read(p.directory().join("spaces").join(format!("{id}.log"))).unwrap();
    let mut out = Vec::new();
    let mut rest = bytes.as_slice();
    while rest.len() >= 4 {
        let len = u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]) as usize;
        out.push(tcore_space::entry::Entry::decode(&rest[4..4 + len]).unwrap().header.kind);
        rest = &rest[4 + len..];
    }
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(
    clippy::too_many_lines,
    clippy::many_single_char_names,
    reason = "one linear end-to-end scenario"
)]
async fn shared_album_two_accounts_end_to_end() {
    let Some(sshd) = sshd_in_root() else { return };
    let server = TestServer::start().await;
    let a = device(&server.url(), "space-owner", false).await;
    sign_up(&server, &a, &email(), PW).await;
    connect(&a, &sshd, None).await;
    a.profile.wait_idle(WAIT).await;
    let work = scratch("space-work");

    // Two library photos in an album: one segmented, one small (packed).
    let big = content(20_000, 3, MARKER);
    let small = content(1_500, 5, MARKER);
    let mut ids = Vec::new();
    for (i, bytes) in [&big, &small].iter().enumerate() {
        let f = work.join(format!("p{i}.jpg"));
        std::fs::write(&f, bytes).unwrap();
        let (id, _) = a
            .profile
            .import_photo_resource(
                &f,
                draft(&format!("dev:p{i}"), 1_700_000_000_000 + i64::try_from(i).unwrap()),
            )
            .await
            .unwrap();
        ids.push(id);
    }
    let album = a.profile.create_photo_album(None, "Thajsko", false, None).await.unwrap();
    a.profile.add_to_photo_album(album, &ids, None).await.unwrap();
    a.profile.wait_idle(WAIT).await;

    // Album storage for the server (an own box: the password once), then share.
    assert!(matches!(
        a.profile.share_photo_album(album, "Thajsko 2025", 0).await,
        Err(AppError::Rejected(_))
    ));
    a.profile.set_up_shared_album_storage_for_tests(Some(PW.into()), &home(&sshd)).await.unwrap();
    assert!(a.profile.shared_album_storage_ready().await.unwrap());
    let id = a.profile.share_photo_album(album, "Thajsko 2025", 0).await.unwrap();
    let owner_items = a.profile.shared_album_items(&id).await.unwrap();
    assert_eq!(owner_items.len(), 2, "{owner_items:?}");

    // --- H1: the member asks; nothing is granted before the owner's Allow -----------------------
    let b = device(&server.url(), "space-member", false).await;
    sign_up(&server, &b, &email(), PW).await;
    let invite = a.profile.create_shared_album_invite(&id, 30).await.unwrap();
    assert!(invite.expires_at <= now_s() + 7 * 86_400 + 5, "at most 7 days");
    let accepted = b.profile.accept_shared_album_invite(&invite.url).await.unwrap();
    assert_eq!(accepted.id, id);
    assert_eq!(
        accepted.owner_fingerprint,
        a.profile.shared_album_fingerprint().unwrap(),
        "the code the link shows is the owner's code"
    );
    a.profile.shared_albums().await.unwrap(); // an owner sync adds nobody by itself
    a.profile.shared_albums_upkeep().await.unwrap();
    let pending = b.profile.shared_albums().await.unwrap();
    assert_eq!(pending[0].status, SharedAlbumStatus::Pending, "no access before Allow");
    let listed = a.profile.shared_albums().await.unwrap();
    assert_eq!(listed[0].pending_joins, 1);
    let invites = a.profile.shared_album_invites(&id).await.unwrap();
    assert_eq!((invites.len(), invites[0].pending), (1, 1));
    let reqs = a.profile.shared_album_join_requests().await.unwrap();
    assert_eq!(reqs.len(), 1);
    assert_eq!(reqs[0].album_title, "Thajsko 2025");
    assert!(!reqs[0].key_changed);
    let b_account = reqs[0].account.clone();
    let b_code_at_request = reqs[0].safety_code.clone();
    a.profile.allow_shared_album_join(&id, &b_account, false).await.unwrap();
    let listed = b.profile.shared_albums().await.unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].status, SharedAlbumStatus::Active);
    assert_eq!(listed[0].title, "Thajsko 2025");
    assert!(!listed[0].is_owner);
    let members = b.profile.shared_album_members(&id).await.unwrap();
    let owner_code = &members.iter().find(|m| m.is_owner).unwrap().safety_code;
    assert_eq!(*owner_code, b_code_at_request, "the code at Allow is the members' code");
    let from_owner = a.profile.shared_album_members(&id).await.unwrap();
    assert!(from_owner.iter().any(|m| m.account == b_account && m.safety_code == *owner_code));
    // Verified is optional and per key.
    assert!(!members.iter().find(|m| m.is_owner).unwrap().verified);
    let owner_account = members.iter().find(|m| m.is_owner).unwrap().account.clone();
    b.profile.set_shared_album_member_verified(&owner_account, true).unwrap();
    let members = b.profile.shared_album_members(&id).await.unwrap();
    assert!(members.iter().find(|m| m.is_owner).unwrap().verified);

    // --- a declined request grants nothing -----------------------------------------------------
    let d = device(&server.url(), "space-declined", false).await;
    sign_up(&server, &d, &email(), PW).await;
    d.profile.accept_shared_album_invite(&invite.url).await.unwrap();
    let reqs = a.profile.shared_album_join_requests().await.unwrap();
    let d_account = reqs.iter().find(|r| r.account != b_account).unwrap().account.clone();
    a.profile.decline_shared_album_join(&id, &d_account).await.unwrap();
    assert!(a.profile.shared_album_join_requests().await.unwrap().is_empty());
    let seen = d.profile.shared_albums().await.unwrap();
    assert!(seen.iter().all(|s| s.status != SharedAlbumStatus::Active), "{seen:?}");
    assert!(d.profile.shared_album_items(&id).await.unwrap_or_default().is_empty());

    // --- H3: a substituted owner key in a link → blocked, the new key's code is shown ------------
    let (base, frag) = invite.url.split_once('#').unwrap();
    let parts: Vec<&str> = frag.split('.').collect();
    let forged = format!("{base}#{}.{}.{}", parts[0], parts[1], "A".repeat(42) + "A");
    let c = device(&server.url(), "space-other", false).await;
    sign_up(&server, &c, &email(), PW).await;
    c.profile.accept_shared_album_invite(&forged).await.unwrap();
    let c_account = allow(&a.profile, &id, None).await; // its MAC is right
    let seen = c.profile.shared_albums().await.unwrap();
    assert!(matches!(seen[0].status, SharedAlbumStatus::Blocked { .. }), "{seen:?}");
    assert!(c.profile.shared_album_items(&id).await.unwrap().is_empty());
    let change = c.profile.shared_album_key_change(&id).unwrap().expect("a key change");
    assert_eq!(change.account, owner_account);
    let c_members_code = from_owner_code(&a.profile, &id, &c_account).await;
    assert_eq!(change.new_safety_code, c_members_code, "the code of the NEW key is shown");
    assert!(c.profile.unblock_shared_album(&id, None).is_err(), "a key change needs the account");
    c.profile.unblock_shared_album(&id, Some(&change.account)).unwrap();
    assert_eq!(c.profile.shared_album_items(&id).await.unwrap().len(), 2, "after comparing");

    // A changed key at a join: the request says so, Allow needs an explicit accept, verified is
    // reset. (The owner pinned c's card; a forged pin stands in for a key that changed since.)
    a.profile.set_shared_album_member_verified(&c_account, true).unwrap();
    forge_pin(&a.profile, &c_account);
    let id2 = a.profile.share_photo_album(album, "Second", 0).await.unwrap();
    let inv2 = a.profile.create_shared_album_invite(&id2, 1).await.unwrap();
    c.profile.accept_shared_album_invite(&inv2.url).await.unwrap();
    let reqs = a.profile.shared_album_join_requests().await.unwrap();
    let r = reqs.iter().find(|r| r.album_id == id2).unwrap();
    assert!(r.key_changed, "{r:?}");
    assert!(matches!(
        a.profile.allow_shared_album_join(&id2, &c_account, false).await,
        Err(AppError::Rejected(_))
    ));
    a.profile.allow_shared_album_join(&id2, &c_account, true).await.unwrap();
    let m2 = a.profile.shared_album_members(&id2).await.unwrap();
    let cm = m2.iter().find(|m| m.account == c_account).unwrap();
    assert!(cm.verified, "verified again: the person compared the new code");
    a.profile
        .revoke_shared_album_invite(
            &id2,
            &a.profile.shared_album_invites(&id2).await.unwrap()[0].id,
        )
        .await
        .unwrap();
    assert!(a.profile.shared_album_invites(&id2).await.unwrap().is_empty());

    // --- the member reads both photos through the server, byte for byte ------------------------
    let items = b.profile.shared_album_items(&id).await.unwrap();
    assert_eq!(items.len(), 2);
    let mut got = Vec::new();
    for it in &items {
        let dest = work.join(format!("got-{}", it.id));
        b.profile.save_shared_album_item(&id, &it.id, dest.to_str().unwrap()).await.unwrap();
        got.push(std::fs::read(&dest).unwrap());
    }
    got.sort_by_key(Vec::len);
    assert_eq!(got, vec![small.clone(), big.clone()]);

    // Hard links, no re-encryption.
    let root = Path::new(&home(&sshd)).join("drive");
    let mut files = Vec::new();
    walk(&root.join("spaces").join(&id), &mut files);
    let linked: Vec<_> =
        files.iter().filter(|p| std::fs::metadata(p).unwrap().nlink() > 1).collect();
    assert!(!linked.is_empty(), "segments are hard links: {files:?}");
    let mut blobs = Vec::new();
    walk(&root.join("blobs"), &mut blobs);
    for l in &linked {
        let ino = std::fs::metadata(l).unwrap().ino();
        let twin = blobs.iter().find(|p| std::fs::metadata(p).unwrap().ino() == ino);
        let twin = twin.expect("the library blob is the same inode");
        assert_eq!(std::fs::read(twin).unwrap(), std::fs::read(l).unwrap());
    }

    // --- contributions, adopted into the owner's library album ---------------------------------
    let mine_bytes = content(3_000, 9, MARKER);
    let mine = work.join("mine.jpg");
    std::fs::write(&mine, &mine_bytes).unwrap();
    let input = |p: &Path| ContributionInput {
        path: p.to_string_lossy().into_owned(),
        mime: "image/jpeg".into(),
        thumbnail: Some(content(400, 2, b"THUMB")),
        taken_ms: Some(1_700_000_100_000),
        lat: Some(13.75),
        lon: Some(100.5),
        width: Some(800),
        height: Some(600),
        name: Some("mine.jpg".into()),
    };
    assert_eq!(
        b.profile.add_to_shared_album(&id, vec![input(&mine)]).await.unwrap_err(),
        AppError::StorageFull
    );
    a.profile.set_shared_album_info(&id, "Thajsko 2025", 8_000).await.unwrap();
    assert_eq!(b.profile.add_to_shared_album(&id, vec![input(&mine)]).await.unwrap(), 1);
    let big_mine = work.join("big-mine.jpg");
    std::fs::write(&big_mine, content(9_000, 11, MARKER)).unwrap();
    assert_eq!(
        b.profile.add_to_shared_album(&id, vec![input(&big_mine)]).await.unwrap_err(),
        AppError::StorageFull
    );
    // The owner's devices adopt it: imported once into the library album, published as the
    // owner's item attributed to the member, the inbox copy deleted.
    let adopted = until(Duration::from_secs(120), || async {
        let _ = a.profile.shared_albums_upkeep().await;
        a.profile.wait_idle(Duration::from_secs(10)).await;
        let items = b.profile.shared_album_items(&id).await.unwrap_or_default();
        items.len() == 3
            && items.iter().any(|i| i.added_by == b_account && i.mine && i.width.is_some())
            && a.profile.photo_album_members(album).unwrap().len() == 3
            && inbox_files(&root, &id).is_empty()
    })
    .await;
    assert!(adopted, "contribution adopted: {:?}", b.profile.shared_album_items(&id).await);
    let album_after = a.profile.photo_album_members(album).unwrap();
    let it = b.profile.shared_album_items(&id).await.unwrap();
    let theirs = it.iter().find(|i| i.added_by == b_account).unwrap();
    let dest = work.join("adopted");
    b.profile.save_shared_album_item(&id, &theirs.id, dest.to_str().unwrap()).await.unwrap();
    assert_eq!(std::fs::read(&dest).unwrap(), mine_bytes, "the member's photo, from the library");
    assert_eq!(b.profile.shared_albums().await.unwrap()[0].contributed_bytes, 0, "limit released");
    // The same photo again: matched by the same-photo rule, nothing new in the library.
    assert_eq!(b.profile.add_to_shared_album(&id, vec![input(&mine)]).await.unwrap(), 1);
    let deduped = until(Duration::from_secs(90), || async {
        let _ = a.profile.shared_albums_upkeep().await;
        b.profile.shared_album_items(&id).await.unwrap_or_default().len() == 3
            && inbox_files(&root, &id).is_empty()
    })
    .await;
    assert!(deduped);
    assert_eq!(a.profile.photo_album_members(album).unwrap(), album_after, "stored once");

    // Album trash: the member deletes, the owner restores.
    let first = b.profile.shared_album_items(&id).await.unwrap()[0].id.clone();
    b.profile.trash_shared_album_item(&id, &first).await.unwrap();
    assert!(
        a.profile.shared_album_items(&id).await.unwrap().iter().any(|i| i.id == first && i.trashed)
    );
    a.profile.restore_shared_album_item(&id, &first).await.unwrap();
    assert!(
        b.profile
            .shared_album_items(&id)
            .await
            .unwrap()
            .iter()
            .any(|i| i.id == first && !i.trashed)
    );

    // --- M4: the owner deletes a library photo; nobody opens Shared albums on the owner's side --
    let before = b.profile.shared_album_items(&id).await.unwrap().len();
    a.profile.trash_photos(&[ids[1]]).await.unwrap();
    let gone = until(Duration::from_secs(120), || async {
        b.profile.shared_album_items(&id).await.unwrap_or_default().len() == before - 1
    })
    .await;
    assert!(gone, "the background upkeep purged it for the member");

    // --- M5: a member leaves → the owner's device rotates the album key --------------------------
    c.profile.leave_shared_album(&id).await.unwrap();
    let rotated = until(Duration::from_secs(120), || async {
        let _ = a.profile.shared_album_items(&id).await;
        let k = kinds(&a.profile, &id);
        let leave = k.iter().rposition(|k| *k == tcore_space::entry::Kind::Leave);
        leave.is_some_and(|i| k[i..].contains(&tcore_space::entry::Kind::Rotate))
    })
    .await;
    assert!(rotated, "{:?}", kinds(&a.profile, &id));

    // --- F3: a member's manifest claiming a huge segment fails cleanly for the reader ---------
    a.profile.set_shared_album_info(&id, "Thajsko 2025", 1 << 50).await.unwrap();
    let forged = b.profile.add_forged_shared_album_item_for_tests(&id, 1 << 49).await.unwrap();
    let dest = work.join("forged");
    let r = a.profile.save_shared_album_item(&id, &forged, dest.to_str().unwrap()).await;
    assert!(r.is_err(), "{r:?}");
    assert!(!dest.exists(), "a partial file is deleted");
    let r = b.profile.save_shared_album_item(&id, &forged, dest.to_str().unwrap()).await;
    assert!(r.is_err(), "{r:?}");
    a.profile.purge_shared_album_item(&id, &forged).await.unwrap();
    // The owner's adoption skips it (it cannot be read) without blocking the album.
    assert!(a.profile.shared_album_items(&id).await.is_ok());

    // --- removal: refused at once -------------------------------------------------------------
    let before_removal = b.profile.shared_album_items(&id).await.unwrap();
    a.profile.remove_shared_album_member(&id, &b_account).await.unwrap();
    let after = b.profile.shared_albums().await.unwrap();
    assert!(
        after.iter().any(|s| s.id == id && s.status == SharedAlbumStatus::Removed),
        "{after:?}"
    );
    let dest = work.join("after-removal");
    assert!(
        b.profile
            .save_shared_album_item(&id, &before_removal[0].id, dest.to_str().unwrap())
            .await
            .is_err()
    );
    assert!(b.profile.add_to_shared_album(&id, vec![input(&mine)]).await.is_err());

    // No plaintext in the album folders.
    let mut files = Vec::new();
    walk(&root.join("spaces"), &mut files);
    for f in files {
        let bytes = std::fs::read(&f).unwrap();
        assert!(!bytes.windows(MARKER.len()).any(|w| w == MARKER), "plaintext in {f:?}");
    }
}

fn now_s() -> i64 {
    i64::try_from(
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs(),
    )
    .unwrap()
}

fn inbox_files(root: &Path, id: &str) -> Vec<std::path::PathBuf> {
    let mut files = Vec::new();
    walk(&root.join("spaces").join("inbox").join(id), &mut files);
    files
}

async fn from_owner_code(owner: &Profile, id: &str, account: &str) -> String {
    owner
        .shared_album_members(id)
        .await
        .unwrap()
        .into_iter()
        .find(|m| m.account == account)
        .unwrap()
        .safety_code
}

/// Replaces the owner's pin of `account` with a self-signed card of other keys (as if the
/// account's key had changed since the owner first saw it).
fn forge_pin(p: &Profile, account: &str) {
    let path = p.directory().join("spaces").join("pins");
    let bytes = std::fs::read(&path).unwrap();
    let mut pins = tcore_space::state::Pins::decode(&bytes).unwrap();
    let mut acc = [0u8; 16];
    for (i, b) in acc.iter_mut().enumerate() {
        *b = u8::from_str_radix(&account[i * 2..i * 2 + 2], 16).unwrap();
    }
    let other = tcore_crypto::MasterKey::from_bytes([0x77; 32]);
    let card = tcore_space::identity::AccountSigningKey::derive(&other, acc).card();
    pins.forget(&acc);
    pins.check(&card).unwrap();
    std::fs::write(&path, pins.encode()).unwrap();
}
