// SPDX-License-Identifier: Apache-2.0
//! Pairing through the profile facade on the real server and
//! the local test sshd: a signed-out viewer profile (the TV) pairs itself with a ready full
//! profile (the phone) and ends exactly as after a password sign-in — reads the library, writes
//! nothing, survives a purge, is cut off by removal; renewal, refusals, code attempts, failures
//! after the claim and the e-mail fallback.

#![allow(
    missing_docs,
    clippy::too_many_lines,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::unwrap_used,
    reason = "test"
)]

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{Device, TestServer, connect, content, device, email, eventually, sign_up, sshd};
use tcore_app::{
    AccountState, AppError, AssetDraft, DeviceRole, NodeId, PairingOffer, PairingStep, Problem,
    Profile, ProfileConfig, ProfileRole, SecretError, SecretStore,
};
use tcore_meta::db::photo::{Scale, TimelineFilter};
use tcore_meta::photo::{CaptureTime, ResourceRole, TimeSource, kind};

const PW: &str = "correct horse battery staple";
const WAIT: Duration = Duration::from_secs(90);
const TV_NAME: &str = "Living Room (tPhotos)";

/// The server's pairing limits relaxed for tests (`[limits.pairing]`), plus `extra`.
fn pairing_env(extra: &[(&'static str, &'static str)]) -> Vec<(&'static str, &'static str)> {
    let mut env = vec![
        ("TDRIVE_LIMITS__PAIRING__POLL_PER_SEC", "1000.0"),
        ("TDRIVE_LIMITS__PAIRING__POLL_BURST", "1000.0"),
        ("TDRIVE_LIMITS__PAIRING__CREATE_PER_MINUTE", "10000.0"),
        ("TDRIVE_LIMITS__PAIRING__CREATE_PER_HOUR", "100000.0"),
        ("TDRIVE_LIMITS__PAIRING__HELLO_PER_HOUR", "10000.0"),
        ("TDRIVE_LIMITS__PAIRING__APPROVE_PER_HOUR", "10000.0"),
    ];
    env.extend_from_slice(extra);
    env
}

/// The app's keychain for the TV, with a listing (the facade's own store has none).
#[derive(Debug, Default)]
struct Keychain(Mutex<BTreeMap<String, Vec<u8>>>);

impl Keychain {
    fn keys(&self) -> BTreeSet<String> {
        self.0.lock().unwrap().keys().cloned().collect()
    }
    fn values(&self) -> Vec<Vec<u8>> {
        self.0.lock().unwrap().values().cloned().collect()
    }
}

impl SecretStore for Keychain {
    fn get(&self, key: &str) -> Result<Option<Vec<u8>>, SecretError> {
        Ok(self.0.lock().unwrap().get(key).cloned())
    }
    fn set(&self, key: &str, value: &[u8]) -> Result<(), SecretError> {
        self.0.lock().unwrap().insert(key.to_owned(), value.to_vec());
        Ok(())
    }
    fn delete(&self, key: &str) -> Result<(), SecretError> {
        self.0.lock().unwrap().remove(key);
        Ok(())
    }
}

/// What a password sign-in of a viewer leaves in the keychain: session, master key,
/// storage connection, the floors mirror and the last server contact.
fn signed_in_items() -> BTreeSet<String> {
    ["floors", "master-key", "server-contact", "session", "storage"]
        .into_iter()
        .map(str::to_owned)
        .collect()
}

fn viewer_config(url: &str) -> ProfileConfig {
    let mut c = common::config(url, false);
    c.role = ProfileRole::Viewer;
    c
}

struct Tv {
    profile: Profile,
    dir: PathBuf,
    keychain: Arc<Keychain>,
}

impl Tv {
    async fn open(url: &str, tag: &str) -> Self {
        let dir = common::scratch(tag);
        let keychain = Arc::new(Keychain::default());
        let secrets: Arc<dyn SecretStore> = keychain.clone();
        let profile = Profile::open(&dir, viewer_config(url), secrets).await.unwrap();
        Self { profile, dir, keychain }
    }

    async fn reopen(dir: PathBuf, keychain: Arc<Keychain>, url: &str) -> Self {
        let secrets: Arc<dyn SecretStore> = keychain.clone();
        let profile = Profile::open(&dir, viewer_config(url), secrets).await.unwrap();
        Self { profile, dir, keychain }
    }

    fn device(&self) -> Device {
        Device {
            profile: self.profile.clone(),
            dir: self.dir.clone(),
            secrets: self.keychain.clone(),
        }
    }
}

async fn step(offer: &PairingOffer) -> Option<PairingStep> {
    tokio::time::timeout(WAIT, offer.next()).await.expect("the offer moves on")
}

async fn expect_qr(offer: &PairingOffer) -> String {
    match step(offer).await {
        Some(PairingStep::ShowQr { payload, expires_at }) => {
            assert!(expires_at > 0);
            assert!(payload.starts_with("TDPAIR1."), "a pairing payload");
            payload.to_string()
        }
        other => panic!("expected ShowQr, got {other:?}"),
    }
}

async fn expect_code(offer: &PairingOffer) -> String {
    match step(offer).await {
        Some(PairingStep::ShowCode { code }) => {
            assert_eq!(code.len(), 6);
            assert!(code.bytes().all(|b| b.is_ascii_digit()));
            code
        }
        other => panic!("expected ShowCode, got {other:?}"),
    }
}

async fn expect_done(offer: &PairingOffer) -> String {
    assert_eq!(step(offer).await, Some(PairingStep::Finishing));
    match step(offer).await {
        Some(PairingStep::Done { state, account_email }) => {
            assert_eq!(state, AccountState::Ready);
            assert!(step(offer).await.is_none(), "the offer is finished");
            account_email
        }
        other => panic!("expected Done, got {other:?}"),
    }
}

/// The phone approves the TV whose code is `payload`; the TV shows the code first.
async fn approve(phone: &Profile, offer: &PairingOffer, payload: &str) {
    let approval = phone.pairing_inspect(payload).await.unwrap();
    let code = expect_code(offer).await;
    approval.check_code(&code).await.unwrap();
    approval.approve().await.unwrap();
}

/// Base64url without padding (RFC 4648 §5) decoded, for the payload's fields.
fn b64url(s: &str) -> Vec<u8> {
    let val = |c: u8| match c {
        b'A'..=b'Z' => c - b'A',
        b'a'..=b'z' => c - b'a' + 26,
        b'0'..=b'9' => c - b'0' + 52,
        b'-' => 62,
        b'_' => 63,
        _ => panic!("not base64url"),
    };
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u32, 0);
    for c in s.bytes() {
        acc = (acc << 6) | u32::from(val(c));
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    out
}

/// An account with storage on the local sshd (the phone).
async fn phone(
    server: &TestServer,
    sshd: &tcore_store::testing::LocalSshd,
    tag: &str,
) -> (Device, String) {
    let mail = email();
    let a = device(&server.url(), tag, false).await;
    sign_up(server, &a, &mail, PW).await;
    connect(&a, sshd, None).await;
    a.profile.set_photo_auto_adopt(false, Duration::ZERO);
    (a, mail)
}

fn drive_root(sshd: &tcore_store::testing::LocalSshd) -> PathBuf {
    std::fs::canonicalize(sshd.root()).unwrap().join("drive")
}

/// Every file below `root` with its size, modification time and content digest.
fn listing(root: &Path) -> Vec<(String, u64, std::time::SystemTime, [u8; 32])> {
    let mut out: Vec<_> = common::files_below(root)
        .into_iter()
        .map(|p| {
            let meta = std::fs::metadata(&p).unwrap();
            let bytes = std::fs::read(&p).unwrap();
            (
                p.strip_prefix(root).unwrap().to_string_lossy().into_owned(),
                meta.len(),
                meta.modified().unwrap(),
                tcore_crypto::hash::sha256(&[&bytes]),
            )
        })
        .collect();
    out.sort();
    out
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
        uti: Some("public.heic".into()),
        hidden: false,
    }
}

async fn import_photos(d: &Device, n: usize, seed: u8) -> Vec<(NodeId, NodeId, Vec<u8>)> {
    let mut out = Vec::new();
    for i in 0..n {
        let bytes = content(20_000 + i * 101, seed.wrapping_add(i as u8), b"PLAINTEXT-PHOTO");
        let file = d.dir.join(format!("IMG_{seed}_{i}.HEIC"));
        std::fs::write(&file, &bytes).unwrap();
        let (asset, resource) = d
            .profile
            .import_photo_resource(
                &file,
                draft(&format!("library/{seed}-{i}"), 1_700_000_000_000 + i as i64 * 86_400_000),
            )
            .await
            .unwrap();
        d.profile
            .put_photo_thumbnail(asset, format!("PLAINTEXT-THUMB {seed}-{i}").as_bytes())
            .await
            .unwrap();
        out.push((asset, resource, bytes));
    }
    d.profile.wait_idle(WAIT).await;
    out
}

fn favourites() -> TimelineFilter {
    TimelineFilter { favorites_only: true, ..TimelineFilter::default() }
}

fn ids(d: &Device, filter: TimelineFilter) -> Vec<NodeId> {
    d.profile.photo_page(filter, None, None, 100).unwrap().into_iter().map(|r| r.id).collect()
}

#[derive(Debug, PartialEq, Eq)]
struct Library {
    counts: tcore_app::PhotoCounts,
    sections: Vec<(i32, u64)>,
    all: Vec<NodeId>,
    favourites: Vec<NodeId>,
    albums: Vec<(NodeId, String, Vec<NodeId>)>,
}

fn library(d: &Device) -> Library {
    Library {
        counts: d.profile.photo_counts(false, false).unwrap(),
        sections: d
            .profile
            .photo_sections(Scale::Day, TimelineFilter::default())
            .unwrap()
            .into_iter()
            .map(|s| (s.key, s.count))
            .collect(),
        all: ids(d, TimelineFilter::default()),
        favourites: ids(d, favourites()),
        albums: d
            .profile
            .photo_albums(None)
            .unwrap()
            .into_iter()
            .map(|a| (a.id, a.name.clone(), d.profile.photo_album_members(a.id).unwrap()))
            .collect(),
    }
}

async fn shows(d: &Device, expected: &Library) {
    let ok = eventually(WAIT, || (library(d) == *expected).then_some(())).await;
    assert!(ok.is_some(), "library differs: {:?}\nexpected {expected:?}", library(d));
}

fn read_only<T: std::fmt::Debug>(what: &str, r: Result<T, AppError>) {
    match r {
        Err(AppError::ReadOnlyProfile) => {}
        other => panic!("{what}: expected ReadOnlyProfile, got {other:?}"),
    }
}

/// Behaviours 1, 2, 3, 8 and 9: QR → hello → code → approve → claim; the TV ends `Ready` with
/// the server's e-mail, reads A's library, refuses changes and writes nothing to the storage;
/// its keychain holds exactly a password sign-in's items and none of the pairing secrets; it
/// survives a purge of its local files; A lists it as a viewer with its sealed name; removing it
/// signs it out and wipes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tv_pairs_reads_writes_nothing_survives_purge_and_removal() {
    let Some(sshd) = sshd() else { return };
    let server = TestServer::start_with(&pairing_env(&[])).await;
    let url = server.url();
    let (a, mail) = phone(&server, &sshd, "pa").await;
    let photos = import_photos(&a, 3, 1).await;
    let (p0, p1, p2) = (photos[0].0, photos[1].0, photos[2].0);
    a.profile.set_photo_favorite(p1, true).await.unwrap();
    let album = a.profile.create_photo_album(None, "Trip", false, None).await.unwrap();
    a.profile.add_to_photo_album(album, &[p0, p2], None).await.unwrap();
    a.profile.wait_idle(WAIT).await;
    let expected = library(&a);
    assert_eq!(expected.all.len(), 3);

    // --- 1. Pairing.
    let tv = Tv::open(&url, "pt").await;
    let offer = tv.profile.pairing_start(TV_NAME).unwrap();
    let payload = expect_qr(&offer).await;
    assert!(tv.keychain.keys().is_empty(), "nothing stored before the claim");
    let fields: Vec<&str> = payload.split('.').collect();
    assert_eq!(fields.len(), 6);
    let (link_id, tv_key, secret) = (b64url(fields[1]), b64url(fields[2]), b64url(fields[3]));
    assert_eq!((link_id.len(), tv_key.len(), secret.len()), (16, 32, 32));
    let approval = a.profile.pairing_inspect(&payload).await.unwrap();
    assert_eq!(approval.info().role, DeviceRole::Viewer);
    assert_eq!(approval.info().tv_name, TV_NAME);
    assert_eq!(approval.info().platform, "macos", "the TV registered with its platform");
    assert!(format!("{approval:?}").find(fields[3]).is_none(), "Debug hides the secret");
    let code = expect_code(&offer).await;
    approval.check_code(&code).await.unwrap();
    approval.approve().await.unwrap();
    drop(approval);
    // A approved and stops: from here on the storage only changes if the TV writes.
    a.profile.shutdown().await;
    let Device { profile: a_profile, dir: a_dir, secrets: a_secrets } = a;
    drop(a_profile);
    let root = drive_root(&sshd);
    let before = listing(&root);
    let account_email = expect_done(&offer).await;
    assert_eq!(account_email, mail, "the server's e-mail, for display");
    assert_eq!(tv.profile.status().account, AccountState::Ready);
    drop(offer);

    // --- 3. The keychain: a password sign-in's items, no pairing secret.
    assert_eq!(tv.keychain.keys(), signed_in_items());
    for v in tv.keychain.values() {
        for (what, needle) in [("secret", &secret), ("TV key", &tv_key), ("link id", &link_id)] {
            assert!(!v.windows(needle.len()).any(|w| w == needle.as_slice()), "{what} stored");
        }
    }
    assert!(common::contains(&common::files_below(&tv.dir), &secret).is_none(), "nothing on disk");

    // --- 1. The TV reads A's library.
    let tvd = tv.device();
    shows(&tvd, &expected).await;
    let mut caught_up = false;
    for _ in 0..600 {
        if tv.profile.photo_library_ready().await {
            caught_up = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(caught_up, "the TV caught up and verified the checkpoints");
    for (i, (asset, resource, bytes)) in photos.iter().enumerate() {
        let thumb = tv.profile.photo_thumbnail(*asset).await.unwrap().expect("thumbnail");
        assert_eq!(thumb.bytes, format!("PLAINTEXT-THUMB 1-{i}").into_bytes());
        let reader = tv.profile.open_file(*resource).unwrap();
        assert_eq!(&reader.read(0, reader.size()).await.unwrap(), bytes);
    }
    // It refuses changes and approving.
    read_only("set_photo_favorite", tv.profile.set_photo_favorite(p0, true).await);
    read_only("create_photo_album", tv.profile.create_photo_album(None, "x", false, None).await);
    read_only("trash_photos", tv.profile.trash_photos(&[p2]).await);
    read_only("pairing_inspect", tv.profile.pairing_inspect(&payload).await);
    assert_eq!(
        tv.profile.pairing_start("again").unwrap_err(),
        AppError::AlreadySignedIn,
        "a signed-in viewer does not pair again"
    );
    let st = tv.profile.wait_idle(WAIT).await;
    assert!(st.problems.is_empty(), "{:?}", st.problems);

    // --- 2. Nothing written by the TV during its whole session.
    assert_eq!(listing(&root), before, "the paired TV wrote nothing to the storage");

    // --- 8. Purge: everything local but the keychain.
    let identity = tv.profile.identity().unwrap();
    tv.profile.shutdown().await;
    let Tv { profile, dir: tv_dir, keychain } = tv;
    drop((profile, tvd));
    for f in ["profile.sqlite3", "profile.sqlite3-wal", "profile.sqlite3-shm", "floors.bin"] {
        let _ = std::fs::remove_file(tv_dir.join(f));
    }
    let _ = std::fs::remove_dir_all(tv_dir.join("thumbs"));
    let _ = std::fs::remove_dir_all(tv_dir.join("staging"));
    let tv = Tv::reopen(tv_dir, keychain, &url).await;
    assert_eq!(tv.profile.status().account, AccountState::Ready);
    assert_eq!(tv.profile.identity(), Some(identity), "same device id, no new pairing");
    let tvd = tv.device();
    shows(&tvd, &expected).await;
    let st = tv.profile.wait_idle(WAIT).await;
    assert!(st.problems.is_empty(), "no halt after the purge: {:?}", st.problems);
    assert_eq!(listing(&root), before, "still nothing written");

    // --- 1. A lists the TV as a viewer with its sealed name.
    let a =
        Profile::open(&a_dir, common::config(&url, false), Arc::clone(&a_secrets)).await.unwrap();
    let devices = a.devices().await.unwrap();
    assert_eq!(devices.len(), 2, "{devices:?}");
    let tv_entry = devices.iter().find(|d| d.id == identity.1).expect("the TV is listed");
    assert_eq!(tv_entry.role, DeviceRole::Viewer);
    assert_eq!(tv_entry.name.as_deref(), Some(TV_NAME));
    assert!(!tv_entry.current);
    let a_entry = devices.iter().find(|d| d.current).unwrap();
    assert_eq!(a_entry.role, DeviceRole::Full);

    // --- 9. A removes the TV: its next request ends in the remote sign-out state.
    a.remove_device(identity.1).await.unwrap();
    tv.profile.sync_now();
    let out =
        eventually(WAIT, || (tv.profile.status().account == AccountState::SignedOut).then_some(()))
            .await;
    assert!(out.is_some(), "the removed TV is signed out");
    let st = tv.profile.status();
    assert!(st.problems.contains(&Problem::SignedOutRemotely), "{:?}", st.problems);
    assert!(
        !st.problems.iter().any(|p| matches!(p, Problem::VerificationFailed { .. })),
        "no halt: {:?}",
        st.problems
    );
    let wiped = eventually(WAIT, || tv.keychain.keys().is_empty().then_some(())).await;
    assert!(wiped.is_some(), "keychain wiped: {:?}", tv.keychain.keys());
    assert!(!tv.dir.join("profile.sqlite3").exists(), "local database wiped");
    tv.profile.shutdown().await;
    a.shutdown().await;
}

/// Behaviour 4: the TV renews its code at the link's expiry (2 s here), pauses after the renewal
/// budget and starts again on `resume`; `cancel` ends the offer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tv_renews_pauses_and_resumes() {
    let server =
        TestServer::start_with(&pairing_env(&[("TDRIVE_LIMITS__PAIRING__LINK_TTL_SECS", "2")]))
            .await;
    let tv = Tv::open(&server.url(), "rt").await;
    let offer = tv.profile.pairing_start(TV_NAME).unwrap();
    offer.set_renewal_budget(Duration::from_secs(7));
    let first = expect_qr(&offer).await;
    let second = expect_qr(&offer).await;
    assert_ne!(first, second, "a new link, new keys, new secret");
    let mut renewals = 1;
    loop {
        match step(&offer).await {
            Some(PairingStep::ShowQr { .. }) => renewals += 1,
            Some(PairingStep::Paused) => break,
            other => panic!("expected ShowQr or Paused, got {other:?}"),
        }
    }
    assert!(renewals >= 2, "renewed {renewals} times before pausing");
    assert!(step(&offer).await.is_none(), "paused until resumed");
    offer.resume().await;
    let third = expect_qr(&offer).await;
    assert_ne!(third, second);
    offer.cancel().await;
    assert!(step(&offer).await.is_none(), "cancelled");
    offer.cancel().await;
    assert!(tv.keychain.keys().is_empty(), "nothing stored by renewing");
    assert_eq!(tv.profile.status().account, AccountState::SignedOut);
}

/// Behaviours 5 and 6, and cancellation: refusals in role and state, before any request where the
/// spec says so; a repeated scan replays the hello; three wrong codes cancel the TV's link and it
/// shows a new one; the old code is then expired; a cancelled offer's code is expired too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refusals_code_attempts_and_cancel() {
    let Some(sshd) = sshd() else { return };
    let server = TestServer::start_with(&pairing_env(&[])).await;
    let url = server.url();
    let (a, _) = phone(&server, &sshd, "ra").await;
    let tv = Tv::open(&url, "rt").await;
    let offer = tv.profile.pairing_start(TV_NAME).unwrap();
    let payload = expect_qr(&offer).await;

    // --- 5. Refusals.
    assert!(matches!(a.profile.pairing_start("x"), Err(AppError::Rejected(_))), "full profile");
    read_only("viewer inspects", tv.profile.pairing_inspect(&payload).await);
    read_only("viewer preflight", tv.profile.pairing_preflight());
    let signed_out = device(&url, "rc", false).await;
    assert_eq!(
        signed_out.profile.pairing_inspect(&payload).await.unwrap_err(),
        AppError::NotSignedIn
    );
    let b = device(&url, "rb", false).await;
    sign_up(&server, &b, &email(), PW).await;
    assert_eq!(b.profile.pairing_preflight().unwrap_err(), AppError::StorageNotConnected);
    assert_eq!(
        b.profile.pairing_inspect(&payload).await.unwrap_err(),
        AppError::StorageNotConnected,
        "no storage: refused before hello"
    );
    assert_eq!(
        a.profile.pairing_inspect("https://example.org/not-a-code").await.unwrap_err(),
        AppError::PairingUnreadable
    );
    // A TV that reaches the same server under another name is "another server" (by design).
    let other = Tv::open(&format!("http://localhost:{}", server.port), "ro").await;
    let other_offer = other.profile.pairing_start(TV_NAME).unwrap();
    let other_payload = expect_qr(&other_offer).await;
    assert_eq!(
        a.profile.pairing_inspect(&other_payload).await.unwrap_err(),
        AppError::PairingWrongServer { host: format!("localhost:{}", server.port) }
    );
    other_offer.cancel().await;
    a.profile.pairing_preflight().unwrap();

    // --- Scanning again reuses the hello nonce: the server replays the hello.
    let first = a.profile.pairing_inspect(&payload).await.unwrap();
    let approval = a.profile.pairing_inspect(&payload).await.unwrap();
    drop(first);
    let code = expect_code(&offer).await;

    // --- 6. Three wrong codes per link, also across scans: two
    // misses, the same QR scanned again (the hello is replayed), and the next miss is the third.
    let wrong = if code == "000000" { "111111" } else { "000000" };
    for remaining in [2, 1] {
        assert_eq!(
            approval.check_code(wrong).await.unwrap_err(),
            AppError::PairingCodeMismatch { remaining }
        );
    }
    drop(approval);
    let approval = a.profile.pairing_inspect(&payload).await.unwrap();
    assert_eq!(
        approval.check_code(wrong).await.unwrap_err(),
        AppError::PairingCodeMismatch { remaining: 0 },
        "scanning again does not give three new tries"
    );
    assert!(matches!(
        approval.check_code(&code).await.unwrap_err(),
        AppError::PairingExpired | AppError::PairingCodeMismatch { remaining: 0 }
    ));
    let renewed = expect_qr(&offer).await;
    assert_ne!(renewed, payload, "the TV shows a new code after its link was cancelled");
    assert_eq!(a.profile.pairing_inspect(&payload).await.unwrap_err(), AppError::PairingExpired);

    // --- Cancel deletes the link: the phone finds it expired.
    offer.cancel().await;
    assert!(step(&offer).await.is_none());
    assert_eq!(a.profile.pairing_inspect(&renewed).await.unwrap_err(), AppError::PairingExpired);
    assert!(tv.keychain.keys().is_empty());
    a.profile.shutdown().await;
    b.profile.shutdown().await;
}

/// Behaviour 7: a failure after the claim — in the facade (persisting) or in the API's checks
/// (the grant names another e-mail than the account's) — leaves the TV signed out with an empty
/// keychain, deletes its new device on the server and shows a new code; the next pairing works.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failure_after_claim_is_undone() {
    let Some(sshd) = sshd() else { return };
    let server = TestServer::start_with(&pairing_env(&[])).await;
    let url = server.url();
    let (a, _) = phone(&server, &sshd, "fa").await;
    let tv = Tv::open(&url, "ft").await;
    let offer = tv.profile.pairing_start(TV_NAME).unwrap();
    let one_device = || async { a.profile.devices().await.unwrap().len() };

    // Persisting fails (injected).
    let payload = expect_qr(&offer).await;
    offer.fail_after_claim_for_tests();
    approve(&a.profile, &offer, &payload).await;
    assert_eq!(step(&offer).await, Some(PairingStep::Finishing));
    match step(&offer).await {
        Some(PairingStep::Failed(AppError::SecretStore(_))) => {}
        other => panic!("expected the injected failure, got {other:?}"),
    }
    assert_eq!(tv.profile.status().account, AccountState::SignedOut);
    assert!(tv.keychain.keys().is_empty(), "keychain empty: {:?}", tv.keychain.keys());
    assert_eq!(one_device().await, 1, "the TV's new device was deleted");
    let payload = expect_qr(&offer).await;

    // The API refuses the grant (wrong e-mail): the TV deletes its device.
    let approval = a.profile.pairing_inspect(&payload).await.unwrap();
    let code = expect_code(&offer).await;
    approval.check_code(&code).await.unwrap();
    approval.approve_with_email_for_tests("someone-else@example.org").await.unwrap();
    assert_eq!(step(&offer).await, Some(PairingStep::Finishing));
    match step(&offer).await {
        Some(PairingStep::Failed(AppError::ServerMisbehaved(_))) => {}
        other => panic!("expected a refused grant, got {other:?}"),
    }
    assert_eq!(tv.profile.status().account, AccountState::SignedOut);
    assert!(tv.keychain.keys().is_empty());
    assert_eq!(one_device().await, 1);
    let payload = expect_qr(&offer).await;

    // The next pairing works.
    approve(&a.profile, &offer, &payload).await;
    expect_done(&offer).await;
    assert_eq!(one_device().await, 2);
    assert_eq!(tv.keychain.keys(), signed_in_items());
    tv.profile.shutdown().await;
    a.profile.shutdown().await;
}

/// Behaviour 10: the e-mail fallback of a viewer profile creates a viewer device with the same
/// keychain items as a pairing; a full profile's sign-in stays full.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn email_sign_in_declares_the_role() {
    let Some(sshd) = sshd() else { return };
    let server = TestServer::start_with(&pairing_env(&[])).await;
    let url = server.url();
    let (a, mail) = phone(&server, &sshd, "ea").await;
    let tv = Tv::open(&url, "et").await;
    assert_eq!(
        tv.profile.sign_in(&mail, PW.into(), "Bedroom TV").await.unwrap(),
        AccountState::Ready
    );
    assert_eq!(tv.keychain.keys(), signed_in_items(), "the same items as after a pairing");
    let full = device(&url, "ef", false).await;
    assert_eq!(full.profile.sign_in(&mail, PW.into(), "Mac B").await.unwrap(), AccountState::Ready);
    let devices = a.profile.devices().await.unwrap();
    let (_, tv_id) = tv.profile.identity().unwrap();
    let (_, full_id) = full.profile.identity().unwrap();
    let role = |id| devices.iter().find(|d| d.id == id).map(|d| (d.role, d.name.clone())).unwrap();
    assert_eq!(role(tv_id), (DeviceRole::Viewer, Some("Bedroom TV".into())));
    assert_eq!(role(full_id), (DeviceRole::Full, Some("Mac B".into())));
    assert_eq!(devices.iter().find(|d| d.current).unwrap().role, DeviceRole::Full);
    tv.profile.shutdown().await;
    full.profile.shutdown().await;
    a.profile.shutdown().await;
}

/// The FFI shares both halves across threads; their `Debug` shows no secret.
#[test]
fn halves_are_shareable_and_steps_redacted() {
    fn shareable<T: Send + Sync + 'static>() {}
    shareable::<PairingOffer>();
    shareable::<tcore_app::PairingApproval>();
    let qr =
        PairingStep::ShowQr { payload: "TDPAIR1.secret-text".to_owned().into(), expires_at: 7 };
    let code = PairingStep::ShowCode { code: "048213".into() };
    let done = PairingStep::Done {
        state: AccountState::Ready,
        account_email: "someone@example.org".into(),
    };
    let shown = format!("{qr:?} {code:?} {done:?}");
    for secret in ["secret-text", "048213", "someone@example.org"] {
        assert!(!shown.contains(secret), "{shown}");
    }
}
