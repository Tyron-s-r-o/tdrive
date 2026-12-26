// SPDX-License-Identifier: Apache-2.0
//! Web access end to end, against the real `tdrive-server` and a
//! local `sshd` whose SFTP starts in its root (as a Storage Box account's home):
//!
//! - a server without the web app: `Unsupported`, enabling is refused;
//! - with the web app: `Off`; the password is required and checked; enabling installs one key
//!   line, the server verifies a probe at the storage root (then deleted) → `On`;
//! - enabling again replaces the key and removes the old line from the box;
//! - disabling destroys the server's key and removes its line; the drive's own key still works;
//!   disabling again does nothing.

mod common;

use std::path::{Path, PathBuf};

use common::*;
use tcore_app::{AppError, NodeId, WebAccessState};
use tokio::net::TcpListener;

fn home(sshd: &tcore_store::testing::LocalSshd) -> String {
    std::fs::canonicalize(sshd.root()).unwrap().to_string_lossy().into_owned()
}

fn authorized_keys(home: &str) -> PathBuf {
    Path::new(home).join(".ssh").join("authorized_keys")
}

/// The web reader lines in the box's `authorized_keys`.
fn web_lines(home: &str) -> Vec<String> {
    std::fs::read_to_string(authorized_keys(home))
        .unwrap_or_default()
        .lines()
        .filter(|l| l.contains("tdrive-web-reader"))
        .map(str::to_owned)
        .collect()
}

async fn web_server() -> TestServer {
    let port = TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().port();
    let listen = format!("127.0.0.1:{port}");
    let origin = format!("http://localhost:{port}");
    TestServer::start_with(&[
        ("TDRIVE_WEB_APP__ENABLED", "true"),
        ("TDRIVE_WEB_APP__LISTEN", &listen),
        ("TDRIVE_WEB_APP__ORIGIN", &origin),
        ("TDRIVE_WEB_APP__STORAGE_ALLOW_LOOPBACK", "true"),
        ("TDRIVE_WEB_APP__SFTP_CONNECT_TIMEOUT_SECS", "5"),
    ])
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn web_access_needs_the_web_app() {
    let Some(sshd) = sshd_in_root() else { return };
    let server = TestServer::start().await;
    let d = device(&server.url(), "web-off", false).await;
    sign_up(&server, &d, &email(), "pw").await;
    connect(&d, &sshd, None).await;
    let home = home(&sshd);
    assert_eq!(
        d.profile.web_access_state_for_tests(&home).await.unwrap(),
        WebAccessState::Unsupported
    );
    let err = d.profile.enable_web_access_for_tests(Some("pw".into()), &home).await.unwrap_err();
    assert!(matches!(err, AppError::Rejected(ref r) if r.contains("no web app")), "{err}");
    assert!(web_lines(&home).is_empty(), "nothing installed");
    d.profile.disable_web_access_for_tests(&home).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn web_access_on_and_off() {
    let Some(sshd) = sshd_in_root() else { return };
    let server = web_server().await;
    let d = device(&server.url(), "web-on", false).await;
    sign_up(&server, &d, &email(), "pw").await;
    connect(&d, &sshd, None).await;
    let home = home(&sshd);
    let drive = Path::new(&home).join("drive");

    assert_eq!(d.profile.web_access_state_for_tests(&home).await.unwrap(), WebAccessState::Off);
    assert_eq!(
        d.profile.enable_web_access_for_tests(None, &home).await.unwrap_err(),
        AppError::PasswordRequired
    );
    assert_eq!(
        d.profile.enable_web_access_for_tests(Some("nope".into()), &home).await.unwrap_err(),
        AppError::InvalidCredentials
    );
    assert!(web_lines(&home).is_empty());

    d.profile.enable_web_access_for_tests(Some("pw".into()), &home).await.unwrap();
    let state = d.profile.web_access_state_for_tests(&home).await.unwrap();
    assert!(matches!(state, WebAccessState::On { verified_at } if verified_at > 0), "{state:?}");
    let first = web_lines(&home);
    assert_eq!(first.len(), 1, "one key line: {first:?}");
    assert!(first[0].starts_with("ssh-ed25519 "));
    assert!(
        std::fs::read_dir(&drive).unwrap().all(|e| !e
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with("probe-")),
        "the probe is deleted"
    );

    // Again: a new key, the old line gone.
    d.profile.enable_web_access_for_tests(Some("pw".into()), &home).await.unwrap();
    let second = web_lines(&home);
    assert_eq!(second.len(), 1, "{second:?}");
    assert_ne!(second, first, "the key was replaced");
    assert!(matches!(
        d.profile.web_access_state_for_tests(&home).await.unwrap(),
        WebAccessState::On { .. }
    ));

    // Off: the server's key destroyed, its line removed, the drive's own key untouched.
    let before = std::fs::read_to_string(authorized_keys(&home)).unwrap();
    d.profile.disable_web_access_for_tests(&home).await.unwrap();
    assert_eq!(d.profile.web_access_state_for_tests(&home).await.unwrap(), WebAccessState::Off);
    assert!(web_lines(&home).is_empty());
    let after = std::fs::read_to_string(authorized_keys(&home)).unwrap();
    assert_eq!(after, before.replace(&format!("{}\n", second[0]), ""), "only that line removed");
    d.profile.create_folder(NodeId::ROOT, "Still works").await.unwrap();
    let report = d.profile.test_connection().await.unwrap();
    assert!(report.passed(), "{report:?}");
    d.profile.disable_web_access_for_tests(&home).await.unwrap();
}
