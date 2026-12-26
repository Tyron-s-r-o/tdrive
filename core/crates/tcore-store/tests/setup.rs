// SPDX-License-Identifier: Apache-2.0
//! Account set-up: host-key probing and key installation.
//!
//! - Against the local `sshd` (key bootstrap instead of a password, because the system `sshd`
//!   would want the user's real password): `install-ssh-key` is unknown there, so the SFTP
//!   append path runs; the installed key then opens a store.
//! - Against an in-process SSH server (`russh::server`) that accepts a password and implements
//!   `install-ssh-key` the way the Storage Box documents it: the password path and the command
//!   path. A real Storage Box was not used for this (the test sub-account must not be changed).

use std::sync::{Arc, Mutex};
use std::time::Duration;

use russh::keys::ssh_key::private::{Ed25519Keypair, KeypairData};
use russh::keys::{HashAlg, PrivateKey};
use russh::server::{Auth, Handler, Msg, Session};
use russh::{Channel, ChannelId};
use tcore_store::sftp::{
    HostKeyPolicy, KeyInstallAuth, KeyInstallMethod, ProbeStage, SftpConfig, SftpKey, SftpStore,
    install_public_key, probe_host_key,
};
use tcore_store::testing::LocalSshd;
use tcore_store::{BlobPath, BlobStore, Lane, StoreError};
use zeroize::Zeroizing;

fn sshd() -> Option<LocalSshd> {
    match LocalSshd::start() {
        Ok(s) => Some(s),
        Err(reason) => {
            eprintln!("SKIPPED: local sshd unavailable: {reason}");
            None
        }
    }
}

#[tokio::test]
async fn probe_reports_the_host_key_and_the_failing_stage() {
    let Some(sshd) = sshd() else { return };
    let mut cfg = sshd.config("");
    cfg.host_key = HostKeyPolicy::TrustOnFirstUse;
    let probe = probe_host_key(&cfg).await.expect("probe");
    assert_eq!(probe.fingerprint, sshd.host_fingerprint());
    // A pinned, different key is refused at the handshake.
    cfg.host_key =
        HostKeyPolicy::Pinned(vec!["SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into()]);
    let (stage, err) = probe_host_key(&cfg).await.expect_err("mismatch");
    assert_eq!(stage, ProbeStage::Handshake);
    assert!(matches!(err, StoreError::HostKeyMismatch { .. }), "{err:?}");
    // Nothing listens: the connect stage fails.
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    cfg.port = port;
    cfg.connect_timeout = Duration::from_secs(2);
    let (stage, _) = probe_host_key(&cfg).await.expect_err("nothing listens");
    assert_eq!(stage, ProbeStage::Connect);
}

#[tokio::test]
async fn installs_a_new_key_over_sftp_when_the_command_is_unknown() {
    let Some(sshd) = sshd() else { return };
    let new_key = SftpKey::ed25519_from_seed(&[42; 32], "tdrive device").unwrap();
    let home = std::fs::canonicalize(sshd.root()).unwrap().to_string_lossy().into_owned();
    // Before: the new key is not accepted.
    let store = SftpStore::new(sshd.config(""), new_key.clone()).unwrap();
    assert_eq!(store.connect().await.err(), Some(StoreError::AuthFailed));
    store.shutdown().await;
    // An unpinned host key is refused before any credential is sent.
    let mut tofu = sshd.config("");
    tofu.host_key = HostKeyPolicy::TrustOnFirstUse;
    let line = new_key.public_key_openssh().unwrap();
    assert!(matches!(
        install_public_key(&tofu, KeyInstallAuth::Key(sshd.key()), &line, &home).await,
        Err(StoreError::InvalidArgument(_))
    ));
    // Install (bootstrap key in place of the box password), twice: idempotent.
    let m = install_public_key(&sshd.config(""), KeyInstallAuth::Key(sshd.key()), &line, &home)
        .await
        .unwrap();
    assert_eq!(m, KeyInstallMethod::SftpAppend);
    let m = install_public_key(&sshd.config(""), KeyInstallAuth::Key(sshd.key()), &line, &home)
        .await
        .unwrap();
    assert_eq!(m, KeyInstallMethod::AlreadyPresent);
    let text = std::fs::read_to_string(sshd.root().join(".ssh/authorized_keys")).unwrap();
    assert_eq!(text.lines().count(), 1, "{text}");
    // After: the new key opens a store.
    let store = SftpStore::new(sshd.config("data"), new_key).unwrap();
    store.connect().await.expect("new key works");
    store.stat(Lane::Interactive, &BlobPath::root()).await.unwrap();
    store.shutdown().await;
    assert!(
        install_public_key(&sshd.config(""), KeyInstallAuth::Key(sshd.key()), "garbage", &home)
            .await
            .is_err(),
        "malformed key line"
    );
}

// ------------------------------------------------------------------------------------------
// In-process SSH server with password authentication and `install-ssh-key`.

#[derive(Clone, Default)]
struct Seen {
    command: Arc<Mutex<Option<String>>>,
    stdin: Arc<Mutex<Vec<u8>>>,
    passwords: Arc<Mutex<Vec<String>>>,
}

struct BoxLike {
    seen: Seen,
}

#[allow(
    clippy::unused_async_trait_impl,
    reason = "russh's handler methods are async; these need no await"
)]
impl Handler for BoxLike {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        self.seen.passwords.lock().unwrap().push(password.to_owned());
        Ok(if user == "u1" && password == "correct horse" { Auth::Accept } else { Auth::reject() })
    }

    async fn channel_open_session(
        &mut self,
        _channel: Channel<Msg>,
        reply: russh::server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        *self.seen.command.lock().unwrap() = Some(String::from_utf8_lossy(data).into_owned());
        session.channel_success(channel)?;
        Ok(())
    }

    async fn data(
        &mut self,
        _channel: ChannelId,
        data: &[u8],
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.seen.stdin.lock().unwrap().extend_from_slice(data);
        Ok(())
    }

    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let ok = self.seen.command.lock().unwrap().as_deref() == Some("install-ssh-key");
        session.exit_status_request(channel, if ok { 0 } else { 8 })?;
        session.eof(channel)?;
        session.close(channel)?;
        Ok(())
    }
}

async fn box_like_server() -> (u16, String, Seen) {
    let host =
        PrivateKey::new(KeypairData::Ed25519(Ed25519Keypair::from_seed(&[9; 32])), "host").unwrap();
    let fingerprint = host.public_key().fingerprint(HashAlg::Sha256).to_string();
    let config = Arc::new(russh::server::Config {
        keys: vec![host],
        auth_rejection_time: Duration::from_millis(10),
        ..Default::default()
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Seen::default();
    let shared = seen.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let handler = BoxLike { seen: shared.clone() };
            let config = Arc::clone(&config);
            tokio::spawn(async move {
                if let Ok(session) = russh::server::run_stream(config, stream, handler).await {
                    let _ = session.await;
                }
            });
        }
    });
    (port, fingerprint, seen)
}

#[tokio::test]
async fn installs_with_the_password_through_install_ssh_key() {
    let (port, fingerprint, seen) = box_like_server().await;
    let mut cfg = SftpConfig::new("127.0.0.1", "u1");
    cfg.port = port;
    cfg.host_key = HostKeyPolicy::TrustOnFirstUse;
    cfg.connect_timeout = Duration::from_secs(5);
    let probe = probe_host_key(&cfg).await.expect("probe");
    assert_eq!(probe.fingerprint, fingerprint);
    cfg.host_key = HostKeyPolicy::Pinned(vec![probe.fingerprint]);
    let key = SftpKey::ed25519_from_seed(&[3; 32], "tdrive device").unwrap();
    let line = key.public_key_openssh().unwrap();

    let wrong = install_public_key(
        &cfg,
        KeyInstallAuth::Password(Zeroizing::new("wrong".into())),
        &line,
        "",
    )
    .await;
    assert_eq!(wrong.err(), Some(StoreError::AuthFailed));

    let method = install_public_key(
        &cfg,
        KeyInstallAuth::Password(Zeroizing::new("correct horse".into())),
        &line,
        "",
    )
    .await
    .expect("install");
    assert_eq!(method, KeyInstallMethod::InstallCommand);
    assert_eq!(seen.command.lock().unwrap().as_deref(), Some("install-ssh-key"));
    assert_eq!(String::from_utf8(seen.stdin.lock().unwrap().clone()).unwrap(), format!("{line}\n"));
    assert!(seen.passwords.lock().unwrap().contains(&"correct horse".to_owned()));
    // The debug form never shows the password.
    let dbg = format!("{:?}", KeyInstallAuth::Password(Zeroizing::new("correct horse".into())));
    assert!(!dbg.contains("horse"));
}
