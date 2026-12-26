// SPDX-License-Identifier: Apache-2.0
//! The profile sends its install secret at sign-up and sign-in: the same app install signing in
//! again (re-install, lost container) replaces its earlier device instead of adding one.

mod common;

use std::sync::Arc;

use common::*;
use tcore_app::{AccountState, InstallSecret, MemorySecretStore, Profile, SecretStore};

const PW: &str = "install secret password";

async fn install(server: &str, tag: &str, secret: Option<[u8; 32]>) -> Device {
    let dir = scratch(tag);
    let secrets: Arc<dyn SecretStore> = Arc::new(MemorySecretStore::new());
    let mut config = config(server, false);
    config.install_secret = secret.map(|s| InstallSecret::from_bytes(&s).unwrap());
    let profile = Profile::open(&dir, config, Arc::clone(&secrets)).await.unwrap();
    Device { profile, dir, secrets }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_same_install_signing_in_again_replaces_its_device() {
    let server = TestServer::start().await;
    let url = server.url();
    let mail = email();
    let mac = [1u8; 32];

    let a = install(&url, "install-a", Some(mac)).await;
    sign_up(&server, &a, &mail, PW).await;
    assert_eq!(a.profile.devices().await.unwrap().len(), 1);

    // the app was re-installed: a new container, the same install secret from the Keychain
    let again = install(&url, "install-a-again", Some(mac)).await;
    let state = again.profile.sign_in(&mail, PW.into(), "Mac").await.unwrap();
    assert_eq!(state, AccountState::NeedsStorage);
    let devices = again.profile.devices().await.unwrap();
    assert_eq!(devices.len(), 1, "{devices:?}");
    assert!(devices[0].current);

    // another install and an old client without a secret each add a device
    let phone = install(&url, "install-phone", Some([2u8; 32])).await;
    phone.profile.sign_in(&mail, PW.into(), "iPhone").await.unwrap();
    let old = install(&url, "install-old", None).await;
    old.profile.sign_in(&mail, PW.into(), "Old").await.unwrap();
    assert_eq!(again.profile.devices().await.unwrap().len(), 3);

    for d in [&a, &again, &phone, &old] {
        d.profile.shutdown().await;
    }
}
