// SPDX-License-Identifier: Apache-2.0
//! Smoke test of a tdrive-server through `tcore-api`: signs up, logs in from a second device
//! (both named once their ids are known), submits one sealed op from the first and receives it on
//! the second over the WebSocket feed, reads the session's expiry, and signs both devices out.
//!
//! ```sh
//! # a local development server (email.mode = "log" prints codes to its stdout)
//! TDRIVE_SERVER__PUBLIC_URL=http://localhost:8080 tdrive-server serve > server.out &
//! cargo run --release -p tcore-api --example smoke -- --server http://127.0.0.1:8080 --code-file server.out
//! ```
//!
//! Without `--code-file` the e-mailed code is read from standard input. The real suite-1 Argon2
//! parameters are used (256 MiB; build with `--release`). The example refuses any server that is
//! not on a loopback address unless `--allow-remote` is given. Nothing secret is printed.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use tcore_api::{
    ApiClient, CancelToken, ClientConfig, ClientIdentity, ConnectionState, DeviceInfo, FeedEvent,
    FeedObserver, FeedOptions, MemorySessionStore, NewOp, OpId, Password, Platform, ServerUrl,
};
use tcore_crypto::{OsRandom, SecureRandom};
use tcore_format::envelope::{self, ObjectContext};

const USAGE: &str =
    "usage: smoke [--server URL] [--allow-remote] [--email ADDRESS] [--code-file SERVER_STDOUT]";

struct Args {
    server: String,
    allow_remote: bool,
    email: Option<String>,
    code_file: Option<PathBuf>,
}

fn parse_args() -> Result<Args, String> {
    let mut args = Args {
        server: "http://127.0.0.1:8080".to_owned(),
        allow_remote: false,
        email: None,
        code_file: None,
    };
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--server" => args.server = it.next().ok_or("--server needs a URL")?,
            "--allow-remote" => args.allow_remote = true,
            "--email" => args.email = Some(it.next().ok_or("--email needs an address")?),
            "--code-file" => {
                args.code_file = Some(it.next().ok_or("--code-file needs a path")?.into());
            }
            "-h" | "--help" => return Err(USAGE.to_owned()),
            other => return Err(format!("unexpected argument {other}\n{USAGE}")),
        }
    }
    Ok(args)
}

struct PrintStates;

impl FeedObserver for PrintStates {
    fn connection_state_changed(&self, state: &ConnectionState) {
        println!("  feed: {state:?}");
    }
}

fn random_hex(len: usize) -> String {
    let mut bytes = vec![0u8; len];
    OsRandom.fill(&mut bytes).expect("OS random source");
    bytes.iter().fold(String::new(), |mut out, b| {
        use std::fmt::Write;
        let _ = write!(out, "{b:02x}");
        out
    })
}

async fn read_code(args: &Args, email: &str) -> Result<String, String> {
    let Some(path) = &args.code_file else {
        println!("enter the 8-digit code mailed to {email}:");
        let mut line = String::new();
        std::io::stdin().read_line(&mut line).map_err(|e| e.to_string())?;
        return Ok(line.trim().to_owned());
    };
    for _ in 0..600 {
        let text = std::fs::read_to_string(path).unwrap_or_default();
        let code = text
            .split("----- tdrive-server development mail -----")
            .filter(|block| block.contains(&format!("To: {email}\n")))
            .filter_map(|block| {
                block
                    .split_whitespace()
                    .find(|w| {
                        w.len() == 9
                            && w.ends_with('.')
                            && w[..8].bytes().all(|b| b.is_ascii_digit())
                    })
                    .map(|w| w[..8].to_owned())
            })
            .last();
        if let Some(code) = code {
            return Ok(code);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    Err(format!("no code for {email} in {}", path.display()))
}

#[allow(clippy::too_many_lines)] // a linear script of the whole flow
async fn run(args: Args) -> Result<(), String> {
    let server = ServerUrl::parse(&args.server).map_err(|e| e.to_string())?;
    if !server.is_loopback() && !args.allow_remote {
        return Err(format!(
            "refusing to run against {} (not a loopback address); pass --allow-remote to test a deployed server",
            server.host()
        ));
    }
    let config = |platform| {
        ClientConfig::new(server.clone(), ClientIdentity::new(platform, "0.0.1").expect("version"))
    };
    let mac = ApiClient::new(config(Platform::Macos), Arc::new(MemorySessionStore::new()))
        .map_err(|e| e.to_string())?;
    let phone = ApiClient::new(config(Platform::Ios), Arc::new(MemorySessionStore::new()))
        .map_err(|e| e.to_string())?;
    let cancel = CancelToken::new();
    let e = |e: tcore_api::ApiError| e.to_string();

    let meta = mac.server_meta(&cancel).await.map_err(e)?;
    println!(
        "server {} (instance {}, signup {})",
        meta.server_version, meta.instance_id, meta.signup
    );

    let email =
        args.email.clone().unwrap_or_else(|| format!("smoke-{}@example.org", random_hex(4)));
    let password =
        Password::new(std::env::var("TDRIVE_SMOKE_PASSWORD").unwrap_or_else(|_| random_hex(16)))
            .map_err(e)?;
    mac.signup_start(&email, &cancel).await.map_err(e)?;
    let code = read_code(&args, &email).await?;
    let ticket = mac.signup_verify(&email, &code, &cancel).await.map_err(e)?;
    println!("signup ticket for account {}", ticket.account_id);
    let started = std::time::Instant::now();
    let up = mac
        .signup_complete(
            ticket,
            &password,
            &DeviceInfo::new(Platform::Macos, "0.0.1").with_display_name("smoke Mac"),
            &cancel,
        )
        .await
        .map_err(e)?;
    println!(
        "signed up: device {} (OPAQUE registration + keys in {:?}); recovery phrase generated, not shown",
        up.device_id,
        started.elapsed()
    );
    if let Some(err) = &up.device_name_error {
        return Err(format!("device name not set: {err}"));
    }

    let started = std::time::Instant::now();
    let device = DeviceInfo::new(Platform::Ios, "0.0.1").with_display_name("smoke Phone");
    let second = phone.login(&email, &password, &device, &cancel).await.map_err(e)?;
    if !second.master_key.ct_eq(&up.master_key) {
        return Err("the second device unwrapped a different master key".to_owned());
    }
    println!(
        "second device {} logged in in {:?}; master key unwrapped and matches",
        second.device_id,
        started.elapsed()
    );
    let devices = mac.devices(&cancel).await.map_err(e)?;
    let mk = up.master_key.metadata_key();
    let mut names: Vec<String> =
        devices.iter().filter_map(|d| mac.open_device_name(&mk, d)).collect();
    names.sort();
    if names != ["smoke Mac", "smoke Phone"] {
        return Err(format!("device names do not open: {names:?}"));
    }
    println!("both device names sealed for their ids and readable by the other device");

    let options = FeedOptions::default();
    let mut feed =
        phone.subscribe(second.op_log.head, options, Some(Arc::new(PrintStates))).map_err(e)?;

    let op_id = OpId::random(&mut OsRandom).map_err(|err| err.to_string())?;
    let plaintext = format!("smoke op {}", random_hex(4));
    let context = ObjectContext::Op { account: up.account_id, device: up.device_id, op: op_id };
    let sealed = envelope::seal(
        &up.master_key.metadata_key(),
        &context,
        plaintext.as_bytes(),
        &mut OsRandom,
    )
    .map_err(|err| err.to_string())?;
    let outcome = mac
        .submit_ops(&[NewOp { client_op_id: op_id, payload: sealed }], None, &cancel)
        .await
        .map_err(e)?;
    println!("submitted op {op_id} → seq {}", outcome.acks[0].seq);

    let received = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            match feed.next().await {
                Some(FeedEvent::Ops(batch)) => return Ok(batch),
                Some(FeedEvent::Ended(end)) => return Err(format!("feed ended: {end:?}")),
                Some(other) => println!("  event: {other:?}"),
                None => return Err("feed closed".to_owned()),
            }
        }
    })
    .await
    .map_err(|_| "no op within 30 s".to_owned())??;
    let op = received
        .ops
        .iter()
        .find(|o| o.client_op_id == op_id)
        .ok_or("received ops do not include ours")?;
    let context =
        ObjectContext::Op { account: second.account_id, device: op.device_id, op: op.client_op_id };
    let opened = envelope::open(&second.master_key.metadata_key(), &context, &op.payload)
        .map_err(|err| format!("op does not open on the second device: {err}"))?;
    if opened != plaintext.as_bytes() {
        return Err("op content differs".to_owned());
    }
    println!("second device received seq {} over the WebSocket and opened it", op.seq);

    feed.shutdown().await;
    let session = mac.server_session(&cancel).await.map_err(e)?;
    println!(
        "session expires at {} (unix; TDrive-Session-Expires {:?})",
        session.expires_at,
        mac.session_expires_at()
    );
    let removed = mac.logout_all(&cancel).await.map_err(e)?;
    println!("signed out everywhere: {removed} devices removed");
    println!("smoke OK");
    Ok(())
}

#[tokio::main]
async fn main() -> std::process::ExitCode {
    let args = match parse_args() {
        Ok(args) => args,
        Err(message) => {
            eprintln!("{message}");
            return std::process::ExitCode::from(2);
        }
    };
    match run(args).await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("smoke FAILED: {message}");
            std::process::ExitCode::FAILURE
        }
    }
}
