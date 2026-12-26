// SPDX-License-Identifier: AGPL-3.0-or-later
//! `tdrive-server` command-line entry point.

use std::path::PathBuf;
use std::process::ExitCode;

use tdrive_server::Config;
use tdrive_server::config::CONFIG_PATH_ENV;

const USAGE: &str = "\
Usage: tdrive-server [COMMAND] [--config <PATH>]

Commands:
  serve         Apply pending migrations and run the HTTP server (default). On a fresh
                instance the secret files are generated; an initialised instance refuses
                to start without them.
  migrate       Apply pending migrations and exit
  healthcheck   Ask the server running with this configuration for /healthz (server.listen);
                exit code 0 when it is healthy, 1 when not. For Docker and scripts.
  init-secrets  Generate the secret files (OPAQUE server setup, HMAC key) and exit.
                Never overwrites existing files.
  relay keygen  Push-relay role: create the relay's X25519 key file (relay.secret_key_file)
                and print its public key (build it into the app). Never overwrites.
  relay public-key
                Print the relay's public key.
  relay add-installation
                Register a self-hosted installation; prints its id and secret once (give them
                to its operator for push.relay_installation_id / push.relay_secret_file).
  relay disable-installation <id>
                Stop accepting wake-ups from an installation.
  shares disable <share id> --reason <code>
                Take a share link down (public requests answer 451). Codes: illegal_content,
                copyright, malware, abuse, terms, legal_order, other.
  shares enable <share id>
                Undo a takedown made by mistake (not for revoked or expired links).
  shares show <share id>
                State, kind, times, account and number of reports (never keys or the record).
  shares reports [--since <days>] [--share <share id>]
                List reports, newest first.
  shares block-account <account id> --reason <code>
  shares unblock-account <account id>
                Refuse new links of an account and answer 451 for its live links (repeat abuse).
                <share id> is the id in the link (22 characters) or 32 hex digits.
  admin init-token
                Create the admin API token file (admin.token_file, mode 0600) and print the
                token once (for the web panel's config). Never overwrites.

Options:
  -c, --config <PATH>  TOML configuration file (or set TDRIVE_CONFIG)
  -h, --help           Print this help
  -V, --version        Print the version

Every setting can be overridden with TDRIVE_<SECTION>__<KEY>, e.g.
TDRIVE_SERVER__LISTEN=0.0.0.0:8080 or TDRIVE_DATABASE__PATH=/data/tdrive.sqlite3.

Licence: AGPL-3.0-or-later. If you run a modified version for other people, offer them its
source: set server.source_url.";

enum Command {
    Serve,
    Migrate,
    Healthcheck,
    InitSecrets,
    RelayKeygen,
    RelayPublicKey,
    RelayAddInstallation,
    RelayDisableInstallation(String),
    Shares(tdrive_server::shares::cli::Command),
    AdminInitToken,
}

enum Invocation {
    Run { command: Command, config: Option<PathBuf> },
    Help,
    Version,
}

fn parse_args(args: impl IntoIterator<Item = String>) -> Result<Invocation, String> {
    let mut command = None;
    let mut config = None;
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => return Ok(Invocation::Help),
            "-V" | "--version" => return Ok(Invocation::Version),
            "-c" | "--config" => {
                let path = args.next().ok_or("--config needs a path")?;
                config = Some(PathBuf::from(path));
            }
            "serve" if command.is_none() => command = Some(Command::Serve),
            "migrate" if command.is_none() => command = Some(Command::Migrate),
            "healthcheck" if command.is_none() => command = Some(Command::Healthcheck),
            "init-secrets" if command.is_none() => command = Some(Command::InitSecrets),
            "relay" if command.is_none() => {
                command = Some(match args.next().as_deref() {
                    Some("keygen") => Command::RelayKeygen,
                    Some("public-key") => Command::RelayPublicKey,
                    Some("add-installation") => Command::RelayAddInstallation,
                    Some("disable-installation") => Command::RelayDisableInstallation(
                        args.next().ok_or("disable-installation needs an id")?,
                    ),
                    _ => return Err(
                        "relay needs keygen, public-key, add-installation or disable-installation"
                            .into(),
                    ),
                });
            }
            "admin" if command.is_none() => {
                command = Some(match args.next().as_deref() {
                    Some("init-token") => Command::AdminInitToken,
                    _ => return Err("admin needs init-token".into()),
                });
            }
            "shares" if command.is_none() => {
                let mut rest = Vec::new();
                while let Some(a) = args.next() {
                    match a.as_str() {
                        "-c" | "--config" => {
                            config =
                                Some(PathBuf::from(args.next().ok_or("--config needs a path")?));
                        }
                        other if other.starts_with("--config=") => {
                            config = Some(PathBuf::from(&other["--config=".len()..]));
                        }
                        _ => rest.push(a),
                    }
                }
                command = Some(Command::Shares(tdrive_server::shares::cli::parse(
                    &mut rest.into_iter(),
                )?));
            }
            other => {
                if let Some(path) = other.strip_prefix("--config=") {
                    config = Some(PathBuf::from(path));
                } else {
                    return Err(format!("unexpected argument: {other}"));
                }
            }
        }
    }
    Ok(Invocation::Run { command: command.unwrap_or(Command::Serve), config })
}

#[tokio::main]
async fn main() -> ExitCode {
    let (command, config_path) = match parse_args(std::env::args().skip(1)) {
        Ok(Invocation::Run { command, config }) => (command, config),
        Ok(Invocation::Help) => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Ok(Invocation::Version) => {
            println!("tdrive-server {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        Err(message) => {
            eprintln!("error: {message}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };

    let config_path = config_path.or_else(|| std::env::var_os(CONFIG_PATH_ENV).map(PathBuf::from));
    let config = match Config::load(config_path.as_deref()) {
        Ok(config) => config,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::from(78); // EX_CONFIG
        }
    };

    if matches!(command, Command::Healthcheck) {
        return match tdrive_server::healthcheck::check(
            config.server.listen,
            tdrive_server::healthcheck::TIMEOUT,
        ) {
            Ok(()) => {
                println!("ok");
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("unhealthy: {err:#}");
                ExitCode::FAILURE
            }
        };
    }

    if let Err(err) = tdrive_server::telemetry::init(&config.log) {
        eprintln!("error: cannot initialise logging: {err:#}");
        return ExitCode::from(78);
    }

    let result = match command {
        Command::Serve => tdrive_server::run(config).await,
        Command::Migrate => tdrive_server::migrate_only(&config).await,
        Command::Healthcheck => unreachable!("handled above"),
        Command::InitSecrets => tdrive_server::secrets::init_files(&config.secrets).map(|()| {
            println!(
                "wrote {} and {}; back them up separately from the database",
                config.secrets.opaque_server_setup.display(),
                config.secrets.server_hmac_key.display()
            );
        }),
        Command::RelayKeygen => {
            tdrive_server::push::relay::generate_identity(&config.relay.secret_key_file).map(|pk| {
                println!(
                    "wrote {}; relay public key (build into the app): {pk}",
                    config.relay.secret_key_file.display()
                );
            })
        }
        Command::RelayPublicKey => {
            tdrive_server::push::relay::load_identity(&config.relay.secret_key_file).map(|id| {
                println!("{}", tdrive_server::crypto::b64(id.public_key().as_bytes()));
            })
        }
        Command::RelayAddInstallation => {
            tdrive_server::relay_add_installation(&config).await.map(|(id, secret)| {
                println!("installation id: {id}\ninstallation secret (shown once): {secret}");
            })
        }
        Command::Shares(cmd) => tdrive_server::shares_command(&config, cmd).await.map(|out| {
            println!("{out}");
        }),
        Command::AdminInitToken => tdrive_server::admin_init_token(&config).map(|token| {
            println!(
                "wrote {}\nadmin API token (shown once; put it in the web panel's config): {}",
                config.admin.token_file.display(),
                token.as_str()
            );
        }),
        Command::RelayDisableInstallation(id) => {
            tdrive_server::relay_disable_installation(&config, &id).await.map(|()| {
                println!("installation {id} disabled");
            })
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            tracing::error!(error = format!("{err:#}"), "fatal error");
            ExitCode::FAILURE
        }
    }
}
