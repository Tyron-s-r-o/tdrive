// SPDX-License-Identifier: AGPL-3.0-or-later
//! Migrations apply cleanly on an empty database and the schema enforces its invariants.

use sqlx::SqlitePool;
use tdrive_server::config::DatabaseConfig;
use tdrive_server::db;

const EXPECTED_TABLES: &[&str] = &[
    "accounts",
    "auth_tickets",
    "devices",
    "email_challenges",
    "gateway_credentials",
    "gateway_daily_bytes",
    "gateway_upload_blobs",
    "gateway_uploads",
    "key_bundles",
    "managed_slots",
    "op_log",
    "push_tokens",
    "relay_installations",
    "server_meta",
    "sessions",
    "share_account_blocks",
    "share_egress_daily",
    "share_readers",
    "share_reports",
    "share_tombstones",
    "shares",
    "snapshots",
    "space_box_keys",
    "space_inbox",
    "space_invites",
    "space_joins",
    "space_log",
    "space_members",
    "space_subaccounts",
    "spaces",
    "storage_connections",
    "upload_tokens",
    "web_credentials", // 0010
    "web_readers",     // 0010
];

async fn user_tables(pool: &SqlitePool) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT name FROM sqlite_master WHERE type = 'table' \
         AND name NOT LIKE 'sqlite_%' AND name <> '_sqlx_migrations' ORDER BY name",
    )
    .fetch_all(pool)
    .await
    .unwrap()
}

fn file_config(dir: &tempfile::TempDir) -> DatabaseConfig {
    DatabaseConfig {
        // nested directory: connect() must create it
        path: dir.path().join("data").join("tdrive.sqlite3"),
        ..DatabaseConfig::default()
    }
}

#[tokio::test]
async fn migrations_apply_cleanly_on_an_empty_database() {
    let dir = tempfile::tempdir().unwrap();
    let pool = db::connect(&file_config(&dir)).await.unwrap();
    assert!(user_tables(&pool).await.is_empty(), "fresh database must be empty");

    db::migrate(&pool).await.expect("migrations apply");

    assert_eq!(user_tables(&pool).await, EXPECTED_TABLES);

    let applied: Vec<i64> = sqlx::query_scalar(
        "SELECT version FROM _sqlx_migrations WHERE success = 1 ORDER BY version",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    let embedded: Vec<i64> = db::MIGRATOR.iter().map(|m| m.version).collect();
    assert!(!embedded.is_empty());
    assert_eq!(applied, embedded);

    let integrity: String =
        sqlx::query_scalar("PRAGMA integrity_check").fetch_one(&pool).await.unwrap();
    assert_eq!(integrity, "ok");
    let fk_violations = sqlx::query("PRAGMA foreign_key_check").fetch_all(&pool).await.unwrap();
    assert!(fk_violations.is_empty());

    let journal_mode: String =
        sqlx::query_scalar("PRAGMA journal_mode").fetch_one(&pool).await.unwrap();
    assert_eq!(journal_mode, "wal");
    let foreign_keys: i64 =
        sqlx::query_scalar("PRAGMA foreign_keys").fetch_one(&pool).await.unwrap();
    assert_eq!(foreign_keys, 1);
    let synchronous: i64 = sqlx::query_scalar("PRAGMA synchronous").fetch_one(&pool).await.unwrap();
    assert_eq!(synchronous, 2, "synchronous must be FULL");
}

#[tokio::test]
async fn migrations_are_idempotent_across_restarts() {
    let dir = tempfile::tempdir().unwrap();
    let config = file_config(&dir);

    let pool = db::connect(&config).await.unwrap();
    db::migrate(&pool).await.unwrap();
    db::migrate(&pool).await.expect("second run is a no-op");
    pool.close().await;

    let pool = db::connect(&config).await.unwrap();
    db::migrate(&pool).await.expect("run after reopen is a no-op");
    assert_eq!(user_tables(&pool).await, EXPECTED_TABLES);
}

#[tokio::test]
async fn migrations_apply_on_in_memory_database() {
    let pool = db::connect_in_memory().await.unwrap();
    db::migrate(&pool).await.unwrap();
    assert_eq!(user_tables(&pool).await, EXPECTED_TABLES);
}

#[tokio::test]
async fn schema_enforces_idempotency_foreign_keys_and_cascades() {
    let pool = db::connect_in_memory().await.unwrap();
    db::migrate(&pool).await.unwrap();

    let account = [1u8; 16];
    let device = [2u8; 16];
    sqlx::query(
        "INSERT INTO accounts (id, email, email_verified_at, opaque_suite, opaque_record, created_at, updated_at) \
         VALUES (?, 'a@example.org', 0, 1, x'00', 0, 0)",
    )
    .bind(&account[..])
    .execute(&pool)
    .await
    .unwrap();

    let insert_op = |seq: i64, client_op_id: [u8; 16], account: [u8; 16]| {
        sqlx::query(
            "INSERT INTO op_log (account_id, seq, device_id, client_op_id, payload_hash, payload_ct, received_at) \
             VALUES (?, ?, ?, ?, zeroblob(32), x'01', 0)",
        )
        .bind(account.to_vec())
        .bind(seq)
        .bind(device.to_vec())
        .bind(client_op_id.to_vec())
        .execute(&pool)
    };

    insert_op(1, [9u8; 16], account).await.expect("first op");
    assert!(
        insert_op(2, [9u8; 16], account).await.is_err(),
        "duplicate client_op_id must be rejected"
    );
    assert!(insert_op(1, [8u8; 16], account).await.is_err(), "duplicate seq must be rejected");
    assert!(insert_op(1, [7u8; 16], [3u8; 16]).await.is_err(), "unknown account must be rejected");

    sqlx::query("DELETE FROM accounts WHERE id = ?")
        .bind(&account[..])
        .execute(&pool)
        .await
        .unwrap();
    let remaining: i64 =
        sqlx::query_scalar("SELECT count(*) FROM op_log").fetch_one(&pool).await.unwrap();
    assert_eq!(remaining, 0, "deleting an account cascades to its op log");
}

/// Forward-only upgrade on a copy of the previous schema: build a database at the previous
/// migration with representative data, copy it (as an operator's pre-upgrade backup would),
/// apply the remaining migrations to the copy, and check that the data survived, the original
/// is untouched, and an edited migration would be refused.
#[tokio::test]
async fn upgrade_from_the_previous_schema_on_a_copy_keeps_data() {
    let dir = tempfile::tempdir().unwrap();
    let versions: Vec<i64> = db::MIGRATOR.iter().map(|m| m.version).collect();
    assert!(versions.len() >= 2, "there is a previous schema");
    let previous = versions[versions.len() - 2];

    let old = DatabaseConfig { path: dir.path().join("old.sqlite3"), ..DatabaseConfig::default() };
    let pool = db::connect(&old).await.unwrap();
    db::MIGRATOR.run_to(previous, &pool).await.unwrap();
    sqlx::query(
        "INSERT INTO accounts (id, email, email_verified_at, opaque_suite, opaque_record, op_head_seq, op_bytes, created_at, updated_at) \
         VALUES (x'01010101010101010101010101010101', 'u@example.org', 1, 1, x'00', 2, 2, 1, 1)",
    )
    .execute(&pool)
    .await
    .unwrap();
    for seq in 1..=2 {
        sqlx::query(
            "INSERT INTO op_log (account_id, seq, device_id, client_op_id, payload_hash, payload_ct, received_at) \
             VALUES (x'01010101010101010101010101010101', ?, x'02020202020202020202020202020202', randomblob(16), zeroblob(32), x'aa', 1)",
        )
        .bind(seq)
        .execute(&pool)
        .await
        .unwrap();
    }
    let copy = dir.path().join("copy.sqlite3");
    sqlx::query("VACUUM INTO ?").bind(copy.display().to_string()).execute(&pool).await.unwrap();
    pool.close().await;

    let pool =
        db::connect(&DatabaseConfig { path: copy, ..DatabaseConfig::default() }).await.unwrap();
    db::migrate(&pool).await.expect("pending migrations apply on the copy");
    let heads: i64 =
        sqlx::query_scalar("SELECT op_head_seq FROM accounts").fetch_one(&pool).await.unwrap();
    let ops: i64 =
        sqlx::query_scalar("SELECT count(*) FROM op_log").fetch_one(&pool).await.unwrap();
    assert_eq!((heads, ops), (2, 2));
    let applied: Vec<i64> =
        sqlx::query_scalar("SELECT version FROM _sqlx_migrations ORDER BY version")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(applied, versions);
    let integrity: String =
        sqlx::query_scalar("PRAGMA integrity_check").fetch_one(&pool).await.unwrap();
    assert_eq!(integrity, "ok");

    // an applied migration whose text changed is refused (checksum)
    sqlx::query("UPDATE _sqlx_migrations SET checksum = x'00' WHERE version = ?")
        .bind(previous)
        .execute(&pool)
        .await
        .unwrap();
    assert!(db::migrate(&pool).await.is_err(), "edited migration must be refused");
    pool.close().await;

    let pool = db::connect(&old).await.unwrap();
    let applied: i64 =
        sqlx::query_scalar("SELECT count(*) FROM _sqlx_migrations").fetch_one(&pool).await.unwrap();
    assert_eq!(
        applied,
        i64::try_from(versions.len()).unwrap() - 1,
        "the original stays at the previous schema"
    );
}

/// Secrets live outside the database; an initialised instance refuses to start without them
/// or with different ones.
#[tokio::test]
async fn secrets_are_generated_once_and_required_afterwards() {
    use tdrive_server::config::SecretsConfig;
    use tdrive_server::secrets;
    let dir = tempfile::tempdir().unwrap();
    let pool = db::connect(&file_config(&dir)).await.unwrap();
    db::migrate(&pool).await.unwrap();
    let config = SecretsConfig {
        opaque_server_setup: dir.path().join("secrets/setup.bin"),
        server_hmac_key: dir.path().join("secrets/hmac.key"),
        ..SecretsConfig::default()
    };
    secrets::load_or_init(&config, &pool).await.expect("fresh instance generates");
    assert!(config.opaque_server_setup.exists() && config.server_hmac_key.exists());
    secrets::load_or_init(&config, &pool).await.expect("restart with the same files");

    // missing file → refuse (do not silently regenerate)
    let moved = dir.path().join("setup.moved");
    std::fs::rename(&config.opaque_server_setup, &moved).unwrap();
    let err = secrets::load_or_init(&config, &pool).await.unwrap_err();
    assert!(format!("{err:#}").contains("missing"), "{err:#}");
    assert!(!config.opaque_server_setup.exists(), "nothing was generated");

    // different files → refuse
    let other = SecretsConfig {
        opaque_server_setup: dir.path().join("other/setup.bin"),
        server_hmac_key: dir.path().join("other/hmac.key"),
        ..SecretsConfig::default()
    };
    secrets::init_files(&other).unwrap();
    let mixed = SecretsConfig {
        opaque_server_setup: other.opaque_server_setup.clone(),
        server_hmac_key: config.server_hmac_key.clone(),
        ..SecretsConfig::default()
    };
    let err = secrets::load_or_init(&mixed, &pool).await.unwrap_err();
    assert!(format!("{err:#}").contains("does not match"), "{err:#}");

    std::fs::rename(&moved, &config.opaque_server_setup).unwrap();
    secrets::load_or_init(&config, &pool).await.expect("restored files work again");
}

/// Migration `0009_device_role.sql`: `devices.role` and the `web`
/// platform. It rebuilds `devices` (SQLite cannot change a column's CHECK in place).
const DEVICE_ROLE: i64 = 9;

async fn insert_account(pool: &SqlitePool, id: &[u8; 16]) {
    sqlx::query(
        "INSERT INTO accounts (id, email, email_verified_at, opaque_suite, opaque_record, created_at, updated_at) \
         VALUES (?, ?, 0, 1, x'00', 0, 0)",
    )
    .bind(&id[..])
    .bind(format!("{}@example.org", tdrive_server::crypto::hex(id)))
    .execute(pool)
    .await
    .unwrap();
}

async fn insert_device(
    pool: &SqlitePool,
    id: &[u8; 16],
    account: &[u8; 16],
    platform: &str,
    role: Option<&str>,
) -> Result<(), sqlx::Error> {
    let (columns, values) = if role.is_some() { (", role", ", ?") } else { ("", "") };
    let sql = format!(
        "INSERT INTO devices (id, account_id, platform, client_version, created_at, last_seen_day{columns}) \
         VALUES (?, ?, ?, '1.0.0', 0, 0{values})"
    );
    let mut q =
        sqlx::query(sqlx::AssertSqlSafe(sql)).bind(&id[..]).bind(&account[..]).bind(platform);
    if let Some(r) = role {
        q = q.bind(r);
    }
    q.execute(pool).await.map(|_| ())
}

#[tokio::test]
async fn device_role_defaults_to_full_and_the_schema_checks_role_and_platform() {
    let pool = db::connect_in_memory().await.unwrap();
    db::migrate(&pool).await.unwrap();
    let account = [1u8; 16];
    insert_account(&pool, &account).await;
    insert_device(&pool, &[2u8; 16], &account, "ios", None).await.expect("no role given");
    insert_device(&pool, &[3u8; 16], &account, "other", Some("viewer")).await.expect("viewer");
    insert_device(&pool, &[4u8; 16], &account, "web", Some("viewer")).await.expect("web platform");
    insert_device(&pool, &[5u8; 16], &account, "web", Some("full")).await.expect("full web");
    assert!(insert_device(&pool, &[6u8; 16], &account, "ios", Some("admin")).await.is_err());
    assert!(insert_device(&pool, &[7u8; 16], &account, "ios", Some("")).await.is_err());
    assert!(insert_device(&pool, &[8u8; 16], &account, "tvos", None).await.is_err());
    let null_role = sqlx::query(
        "INSERT INTO devices (id, account_id, platform, client_version, created_at, last_seen_day, role) \
         VALUES (?, ?, 'ios', '1', 0, 0, NULL)",
    )
    .bind(&[9u8; 16][..])
    .bind(&account[..])
    .execute(&pool)
    .await;
    assert!(null_role.is_err(), "role is NOT NULL");
    let roles: Vec<(String, String)> =
        sqlx::query_as("SELECT platform, role FROM devices ORDER BY id")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(
        roles,
        [("ios", "full"), ("other", "viewer"), ("web", "viewer"), ("web", "full")]
            .map(|(p, r)| (p.to_owned(), r.to_owned()))
    );
}

type DeviceRow0008 = (Vec<u8>, Vec<u8>, String, String, Option<Vec<u8>>, i64, i64, Option<Vec<u8>>);

/// An upgrade from 0008 keeps every device row (as `full`), every session, push token and
/// upload token pointing at it, both indexes, and working cascades; foreign keys are on again.
#[tokio::test]
#[allow(clippy::too_many_lines)] // one upgrade scenario
async fn upgrade_from_0008_keeps_devices_and_their_relations() {
    let dir = tempfile::tempdir().unwrap();
    // One connection: the connection that ran the migration is the one checked afterwards.
    let config = DatabaseConfig {
        path: dir.path().join("upgrade.sqlite3"),
        max_connections: 1,
        ..DatabaseConfig::default()
    };
    let pool = db::connect(&config).await.unwrap();
    db::MIGRATOR.run_to(DEVICE_ROLE - 1, &pool).await.unwrap();
    let (a1, a2) = ([1u8; 16], [2u8; 16]);
    insert_account(&pool, &a1).await;
    insert_account(&pool, &a2).await;
    let devices: [([u8; 16], [u8; 16], &str); 4] = [
        ([11; 16], a1, "ios"),
        ([12; 16], a1, "macos"),
        ([13; 16], a1, "other"),
        ([21; 16], a2, "ipados"),
    ];
    for (id, account, platform) in &devices {
        insert_device(&pool, id, account, platform, None).await.unwrap();
    }
    sqlx::query("UPDATE devices SET display_name_ct = x'0102', install_tag = zeroblob(32), last_seen_day = 7 WHERE id = ?")
        .bind(&[12u8; 16][..])
        .execute(&pool)
        .await
        .unwrap();
    for (n, (id, account, _)) in devices.iter().enumerate() {
        let n = u8::try_from(n).unwrap();
        sqlx::query(
            "INSERT INTO sessions (id, account_id, device_id, kind, token_hash, created_at, last_used_day, expires_at) \
             VALUES (?, ?, ?, 'device', ?, 0, 0, 99)",
        )
        .bind(&[100 + n; 16][..])
        .bind(&account[..])
        .bind(&id[..])
        .bind(&[100 + n; 32][..])
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO push_tokens (device_id, kind, account_id, token, environment, topic, routing_hint, registered_at) \
             VALUES (?, 'apns_background', ?, x'abcd', 'sandbox', 't', 'h', 0)",
        )
        .bind(&id[..])
        .bind(&account[..])
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO upload_tokens (token_hash, account_id, device_id, mode, max_bytes, single_use, created_at, expires_at) \
             VALUES (?, ?, ?, 'ciphertext', 10, 0, 0, 99)",
        )
        .bind(&[200 + n; 32][..])
        .bind(&account[..])
        .bind(&id[..])
        .execute(&pool)
        .await
        .unwrap();
    }
    let select_devices = "SELECT id, account_id, platform, client_version, display_name_ct, created_at, last_seen_day, install_tag \
                          FROM devices ORDER BY id";
    let before: Vec<DeviceRow0008> = sqlx::query_as(select_devices).fetch_all(&pool).await.unwrap();
    let counts = |pool: SqlitePool| async move {
        let mut out = Vec::new();
        for t in ["devices", "sessions", "push_tokens", "upload_tokens"] {
            let n: i64 =
                sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT count(*) FROM {t}")))
                    .fetch_one(&pool)
                    .await
                    .unwrap();
            out.push(n);
        }
        out
    };
    assert_eq!(counts(pool.clone()).await, [4, 4, 4, 4]);

    db::migrate(&pool).await.expect("0009 applies on a populated database");

    let after: Vec<DeviceRow0008> = sqlx::query_as(select_devices).fetch_all(&pool).await.unwrap();
    assert_eq!(after, before, "every device row survives unchanged");
    let roles: Vec<String> =
        sqlx::query_scalar("SELECT role FROM devices").fetch_all(&pool).await.unwrap();
    assert_eq!(roles, ["full"; 4], "existing devices are full");
    assert_eq!(counts(pool.clone()).await, [4, 4, 4, 4]);
    let integrity: String =
        sqlx::query_scalar("PRAGMA integrity_check").fetch_one(&pool).await.unwrap();
    assert_eq!(integrity, "ok");
    assert!(sqlx::query("PRAGMA foreign_key_check").fetch_all(&pool).await.unwrap().is_empty());
    let foreign_keys: i64 =
        sqlx::query_scalar("PRAGMA foreign_keys").fetch_one(&pool).await.unwrap();
    assert_eq!(foreign_keys, 1, "foreign keys are on again after the rebuild");
    let indexes: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'devices' AND sql IS NOT NULL ORDER BY name",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(indexes, ["devices_by_account", "devices_by_install_tag"]);
    let leftovers: i64 =
        sqlx::query_scalar("SELECT count(*) FROM sqlite_master WHERE name LIKE 'devices\\_%' ESCAPE '\\' AND type = 'table'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(leftovers, 0, "no temporary table left");
    for child in ["sessions", "push_tokens", "upload_tokens"] {
        let parents: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT \"table\" FROM pragma_foreign_key_list('{child}')"
        )))
        .fetch_all(&pool)
        .await
        .unwrap();
        assert!(
            parents.contains(&"devices".to_owned()),
            "{child} still references devices: {parents:?}"
        );
    }
    assert_eq!(user_tables(&pool).await, EXPECTED_TABLES);

    // foreign keys and cascades work on the rebuilt table
    assert!(
        sqlx::query(
            "INSERT INTO sessions (id, account_id, device_id, kind, token_hash, created_at, last_used_day, expires_at) \
             VALUES (zeroblob(16), ?, randomblob(16), 'device', randomblob(32), 0, 0, 1)",
        )
        .bind(&a1[..])
        .execute(&pool)
        .await
        .is_err(),
        "a session of an unknown device is refused"
    );
    sqlx::query("DELETE FROM devices WHERE id = ?")
        .bind(&[11u8; 16][..])
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(counts(pool.clone()).await, [3, 3, 3, 3], "removing a device cascades");
    sqlx::query("DELETE FROM accounts WHERE id = ?").bind(&a1[..]).execute(&pool).await.unwrap();
    assert_eq!(counts(pool.clone()).await, [1, 1, 1, 1], "removing an account cascades");
    insert_device(&pool, &[22u8; 16], &a2, "web", Some("viewer"))
        .await
        .expect("web viewer after upgrade");
    assert!(insert_device(&pool, &[23u8; 16], &a2, "web", Some("admin")).await.is_err());
}

/// The rebuild runs outside sqlx's transaction (to switch foreign keys off). Should the process
/// die after its COMMIT but before sqlx records it, the next start must fail loudly instead of
/// running it again (which would reset every role to `full`).
#[tokio::test]
async fn device_role_migration_never_runs_twice() {
    let dir = tempfile::tempdir().unwrap();
    let config = DatabaseConfig {
        path: dir.path().join("twice.sqlite3"),
        max_connections: 1,
        ..DatabaseConfig::default()
    };
    let pool = db::connect(&config).await.unwrap();
    db::migrate(&pool).await.unwrap();
    let account = [1u8; 16];
    insert_account(&pool, &account).await;
    insert_device(&pool, &[2u8; 16], &account, "other", Some("viewer")).await.unwrap();
    sqlx::query("DELETE FROM _sqlx_migrations WHERE version = ?")
        .bind(DEVICE_ROLE)
        .execute(&pool)
        .await
        .unwrap();
    let err = db::migrate(&pool).await.expect_err("a second run of 0009 is refused");
    assert!(format!("{err}").contains("duplicate column name: role"), "{err}");
    pool.close().await;

    let pool = db::connect(&config).await.unwrap();
    let role: String =
        sqlx::query_scalar("SELECT role FROM devices").fetch_one(&pool).await.unwrap();
    assert_eq!(role, "viewer", "the failed second run changed nothing");
    let foreign_keys: i64 =
        sqlx::query_scalar("PRAGMA foreign_keys").fetch_one(&pool).await.unwrap();
    assert_eq!(foreign_keys, 1);
}
