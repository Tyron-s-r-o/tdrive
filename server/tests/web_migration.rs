// SPDX-License-Identifier: AGPL-3.0-or-later
//! Migration `0011_passkeys_follow_devices.sql`: `web_credentials.device_id`
//! becomes NOT NULL with ON DELETE CASCADE, rows without a (live) device are dropped, and deleting
//! a device deletes its passkeys.

use sqlx::SqlitePool;
use tdrive_server::db;

const BEFORE: i64 = 10;

async fn exec(pool: &SqlitePool, sql: &'static str) {
    sqlx::query(sql).execute(pool).await.unwrap();
}

#[tokio::test]
async fn passkeys_follow_their_device_after_0011() {
    let pool = db::connect_in_memory().await.unwrap();
    db::MIGRATOR.run_to(BEFORE, &pool).await.unwrap();
    exec(
        &pool,
        "INSERT INTO accounts (id, email, email_verified_at, opaque_suite, opaque_record, created_at, updated_at) \
         VALUES (x'01010101010101010101010101010101', 'a@example.org', 0, 1, x'00', 0, 0)",
    )
    .await;
    exec(
        &pool,
        "INSERT INTO devices (id, account_id, platform, client_version, created_at, last_seen_day, role) \
         VALUES (x'02020202020202020202020202020202', x'01010101010101010101010101010101', 'web', '1.0.0', 0, 0, 'viewer')",
    )
    .await;
    // one passkey with its device, one whose device was removed under 0010 (SET NULL)
    exec(
        &pool,
        "INSERT INTO web_credentials (credential_id, account_id, user_handle, passkey, wrapped_mk, device_id, created_at) VALUES \
         (x'aa', x'01010101010101010101010101010101', zeroblob(16), '{}', x'01', x'02020202020202020202020202020202', 0), \
         (x'bb', x'01010101010101010101010101010101', zeroblob(16), '{}', x'01', NULL, 0)",
    )
    .await;

    db::migrate(&pool).await.expect("0011 applies");

    let ids: Vec<Vec<u8>> = sqlx::query_scalar("SELECT credential_id FROM web_credentials")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert_eq!(ids, vec![vec![0xaa]], "the row without a device is dropped");
    let notnull: i64 = sqlx::query_scalar(
        "SELECT \"notnull\" FROM pragma_table_info('web_credentials') WHERE name = 'device_id'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(notnull, 1);
    let fks: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT \"table\", \"from\", on_delete FROM pragma_foreign_key_list('web_credentials') ORDER BY \"from\"",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        fks,
        vec![
            ("accounts".to_owned(), "account_id".to_owned(), "CASCADE".to_owned()),
            ("devices".to_owned(), "device_id".to_owned(), "CASCADE".to_owned()),
        ]
    );
    let indexes: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'web_credentials' \
         AND name NOT LIKE 'sqlite_%' ORDER BY name",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(indexes, ["web_credentials_by_account", "web_credentials_by_device"]);
    // a passkey without a device can no longer be stored
    let orphan = sqlx::query(
        "INSERT INTO web_credentials (credential_id, account_id, user_handle, passkey, wrapped_mk, device_id, created_at) \
         VALUES (x'cc', x'01010101010101010101010101010101', zeroblob(16), '{}', x'01', NULL, 0)",
    )
    .execute(&pool)
    .await;
    assert!(orphan.is_err(), "device_id is NOT NULL");
    // deleting the device deletes its passkeys
    exec(&pool, "DELETE FROM devices WHERE id = x'02020202020202020202020202020202'").await;
    let left: i64 =
        sqlx::query_scalar("SELECT count(*) FROM web_credentials").fetch_one(&pool).await.unwrap();
    assert_eq!(left, 0);
}
