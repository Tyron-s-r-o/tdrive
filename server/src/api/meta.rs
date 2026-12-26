// SPDX-License-Identifier: AGPL-3.0-or-later
//! `GET /v1/meta`.

use axum::Json;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use serde_json::json;

use crate::AppState;
use crate::opaque::SUITE_ID;

/// Server facts for clients: versions, suites, policies, limits.
pub async fn get(State(state): State<AppState>) -> Response {
    let c = &state.config;
    let l = &c.limits;
    let min_versions: serde_json::Map<String, serde_json::Value> =
        c.accounts.min_client_versions.iter().map(|(k, v)| (k.clone(), json!(v))).collect();
    Json(json!({
        "api_version": 1,
        "server_version": env!("CARGO_PKG_VERSION"),
        "source_url": c.server.source_url,
        "instance_id": state.instance.instance_id,
        "restore_epoch": state.instance.restore_epoch,
        "opaque_suites": [SUITE_ID],
        "signup": c.accounts.signup.as_str(),
        "min_client_versions": min_versions,
        "limits": {
            "op_payload_max_bytes": l.op_payload_max_bytes,
            "op_batch_max_ops": l.op_batch_max_ops,
            "op_request_max_bytes": l.op_request_max_bytes,
            "op_page_max_ops": l.op_page_max_ops,
            "op_log_max_bytes": l.op_log_max_bytes_per_account,
            "devices": l.devices_per_account,
            "storage_connection_max_bytes": l.storage_connection_max_bytes,
            "ws_heartbeat_secs": l.ws_heartbeat_secs,
            "mail_resend_interval_secs": l.mail_resend_interval_secs,
            "code_max_attempts": l.code_max_attempts,
        },
        "push": c.push.mode.as_str(),
        "push_relay": (c.push.mode == crate::config::PushMode::Relay).then(|| json!({
            "installation_id": c.push.relay_installation_id,
        })),
        "relay": state.relay.as_ref().map(|r| json!({"public_key": r.public_key()})),
        "gateway": state.gateway.is_some(),
        "gateway_url": crate::api::gateway::upload_url(&state),
        "shares": json!({
            "enabled": state.shares.is_some(),
            "public_url": state.shares.as_ref().and_then(|s| s.config.public_url.clone()),
            "max_lifetime_days": state.shares.as_ref().map(|s| s.config.max_lifetime_days),
            "report_email": state.shares.as_ref().and_then(|s| s.config.report_email.clone()),
        }),
        "managed_storage": state.managed.is_some(),
        "server_time": state.now(),
    }))
    .into_response()
}
