// SPDX-License-Identifier: AGPL-3.0-or-later
//! Prometheus metrics, served on a separate listener.
//!
//! A small in-house registry instead of the `metrics` crates: a handful of counters, one gauge
//! and one histogram family. No per-account labels (cardinality and privacy).

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{LazyLock, Mutex};
use std::time::Duration;

use sqlx::SqlitePool;

const BUCKETS: [f64; 11] = [0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5];

#[derive(Default)]
struct Histogram {
    buckets: [u64; BUCKETS.len()],
    sum: f64,
    count: u64,
}

#[derive(Default)]
struct Registry {
    http: Mutex<BTreeMap<(String, u16), u64>>,
    latency: Mutex<BTreeMap<String, Histogram>>,
    rate_limited: Mutex<BTreeMap<&'static str, u64>>,
    logins: Mutex<BTreeMap<&'static str, u64>>,
    op_appends: AtomicU64,
    op_append_bytes: AtomicU64,
    op_duplicates: AtomicU64,
    ws_connections: AtomicI64,
    ws_closed_slow: AtomicU64,
    mail_sent: AtomicU64,
    mail_failed: AtomicU64,
    mail_dropped: AtomicU64,
    compaction_runs: AtomicU64,
    ops_compacted: AtomicU64,
    /// Labelled counters of the second half: `(family, label) → count`.
    labelled: Mutex<BTreeMap<(&'static str, &'static str), u64>>,
    accounts_deleted: AtomicU64,
    gateway_bytes_received: AtomicU64,
    gateway_bytes_stored: AtomicU64,
    gateway_temp_bytes: AtomicI64,
    gateway_active_uploads: AtomicI64,
    gateway_connections: AtomicI64,
    /// `tdrive_gateway_quota_refusals_total{kind}`.
    gateway_quota_refusals: Mutex<BTreeMap<&'static str, u64>>,
    /// `tdrive_gateway_ops_warning{kind}` (1 = the warning applies).
    gateway_ops_warnings: Mutex<BTreeMap<&'static str, i64>>,
    /// Share listener requests by route template and status.
    share_http: Mutex<BTreeMap<(String, u16), u64>>,
    share_bytes_sent: AtomicU64,
    share_streams: AtomicI64,
    share_sftp_connections: AtomicI64,
    /// Live pairing links.
    pairing_links: AtomicI64,
}

static REGISTRY: LazyLock<Registry> = LazyLock::new(Registry::default);

/// Records one HTTP request by route template and status.
pub fn http_request(route: &str, status: u16, elapsed: Duration) {
    let r = &*REGISTRY;
    *r.http
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .entry((route.to_owned(), status))
        .or_default() += 1;
    let secs = elapsed.as_secs_f64();
    let mut latency = r.latency.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let h = latency.entry(route.to_owned()).or_default();
    for (i, bound) in BUCKETS.iter().enumerate() {
        if secs <= *bound {
            h.buckets[i] += 1;
        }
    }
    h.sum += secs;
    h.count += 1;
}

/// A rate limiter rejected a request.
pub fn rate_limited(limiter: &'static str) {
    *REGISTRY
        .rate_limited
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .entry(limiter)
        .or_default() += 1;
}

/// A login (or re-authentication) finished with `result` (`ok`, `failed`, `expired`).
pub fn login(result: &'static str) {
    *REGISTRY
        .logins
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .entry(result)
        .or_default() += 1;
}

/// New ops appended (duplicates excluded) and their payload bytes.
pub fn ops_appended(count: u64, bytes: u64, duplicates: u64) {
    REGISTRY.op_appends.fetch_add(count, Ordering::Relaxed);
    REGISTRY.op_append_bytes.fetch_add(bytes, Ordering::Relaxed);
    REGISTRY.op_duplicates.fetch_add(duplicates, Ordering::Relaxed);
}

/// A WebSocket connection opened (`+1`) or closed (`-1`).
pub fn ws_connections(delta: i64) {
    REGISTRY.ws_connections.fetch_add(delta, Ordering::Relaxed);
}

/// A WebSocket was closed as a slow consumer.
pub fn ws_closed_slow() {
    REGISTRY.ws_closed_slow.fetch_add(1, Ordering::Relaxed);
}

/// Mail delivery outcome.
pub fn mail(result: MailResult) {
    let counter = match result {
        MailResult::Sent => &REGISTRY.mail_sent,
        MailResult::Failed => &REGISTRY.mail_failed,
        MailResult::Dropped => &REGISTRY.mail_dropped,
    };
    counter.fetch_add(1, Ordering::Relaxed);
}

/// Outcome of one mail.
#[derive(Debug, Clone, Copy)]
pub enum MailResult {
    /// Accepted by the transport.
    Sent,
    /// The transport failed after retries.
    Failed,
    /// The queue was full.
    Dropped,
}

/// One compaction run deleted `ops` ops.
pub fn compaction(ops: u64) {
    REGISTRY.compaction_runs.fetch_add(1, Ordering::Relaxed);
    REGISTRY.ops_compacted.fetch_add(ops, Ordering::Relaxed);
}

fn labelled(family: &'static str, label: &'static str) {
    *REGISTRY
        .labelled
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .entry((family, label))
        .or_default() += 1;
}

/// One push attempt by result (`delivered`, `dead_token`, `retry`, `failed`, `dropped`).
pub fn push_sent(result: &'static str) {
    labelled("tdrive_push_sends_total", result);
}

/// One push started because a gateway upload was stored (to an app of `push.upload_topics`).
pub fn push_upload_wake() {
    labelled("tdrive_push_upload_wakes_total", "upload");
}

/// One reminder for stored gateway uploads that were not adopted in time.
pub fn push_upload_reminder() {
    labelled("tdrive_push_upload_wakes_total", "reminder");
}

/// One wake-up handled by the relay role, by APNs result.
pub fn relay_received(result: &'static str) {
    labelled("tdrive_relay_wakeups_total", result);
}

/// One relay request refused before APNs (`unauthorized`, `rate_limited`, `dead`, `refused`).
pub fn relay_refused(reason: &'static str) {
    labelled("tdrive_relay_refused_total", reason);
}

/// A managed-storage slot event (`provisioned`, `adopted`, `failed`, `deleted`; removal:
/// `removal_queued`, `removal_retry`, `removal_failed`).
pub fn managed_slot(event: &'static str) {
    labelled("tdrive_managed_slots_total", event);
}

/// One managed-storage measurement (`ok`, `failed`).
pub fn managed_measure(result: &'static str) {
    labelled("tdrive_managed_measures_total", result);
}

/// A managed-storage slot was switched read-only (`on`) or writable again (`off`).
pub fn managed_readonly(direction: &'static str) {
    labelled("tdrive_managed_readonly_switches_total", direction);
}

/// An account was deleted.
pub fn account_deleted() {
    REGISTRY.accounts_deleted.fetch_add(1, Ordering::Relaxed);
}

/// A gateway upload event (`created_sealed`, `created_ciphertext`, `completed`, `cancelled`,
/// `expired`, `discarded_on_restart`, `stored`, `failed`).
pub fn gateway_upload(event: &'static str) {
    labelled("tdrive_gateway_uploads_total", event);
}

/// One gateway request: its method and its final status class (`2xx`, `404`, `aborted`, …).
pub fn gateway_response(method: &'static str, status: &'static str) {
    labelled("tdrive_gateway_requests_total", method);
    labelled("tdrive_gateway_statuses_total", status);
}

/// A `104 (Upload Resumption Supported)` interim response was sent.
pub fn gateway_interim_104() {
    labelled("tdrive_gateway_interim_total", "104");
}

/// The gateway listener refused or dropped a connection (`tls`, `parse`, `limit`, `timeout`).
pub fn gateway_connection_error(reason: &'static str) {
    labelled("tdrive_gateway_connection_errors_total", reason);
}

/// The main API closed a connection at accept time (`server.connections_max` reached).
pub fn connection_refused() {
    labelled("tdrive_http_connections_refused_total", "limit");
}

/// A client had `server.connections_per_ip` connections or requests open.
pub fn source_refused() {
    labelled("tdrive_http_connections_refused_total", "source");
}

/// A connection was closed because its client stopped reading (`server.send_min_rate`).
pub fn send_stalled() {
    labelled("tdrive_http_connections_refused_total", "not_reading");
}

/// One SFTP delivery attempt failed, by error class.
pub fn gateway_sftp_failure(class: &'static str) {
    labelled("tdrive_gateway_sftp_failures_total", class);
}

/// Body bytes received by the gateway (plaintext in sealed mode, ciphertext otherwise).
pub fn gateway_bytes_received(n: u64) {
    REGISTRY.gateway_bytes_received.fetch_add(n, Ordering::Relaxed);
}

/// Ciphertext bytes delivered to Storage Boxes.
pub fn gateway_bytes_stored(n: u64) {
    REGISTRY.gateway_bytes_stored.fetch_add(n, Ordering::Relaxed);
}

/// Current gateway temp-disk usage in bytes (reserved + written).
pub fn gateway_temp_bytes(now: i64) {
    REGISTRY.gateway_temp_bytes.store(now, Ordering::Relaxed);
}

/// Uploads currently receiving (`+1`/`-1`).
pub fn gateway_active_uploads(delta: i64) {
    REGISTRY.gateway_active_uploads.fetch_add(delta, Ordering::Relaxed);
}

/// Open gateway client connections (`+1`/`-1`).
pub fn gateway_connections(delta: i64) {
    REGISTRY.gateway_connections.fetch_add(delta, Ordering::Relaxed);
}

/// The gateway refused a request because of an account quota (`daily_bytes`). No account label.
pub fn gateway_quota_refusal(kind: &'static str) {
    *REGISTRY
        .gateway_quota_refusals
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .entry(kind)
        .or_default() += 1;
}

/// Whether an operating-rule warning of the gateway applies at start (`swap`, `core`, `temp`).
pub fn gateway_ops_warning(kind: &'static str, applies: bool) {
    REGISTRY
        .gateway_ops_warnings
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(kind, i64::from(applies));
}

/// One request on the share listener, by route template and status (no per-share labels).
pub fn share_request(route: &str, status: u16) {
    *REGISTRY
        .share_http
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .entry((route.to_owned(), status))
        .or_default() += 1;
}

/// A share was `created`, `revoked` or `taken_down`.
pub fn share_event(kind: &'static str) {
    labelled("tdrive_shares_total", kind);
}

/// A share report was stored.
pub fn share_report() {
    labelled("tdrive_share_reports_total", "stored");
}

/// Ciphertext bytes written to share recipients.
pub fn share_bytes_sent(n: u64) {
    REGISTRY.share_bytes_sent.fetch_add(n, Ordering::Relaxed);
}

/// Ciphertext streams in progress.
pub fn share_streams(delta: i64) {
    REGISTRY.share_streams.fetch_add(delta, Ordering::Relaxed);
}

/// A ciphertext request refused by a daily egress limit (`share`, `account`, `global`).
pub fn share_egress_refused(limit: &'static str) {
    labelled("tdrive_share_egress_refusals_total", limit);
}

/// A stream closed for falling below `shares.min_send_rate`.
pub fn share_slow_stream() {
    labelled("tdrive_share_streams_closed_total", "min_send_rate");
}

/// Open share reader SFTP connections.
pub fn share_sftp_connections(delta: i64) {
    REGISTRY.share_sftp_connections.fetch_add(delta, Ordering::Relaxed);
}

/// A share reader SFTP step failed, by class.
pub fn share_sftp_failure(class: &'static str) {
    labelled("tdrive_share_sftp_failures_total", class);
}

/// The share listener closed a connection at accept time.
pub fn share_connection_refused() {
    labelled("tdrive_share_connections_refused_total", "limit");
}

/// A pairing-link outcome: `created`, `hello`, `approved`, `claimed`,
/// `expired`, `cancelled`, `proof_invalid`, `device_limit`, `busy`, plus `revoked` and
/// `bad_tokens` (removed after too many wrong claim tokens). Counts only: no ids, no accounts.
pub fn pairing(outcome: &'static str) {
    labelled("tdrive_pairing_links_total", outcome);
}

/// The number of pairing links held in memory.
pub fn pairing_live(n: usize) {
    REGISTRY.pairing_links.store(i64::try_from(n).unwrap_or(i64::MAX), Ordering::Relaxed);
}

/// Current number of open `WebSocket` connections (all instances in this process).
#[must_use]
pub fn ws_connections_now() -> i64 {
    REGISTRY.ws_connections.load(Ordering::Relaxed)
}

fn escape(label: &str) -> String {
    label.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n")
}

/// Renders the Prometheus text exposition format.
#[must_use]
#[allow(clippy::too_many_lines)] // one metric family after another
pub fn render(pool: &SqlitePool) -> String {
    let r = &*REGISTRY;
    let mut out = String::new();
    let _ = writeln!(out, "# TYPE tdrive_http_requests_total counter");
    for ((route, status), n) in
        r.http.lock().unwrap_or_else(std::sync::PoisonError::into_inner).iter()
    {
        let _ = writeln!(
            out,
            "tdrive_http_requests_total{{route=\"{}\",status=\"{status}\"}} {n}",
            escape(route)
        );
    }
    let _ = writeln!(out, "# TYPE tdrive_http_request_duration_seconds histogram");
    for (route, h) in r.latency.lock().unwrap_or_else(std::sync::PoisonError::into_inner).iter() {
        let route = escape(route);
        for (bound, n) in BUCKETS.iter().zip(h.buckets.iter()) {
            let _ = writeln!(
                out,
                "tdrive_http_request_duration_seconds_bucket{{route=\"{route}\",le=\"{bound}\"}} {n}"
            );
        }
        let _ = writeln!(
            out,
            "tdrive_http_request_duration_seconds_bucket{{route=\"{route}\",le=\"+Inf\"}} {}",
            h.count
        );
        let _ = writeln!(
            out,
            "tdrive_http_request_duration_seconds_sum{{route=\"{route}\"}} {}",
            h.sum
        );
        let _ = writeln!(
            out,
            "tdrive_http_request_duration_seconds_count{{route=\"{route}\"}} {}",
            h.count
        );
    }
    let _ = writeln!(out, "# TYPE tdrive_rate_limited_total counter");
    for (name, n) in r.rate_limited.lock().unwrap_or_else(std::sync::PoisonError::into_inner).iter()
    {
        let _ = writeln!(out, "tdrive_rate_limited_total{{limiter=\"{name}\"}} {n}");
    }
    let _ = writeln!(out, "# TYPE tdrive_logins_total counter");
    for (result, n) in r.logins.lock().unwrap_or_else(std::sync::PoisonError::into_inner).iter() {
        let _ = writeln!(out, "tdrive_logins_total{{result=\"{result}\"}} {n}");
    }
    let simple: [(&str, &str, u64); 9] = [
        ("tdrive_op_appends_total", "counter", r.op_appends.load(Ordering::Relaxed)),
        ("tdrive_op_append_bytes_total", "counter", r.op_append_bytes.load(Ordering::Relaxed)),
        ("tdrive_op_duplicates_total", "counter", r.op_duplicates.load(Ordering::Relaxed)),
        (
            "tdrive_ws_closed_slow_consumer_total",
            "counter",
            r.ws_closed_slow.load(Ordering::Relaxed),
        ),
        ("tdrive_mail_sent_total", "counter", r.mail_sent.load(Ordering::Relaxed)),
        ("tdrive_mail_failed_total", "counter", r.mail_failed.load(Ordering::Relaxed)),
        ("tdrive_mail_dropped_total", "counter", r.mail_dropped.load(Ordering::Relaxed)),
        ("tdrive_compaction_runs_total", "counter", r.compaction_runs.load(Ordering::Relaxed)),
        ("tdrive_ops_compacted_total", "counter", r.ops_compacted.load(Ordering::Relaxed)),
    ];
    for (name, kind, value) in simple {
        let _ = writeln!(out, "# TYPE {name} {kind}\n{name} {value}");
    }
    let mut last_family = "";
    for ((family, label), n) in
        r.labelled.lock().unwrap_or_else(std::sync::PoisonError::into_inner).iter()
    {
        if *family != last_family {
            let _ = writeln!(out, "# TYPE {family} counter");
            last_family = family;
        }
        let _ = writeln!(out, "{family}{{label=\"{label}\"}} {n}");
    }
    let more: [(&str, &str, i64); 6] = [
        (
            "tdrive_accounts_deleted_total",
            "counter",
            i64::try_from(r.accounts_deleted.load(Ordering::Relaxed)).unwrap_or(i64::MAX),
        ),
        (
            "tdrive_gateway_bytes_received_total",
            "counter",
            i64::try_from(r.gateway_bytes_received.load(Ordering::Relaxed)).unwrap_or(i64::MAX),
        ),
        (
            "tdrive_gateway_bytes_stored_total",
            "counter",
            i64::try_from(r.gateway_bytes_stored.load(Ordering::Relaxed)).unwrap_or(i64::MAX),
        ),
        ("tdrive_gateway_temp_bytes", "gauge", r.gateway_temp_bytes.load(Ordering::Relaxed)),
        (
            "tdrive_gateway_active_uploads",
            "gauge",
            r.gateway_active_uploads.load(Ordering::Relaxed),
        ),
        ("tdrive_gateway_connections", "gauge", r.gateway_connections.load(Ordering::Relaxed)),
    ];
    for (name, kind, value) in more {
        let _ = writeln!(out, "# TYPE {name} {kind}\n{name} {value}");
    }
    let refusals =
        r.gateway_quota_refusals.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if !refusals.is_empty() {
        let _ = writeln!(out, "# TYPE tdrive_gateway_quota_refusals_total counter");
        for (kind, n) in refusals.iter() {
            let _ = writeln!(out, "tdrive_gateway_quota_refusals_total{{kind=\"{kind}\"}} {n}");
        }
    }
    drop(refusals);
    let warnings = r.gateway_ops_warnings.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if !warnings.is_empty() {
        let _ = writeln!(out, "# TYPE tdrive_gateway_ops_warning gauge");
        for (kind, v) in warnings.iter() {
            let _ = writeln!(out, "tdrive_gateway_ops_warning{{kind=\"{kind}\"}} {v}");
        }
    }
    drop(warnings);
    let share_http = r.share_http.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if !share_http.is_empty() {
        let _ = writeln!(out, "# TYPE tdrive_share_requests_total counter");
        for ((route, status), n) in share_http.iter() {
            let _ = writeln!(
                out,
                "tdrive_share_requests_total{{route=\"{}\",status=\"{status}\"}} {n}",
                escape(route)
            );
        }
    }
    drop(share_http);
    let _ = writeln!(
        out,
        "# TYPE tdrive_share_bytes_sent_total counter\ntdrive_share_bytes_sent_total {}",
        r.share_bytes_sent.load(Ordering::Relaxed)
    );
    let _ = writeln!(
        out,
        "# TYPE tdrive_share_streams gauge\ntdrive_share_streams {}",
        r.share_streams.load(Ordering::Relaxed)
    );
    let _ = writeln!(
        out,
        "# TYPE tdrive_share_sftp_connections gauge\ntdrive_share_sftp_connections {}",
        r.share_sftp_connections.load(Ordering::Relaxed)
    );
    let _ = writeln!(
        out,
        "# TYPE tdrive_pairing_links_live gauge\ntdrive_pairing_links_live {}",
        r.pairing_links.load(Ordering::Relaxed)
    );
    let _ = writeln!(
        out,
        "# TYPE tdrive_ws_connections gauge\ntdrive_ws_connections {}",
        ws_connections_now()
    );
    let _ = writeln!(
        out,
        "# TYPE tdrive_sqlite_pool_connections gauge\ntdrive_sqlite_pool_connections {}",
        pool.size()
    );
    let _ = writeln!(
        out,
        "# TYPE tdrive_sqlite_pool_idle gauge\ntdrive_sqlite_pool_idle {}",
        pool.num_idle()
    );
    out
}
