// SPDX-License-Identifier: AGPL-3.0-or-later
//! Start-up checks of the operating rules for a host that runs the gateway:
//! in the "Automatic" mode photos are in this process's memory for a moment, so swap and core
//! dumps could write them to disk; and the temp directory needs room for the configured caps.
//!
//! Linux only (the checks read `/proc` and `/sys/fs/cgroup`); elsewhere nothing is checked.
//! A finding is a warning in the log (`code = "gateway.ops"`) and the gauge
//! `tdrive_gateway_ops_warning{kind}`; the server starts regardless.

use std::path::Path;

use super::Gateway;

/// The kinds of findings, as logged and as the gauge's `kind` label.
pub const KINDS: [&str; 3] = ["swap", "core", "temp"];

/// Active swap devices listed in `/proc/swaps` (the first line is a header).
#[must_use]
pub fn swap_devices(proc_swaps: &str) -> usize {
    proc_swaps.lines().skip(1).filter(|l| !l.trim().is_empty()).count()
}

/// The process's cgroup v2 path from `/proc/self/cgroup` (the `0::<path>` line); `None` on a
/// host without the unified hierarchy.
#[must_use]
pub fn cgroup_v2_path(proc_self_cgroup: &str) -> Option<&str> {
    proc_self_cgroup
        .lines()
        .find_map(|l| l.strip_prefix("0::"))
        .map(str::trim)
        .filter(|p| p.starts_with('/'))
}

/// Whether the contents of the cgroup's `memory.swap.max` forbid swap for the process
/// (`MemorySwapMax=0` in the systemd unit).
#[must_use]
pub fn swap_max_is_zero(memory_swap_max: &str) -> bool {
    memory_swap_max.trim() == "0"
}

/// The soft limit of "Max core file size" in `/proc/self/limits` (`0`, a byte count or
/// `unlimited`); `None` if the line is missing.
#[must_use]
pub fn core_soft_limit(proc_self_limits: &str) -> Option<&str> {
    proc_self_limits
        .lines()
        .find_map(|l| l.strip_prefix("Max core file size"))
        .and_then(|rest| rest.split_whitespace().next())
}

/// Whether the temp directory's filesystem is too small for the caps: less free space than
/// twice `account_temp_bytes`, or a global cap above 90 % of the free space.
#[must_use]
pub fn temp_too_small(free: u64, account_temp_bytes: u64, global_cap: u64) -> bool {
    free < account_temp_bytes.saturating_mul(2) || global_cap > free / 10 * 9
}

/// What the three checks say for the given inputs (`None` = could not be read, no finding).
/// `swap_max` is the cgroup's `memory.swap.max`; unreadable counts as "swap allowed".
#[must_use]
pub fn findings(
    proc_swaps: Option<&str>,
    swap_max: Option<&str>,
    proc_self_limits: Option<&str>,
    temp: Option<(u64, u64, u64)>,
) -> Vec<(&'static str, String)> {
    let mut out = Vec::new();
    let devices = proc_swaps.map_or(0, swap_devices);
    if devices > 0 && !swap_max.is_some_and(swap_max_is_zero) {
        out.push((
            "swap",
            format!(
                "swap is active ({devices} device(s)) and this service may use it: photos in memory \
                 could be written to disk; set MemorySwapMax=0 for the unit or turn swap off"
            ),
        ));
    }
    if let Some(limit) = proc_self_limits.and_then(core_soft_limit)
        && limit != "0"
    {
        out.push((
            "core",
            format!(
                "core dumps are allowed (soft limit {limit}): a crash could write photos in memory \
                 to disk; set LimitCORE=0 for the unit"
            ),
        ));
    }
    if let Some((free, account, global)) = temp
        && temp_too_small(free, account, global)
    {
        out.push((
            "temp",
            format!(
                "the temp directory's disk is small for the caps (free {free} bytes, \
                 account_temp_bytes {account}, global cap {global}): use a bigger disk or lower \
                 gateway.account_temp_bytes / gateway.global_temp_bytes"
            ),
        ));
    }
    out
}

fn read(path: impl AsRef<Path>) -> Option<String> {
    std::fs::read_to_string(path).ok()
}

/// Runs the checks for `gateway` on this host, logs one warning per finding and sets the
/// gauge. Does nothing off Linux.
pub fn warn_at_start(gateway: &Gateway) {
    if !cfg!(target_os = "linux") {
        return;
    }
    let swaps = read("/proc/swaps");
    let swap_max = read("/proc/self/cgroup")
        .as_deref()
        .and_then(cgroup_v2_path)
        .and_then(|p| read(format!("/sys/fs/cgroup{p}/memory.swap.max")));
    let limits = read("/proc/self/limits");
    let temp = super::free_bytes(&gateway.config.temp_dir)
        .map(|free| (free, gateway.config.account_temp_bytes, gateway.ledger.global_cap()));
    let found = findings(swaps.as_deref(), swap_max.as_deref(), limits.as_deref(), temp);
    for kind in KINDS {
        crate::metrics::gateway_ops_warning(kind, found.iter().any(|(k, _)| *k == kind));
    }
    for (kind, message) in found {
        tracing::warn!(code = "gateway.ops", kind, "{message}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SWAPS_ON: &str = "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n\
                            /swapfile                               file\t\t2097148\t\t0\t\t-2\n";
    const SWAPS_OFF: &str = "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n";
    const CGROUP_V2: &str =
        "0::/user.slice/user-1000.slice/user@1000.service/app.slice/tdrive-server.service\n";
    const CGROUP_V1: &str = "12:memory:/user.slice\n11:cpu,cpuacct:/user.slice\n";

    fn limits(core_soft: &str) -> String {
        format!(
            "Limit                     Soft Limit           Hard Limit           Units     \n\
             Max cpu time              unlimited            unlimited            seconds   \n\
             Max core file size        {core_soft:<20} unlimited            bytes     \n\
             Max open files            1024                 524288               files     \n"
        )
    }

    fn kinds(found: &[(&'static str, String)]) -> Vec<&'static str> {
        found.iter().map(|(k, _)| *k).collect()
    }

    #[test]
    fn ops_swap_parsers() {
        assert_eq!(swap_devices(SWAPS_ON), 1);
        assert_eq!(swap_devices(SWAPS_OFF), 0);
        assert_eq!(swap_devices(""), 0);
        assert_eq!(
            cgroup_v2_path(CGROUP_V2),
            Some("/user.slice/user-1000.slice/user@1000.service/app.slice/tdrive-server.service")
        );
        assert_eq!(cgroup_v2_path("0::/\n"), Some("/"));
        assert_eq!(cgroup_v2_path(CGROUP_V1), None);
        assert!(swap_max_is_zero("0\n"));
        assert!(!swap_max_is_zero("max\n"));
        assert!(!swap_max_is_zero("1073741824\n"));
    }

    #[test]
    fn ops_core_limit_parser() {
        assert_eq!(core_soft_limit(&limits("0")), Some("0"));
        assert_eq!(core_soft_limit(&limits("unlimited")), Some("unlimited"));
        assert_eq!(core_soft_limit(&limits("4096")), Some("4096"));
        assert_eq!(core_soft_limit("Limit Soft Hard Units\n"), None);
    }

    #[test]
    fn ops_temp_rule() {
        const GIB: u64 = 1 << 30;
        assert!(!temp_too_small(40 * GIB, 8 * GIB, 20 * GIB));
        assert!(temp_too_small(15 * GIB, 8 * GIB, 8 * GIB), "less than twice the account cap");
        assert!(temp_too_small(40 * GIB, 8 * GIB, 37 * GIB), "global cap above 90 % of free");
        assert!(!temp_too_small(40 * GIB, 8 * GIB, 32 * GIB), "the default 80 % is fine");
    }

    #[test]
    fn ops_findings_per_rule() {
        let ok = limits("0");
        let big = Some((100 << 30, 8 << 30, 20 << 30));
        // a clean host: nothing
        assert!(findings(Some(SWAPS_OFF), Some("max\n"), Some(&ok), big).is_empty());
        // swap on, but the unit has MemorySwapMax=0: nothing
        assert!(findings(Some(SWAPS_ON), Some("0\n"), Some(&ok), big).is_empty());
        // swap on and allowed, or the cgroup file unreadable
        assert_eq!(kinds(&findings(Some(SWAPS_ON), Some("max\n"), Some(&ok), big)), ["swap"]);
        assert_eq!(kinds(&findings(Some(SWAPS_ON), None, Some(&ok), big)), ["swap"]);
        // core dumps
        let unlimited = limits("unlimited");
        assert_eq!(kinds(&findings(Some(SWAPS_OFF), None, Some(&unlimited), big)), ["core"]);
        // everything at once: at most three lines
        let small = Some((10 << 30, 8 << 30, 8 << 30));
        let all = findings(Some(SWAPS_ON), Some("max"), Some(&unlimited), small);
        assert_eq!(kinds(&all), KINDS);
        assert!(all.iter().all(|(_, m)| !m.is_empty()));
        // nothing readable (not Linux): nothing
        assert!(findings(None, None, None, None).is_empty());
    }
}
