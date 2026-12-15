//! Per-site upload budget sharing and single-promoter election.
//!
//! Co-located `Leaf` daemons share a single ISP uplink. This module maintains
//! a local census (`N_site`) from kernel-released same-host flock lease files,
//! `ant-quic` mDNS discoveries, directly connected `LocalNetwork`-scope peers,
//! and bounded observed-public-IP corroboration gated on mDNS health after a
//! 60 s startup grace (`[network] site_observed_ip`). `N_site` drives the
//! per-site upload divisor; the single-promoter-per-site MASQUE relay election
//! considers only same-host flock leases and authenticated, direct
//! `LocalNetwork`-scope peers (never unauthenticated mDNS claims or
//! observed-public-IP matches), with zero wire-format changes.

use std::collections::HashSet;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

use crate::file_lock::{open_failure_means_contention, open_lock_file, try_lock_exclusive};
use crate::gossip::ParticipationMode;
use crate::network::upload_cap::{resolve_max_upload_mbps, SITE_UPLOAD_FLOOR_MBPS};
use crate::network::{normalize_v4_mapped_addr, PeerOrigin};

/// Subdirectory under `<x0x base dir>` holding per-daemon flock lease files.
pub const SITE_LEASES_DIR_NAME: &str = "site-leases";

/// Maximum site peer count contributed by secondary observed-public-IP matching
/// (includes self: `min(1 + distinct_direct_matching_peers, 4)`).
pub const OBSERVED_IP_SITE_CAP: usize = 4;

/// Number of 30 s census ticks after daemon/census start during which secondary
/// observed-public-IP corroboration is suppressed (60 s startup grace).
pub const OBSERVED_IP_GRACE_TICKS: u32 = 2;

/// Policy for secondary observed-public-IP corroboration (`[network] site_observed_ip`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SiteObservedIpMode {
    /// Active post-grace only when mDNS is not both browsing and advertising
    /// (`!browsing || !advertising`).
    #[default]
    Auto,
    /// Active post-grace regardless of mDNS flags (for silent multicast
    /// blackholes such as AP isolation or split VLANs where mDNS binds cleanly
    /// without delivering packets).
    Always,
    /// Never use observed-public-IP corroboration.
    Off,
}

/// Parse `[network] site_observed_ip` (`"auto"`, `"always"`, or `"off"`).
///
/// # Errors
/// Returns a human-readable validation error for unknown values.
pub fn parse_site_observed_ip_mode(value: &str) -> Result<SiteObservedIpMode, String> {
    match value.trim().to_ascii_lowercase().as_str() {
        "auto" => Ok(SiteObservedIpMode::Auto),
        "always" => Ok(SiteObservedIpMode::Always),
        "off" => Ok(SiteObservedIpMode::Off),
        _ => Err(format!(
            "network.site_observed_ip: unsupported value '{value}' (expected \"auto\", \"always\", or \"off\")"
        )),
    }
}

/// Blocked reason reported in `participation.auto_promote_blocked_reason` when
/// another co-located site peer holds a lower eligible `MachineId`.
pub const SITE_PROMOTER_DEFERRED_REASON: &str = "site_peer_lower_machine_id";

/// Resolve the shared same-host lease directory (`<x0x base dir>/site-leases`).
///
/// Honours `X0X_HOME` when set and non-empty so named instances (`--name`) and
/// the default instance on one host share a single lease directory without
/// touching a developer's real `~/.x0x` in tests.
#[must_use]
pub fn resolve_site_leases_dir(fallback_data_dir: &Path) -> PathBuf {
    if let Some(env_home) = std::env::var_os("X0X_HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(env_home).join(SITE_LEASES_DIR_NAME);
    }
    #[cfg(not(test))]
    {
        dirs::home_dir()
            .map(|home| home.join(".x0x"))
            .unwrap_or_else(|| fallback_data_dir.to_path_buf())
            .join(SITE_LEASES_DIR_NAME)
    }
    #[cfg(test)]
    {
        fallback_data_dir.join(SITE_LEASES_DIR_NAME)
    }
}

/// Exclusive advisory lease file held by a live `Leaf` daemon for same-host
/// site census. Dropped automatically on shutdown or crash so the kernel
/// releases the lock without cleanup races.
#[derive(Debug)]
pub struct SiteLeaseGuard {
    _file: File,
    path: PathBuf,
}

impl SiteLeaseGuard {
    /// Acquire `<leases_dir>/<machine_id_hex>.lock` using the shared
    /// cross-platform file-lock primitives (`src/file_lock.rs`).
    ///
    /// # Errors
    /// Returns an I/O error if the directory cannot be created, the lockfile
    /// cannot be opened, another live process already holds this machine's
    /// lease, or the lease metadata cannot be written.
    pub fn acquire(
        leases_dir: &Path,
        machine_id: [u8; 32],
        promotable: bool,
    ) -> std::io::Result<Self> {
        std::fs::create_dir_all(leases_dir)?;
        let path = lease_file_path(leases_dir, machine_id);
        let mut file = open_lock_file(&path)?;
        if !try_lock_exclusive(&file)? {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WouldBlock,
                format!("site lease {} already held", path.display()),
            ));
        }

        let metadata = format!(
            "pid={}\npromotable={}\n",
            std::process::id(),
            u8::from(promotable)
        );
        let bytes = metadata.as_bytes();
        // Write before truncating so concurrent scanners never observe a zero-length file.
        file.seek(SeekFrom::Start(0))?;
        file.write_all(bytes)?;
        file.set_len(bytes.len() as u64)?;
        file.flush()?;

        Ok(Self { _file: file, path })
    }

    /// Retry acquiring the per-site lease when `guard` is `None` and `mode` is
    /// `Leaf`. Returns `Ok(true)` if a lease was newly acquired, `Ok(false)` if
    /// already held or not a `Leaf`, and `Err` on acquisition failure.
    pub(crate) fn ensure_acquired(
        guard: &mut Option<Self>,
        mode: ParticipationMode,
        leases_dir: &Path,
        machine_id: [u8; 32],
        promotable: bool,
    ) -> std::io::Result<bool> {
        if guard.is_some() || mode != ParticipationMode::Leaf {
            return Ok(false);
        }
        *guard = Some(Self::acquire(leases_dir, machine_id, promotable)?);
        Ok(true)
    }

    /// Path of the held lease file.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

fn lease_file_path(leases_dir: &Path, machine_id: [u8; 32]) -> PathBuf {
    leases_dir.join(format!("{}.lock", hex::encode(machine_id)))
}

/// Live same-host daemon discovered from an actively locked lease file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostLeasePeer {
    pub machine_id: [u8; 32],
    pub promotable: bool,
}

/// Scan `leases_dir` for live same-host peers holding active flock leases.
///
/// Unlocked (stale) files, non-`.lock` entries, malformed names, and
/// `self_machine_id` are ignored without unlinking, avoiding create/flock/unlink
/// races with starting peers.
#[must_use]
pub fn scan_host_lease_peers(leases_dir: &Path, self_machine_id: [u8; 32]) -> Vec<HostLeasePeer> {
    let Ok(entries) = std::fs::read_dir(leases_dir) else {
        return Vec::new();
    };
    let mut peers = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(machine_id) = parse_lease_filename(&path) else {
            continue;
        };
        if machine_id == self_machine_id {
            continue;
        }
        match open_lock_file(&path) {
            Ok(mut file) => {
                if let Ok(false) = try_lock_exclusive(&file) {
                    let promotable = read_lease_promotable_from_file(&mut file);
                    peers.push(HostLeasePeer {
                        machine_id,
                        promotable,
                    });
                }
            }
            Err(err) if open_failure_means_contention(&err) => {
                let promotable = read_lease_promotable_from_path(&path);
                peers.push(HostLeasePeer {
                    machine_id,
                    promotable,
                });
            }
            Err(_) => {}
        }
    }
    peers
}

fn parse_lease_filename(path: &Path) -> Option<[u8; 32]> {
    let name = path.file_name()?.to_str()?;
    let stem = name.strip_suffix(".lock")?;
    if stem.len() != 64 {
        return None;
    }
    let bytes = hex::decode(stem).ok()?;
    bytes.try_into().ok()
}

fn read_lease_promotable_from_file(file: &mut File) -> bool {
    let mut text = String::new();
    if file.seek(SeekFrom::Start(0)).is_err() || file.read_to_string(&mut text).is_err() {
        return true;
    }
    parse_lease_promotable(&text)
}

fn read_lease_promotable_from_path(path: &Path) -> bool {
    std::fs::read_to_string(path)
        .map(|text| parse_lease_promotable(&text))
        .unwrap_or(true)
}

fn parse_lease_promotable(text: &str) -> bool {
    for line in text.lines() {
        if let Some(value) = line.trim().strip_prefix("promotable=") {
            return !matches!(value.trim(), "0" | "false" | "False");
        }
    }
    true
}

/// Whether secondary observed-public-IP corroboration may raise `N_site`.
///
/// Re-evaluated on every 30 s tick (never latched). Applies only to `Leaf`
/// daemons after the [`OBSERVED_IP_GRACE_TICKS`] (60 s) startup grace:
/// - `Off` always returns `false`.
/// - `Always` ignores the mDNS flags post-grace (still respects the 2-tick
///   grace) for silent multicast blackholes such as AP isolation or split VLANs.
/// - `Auto` enables corroboration only when `!browsing || !advertising`.
#[must_use]
pub const fn observed_ip_corroboration_enabled(
    mode: ParticipationMode,
    browsing: bool,
    advertising: bool,
    ticks_since_start: u32,
    knob: SiteObservedIpMode,
) -> bool {
    if !matches!(mode, ParticipationMode::Leaf) {
        return false;
    }
    if ticks_since_start < OBSERVED_IP_GRACE_TICKS {
        return false;
    }
    // Loopback-only endpoints skip mDNS entirely (browsing == false && advertising == false);
    // harmless because observed-IP matching requires globally routable non-CGNAT IPs on both sides.
    // ant-quic does not yet clear these flags on post-startup runtime exit (saorsa-labs/ant-quic#440);
    // operators affected by that or silent multicast blackholes can set site_observed_ip = "always".
    match knob {
        SiteObservedIpMode::Off => false,
        SiteObservedIpMode::Always => true,
        SiteObservedIpMode::Auto => !browsing || !advertising,
    }
}

/// Normalize v4-mapped IPv6 (`::ffff:a.b.c.d`) to plain IPv4.
#[must_use]
pub fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

/// Whether `ip` is a genuine LAN-private/ULA/link-local address.
///
/// Explicitly excludes loopback (`127/8`, `::1` — handled by flock leases) and
/// CGNAT (`100.64/10` — shared carrier space, not a local LAN, even though
/// `ant_quic::socket_addr_scope` classifies it as `LocalNetwork`).
#[must_use]
pub fn is_local_network_ip(ip: IpAddr) -> bool {
    match normalize_ip(ip) {
        IpAddr::V4(v4) => v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            (segs[0] & 0xfe00) == 0xfc00 || (segs[0] & 0xffc0) == 0xfe80
        }
    }
}

/// Whether `ip` is a globally routable non-CGNAT address eligible for
/// observed-public-IP corroboration.
#[must_use]
pub fn is_eligible_observed_public_ip(ip: IpAddr) -> bool {
    crate::is_globally_routable(normalize_ip(ip))
}

/// Extract eligible `MachineId`s from an `ant-quic` mDNS snapshot.
#[must_use]
pub fn mdns_discovered_peer_ids(snapshot: &ant_quic::mdns::MdnsSnapshot) -> Vec<[u8; 32]> {
    snapshot
        .discovered_peers
        .iter()
        .filter(|peer| peer.eligible)
        .filter_map(|peer| peer.claimed_peer_id.map(|id| id.0))
        .collect()
}

/// Transport-observed direct/relayed origin for one connected peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SitePeerOrigin {
    pub machine_id: [u8; 32],
    pub remote_addr: Option<SocketAddr>,
    pub direct: bool,
}

impl From<&PeerOrigin> for SitePeerOrigin {
    fn from(origin: &PeerOrigin) -> Self {
        Self {
            machine_id: origin.peer_id.0,
            remote_addr: origin.remote_addr,
            direct: origin.direct,
        }
    }
}

/// Pure inputs for [`collect_site_peers`].
#[derive(Debug)]
pub struct SiteCensusInput<'a> {
    pub mode: ParticipationMode,
    pub self_machine_id: [u8; 32],
    pub self_promotable: bool,
    pub host_leases: &'a [HostLeasePeer],
    pub mdns_browsing: bool,
    pub mdns_advertising: bool,
    pub ticks_since_start: u32,
    pub site_observed_ip: SiteObservedIpMode,
    pub mdns_peer_ids: &'a [[u8; 32]],
    pub connected_origins: &'a [SitePeerOrigin],
    pub self_observed_addrs: &'a [SocketAddr],
}

/// Output of one site-peer census and promoter election pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SiteCensusSnapshot {
    /// Total site peer count (`N_site >= 1`, always includes self).
    pub site_peer_count: usize,
    /// Deduplicated count from primary signals (self + flock leases + mDNS + direct LocalNetwork).
    pub primary_peer_count: usize,
    /// Bounded count from secondary observed-public-IP matches (`0` when unused).
    pub observed_ip_peer_count: usize,
    /// True when secondary observed-public-IP corroboration raised `site_peer_count`.
    pub observed_ip_applied: bool,
    /// True when this node is eligible and holds the lowest `MachineId` among
    /// co-located promoter candidates.
    pub site_promoter_elected: bool,
}

/// Returns `true` when `self_id` is the lowest `MachineId` across
/// `{self_id} ∪ eligible_peer_ids`.
#[must_use]
pub fn is_site_promoter(self_id: [u8; 32], eligible_peer_ids: &[[u8; 32]]) -> bool {
    eligible_peer_ids.iter().all(|peer| *peer >= self_id)
}

/// Compute the deduplicated site census and single-promoter election.
#[must_use]
pub fn collect_site_peers(input: &SiteCensusInput<'_>) -> SiteCensusSnapshot {
    let mut primary_peers: HashSet<[u8; 32]> = HashSet::new();
    let mut promoter_candidates: HashSet<[u8; 32]> = HashSet::new();

    primary_peers.insert(input.self_machine_id);

    for lease in input.host_leases {
        primary_peers.insert(lease.machine_id);
        if lease.promotable {
            promoter_candidates.insert(lease.machine_id);
        }
    }

    // mDNS TXT claimed_peer_id is unauthenticated: count toward N_site only,
    // never promoter_candidates (direct LocalNetwork peers authenticate below).
    for &peer_id in input.mdns_peer_ids {
        primary_peers.insert(peer_id);
    }

    for origin in input.connected_origins {
        if !origin.direct {
            continue;
        }
        let Some(addr) = origin.remote_addr else {
            continue;
        };
        let normalized = normalize_v4_mapped_addr(addr);
        if is_local_network_ip(normalized.ip()) {
            primary_peers.insert(origin.machine_id);
            promoter_candidates.insert(origin.machine_id);
        }
    }

    let primary_peer_count = primary_peers.len().max(1);

    let mut observed_ip_peer_count = 0usize;
    if observed_ip_corroboration_enabled(
        input.mode,
        input.mdns_browsing,
        input.mdns_advertising,
        input.ticks_since_start,
        input.site_observed_ip,
    ) {
        let self_public_ips: HashSet<IpAddr> = input
            .self_observed_addrs
            .iter()
            .map(|addr| normalize_ip(addr.ip()))
            .filter(|&ip| is_eligible_observed_public_ip(ip))
            .collect();

        if !self_public_ips.is_empty() {
            let mut matched: HashSet<[u8; 32]> = HashSet::new();
            matched.insert(input.self_machine_id);
            for origin in input.connected_origins {
                if !origin.direct {
                    continue;
                }
                let Some(addr) = origin.remote_addr else {
                    continue;
                };
                let ip = normalize_ip(addr.ip());
                if is_eligible_observed_public_ip(ip) && self_public_ips.contains(&ip) {
                    matched.insert(origin.machine_id);
                }
            }
            if matched.len() > 1 {
                observed_ip_peer_count = matched.len().min(OBSERVED_IP_SITE_CAP);
            }
        }
    }

    let site_peer_count = primary_peer_count.max(observed_ip_peer_count);
    let observed_ip_applied = observed_ip_peer_count > primary_peer_count;
    let candidate_ids: Vec<[u8; 32]> = promoter_candidates.into_iter().collect();
    let site_promoter_elected =
        input.self_promotable && is_site_promoter(input.self_machine_id, &candidate_ids);

    SiteCensusSnapshot {
        site_peer_count,
        primary_peer_count,
        observed_ip_peer_count,
        observed_ip_applied,
        site_promoter_elected,
    }
}

/// Resolved per-node upload cap after applying the per-site budget.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SiteUploadBudgetPlan {
    pub effective_mbps: Option<f64>,
    pub site_cap_active: bool,
}

/// Minimum valid value for `[network] site_min_peers`.
pub const MIN_SITE_MIN_PEERS: usize = 1;

/// Maximum valid value for `[network] site_min_peers`.
pub const MAX_SITE_MIN_PEERS: usize = 64;

/// Validate an explicit `[network] site_min_peers` value (`1..=64`).
///
/// # Errors
/// Returns a human-readable error if the value is `0` or exceeds `64`.
pub fn validate_site_min_peers(explicit: Option<usize>) -> Result<(), String> {
    let Some(peers) = explicit else {
        return Ok(());
    };
    if !(MIN_SITE_MIN_PEERS..=MAX_SITE_MIN_PEERS).contains(&peers) {
        return Err(format!(
            "config key `site_min_peers` under `[network]` must be in {MIN_SITE_MIN_PEERS}..={MAX_SITE_MIN_PEERS} (got {peers})"
        ));
    }
    Ok(())
}

/// Resolve `[network] site_min_peers`, defaulting to `1` and clamping to `1..=64`.
#[must_use]
pub fn resolve_site_min_peers(explicit: Option<usize>) -> usize {
    explicit.map_or(MIN_SITE_MIN_PEERS, |v| {
        v.clamp(MIN_SITE_MIN_PEERS, MAX_SITE_MIN_PEERS)
    })
}

/// Resolve the effective upload cap for a daemon given its participation mode,
/// optional explicit `[network] max_upload_mbps`, resolved `[network]
/// site_max_upload_mbps`, whether `site_max_upload_mbps` was explicitly
/// configured, and live site peer count `n_site`.
///
/// - Default path (`site_max_explicit == false`): for default `Leaf` daemons,
///   `effective = min(node_cap, max(site_max / N_site, 1.0))`; an explicit
///   `max_upload_mbps` is never lowered.
/// - Opt-in path (`site_max_explicit == true`): for `Leaf` daemons with a
///   positive `site_max_mbps`, `effective = min(node_cap, site_max / N_site)`
///   with no `1.0` Mbps floor, even when `max_upload_mbps` is set explicitly.
/// - `max_upload_mbps = 0.0`, `site_max_upload_mbps = 0.0`, and
///   `ParticipationMode::Full` remain untouched.
#[must_use]
pub fn resolve_site_effective_mbps(
    explicit_node_mbps: Option<f64>,
    mode: ParticipationMode,
    site_max_mbps: Option<f64>,
    site_max_explicit: bool,
    n_site: usize,
) -> SiteUploadBudgetPlan {
    let base_cap = resolve_max_upload_mbps(explicit_node_mbps, mode);
    if mode != ParticipationMode::Leaf || (!site_max_explicit && explicit_node_mbps.is_some()) {
        return SiteUploadBudgetPlan {
            effective_mbps: base_cap,
            site_cap_active: false,
        };
    }
    let Some(node_cap) = base_cap else {
        return SiteUploadBudgetPlan {
            effective_mbps: None,
            site_cap_active: false,
        };
    };
    let Some(site_max) = site_max_mbps.filter(|v| v.is_finite() && *v > 0.0) else {
        return SiteUploadBudgetPlan {
            effective_mbps: Some(node_cap),
            site_cap_active: false,
        };
    };
    let divisor = n_site.max(1) as f64;
    let site_share = if site_max_explicit {
        site_max / divisor
    } else {
        (site_max / divisor).max(SITE_UPLOAD_FLOOR_MBPS)
    };
    let effective = node_cap.min(site_share);
    SiteUploadBudgetPlan {
        effective_mbps: Some(effective),
        site_cap_active: site_share < node_cap,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::upload_cap::{
        resolve_site_max_upload_mbps, DEFAULT_LEAF_MAX_UPLOAD_MBPS, DEFAULT_SITE_MAX_UPLOAD_MBPS,
    };

    fn machine(tag: u8) -> [u8; 32] {
        [tag; 32]
    }

    #[test]
    fn budget_table_matches_ruling_floor_disabled_operator_override_and_full() {
        let default_site = resolve_site_max_upload_mbps(None);
        assert_eq!(default_site, Some(DEFAULT_SITE_MAX_UPLOAD_MBPS));

        for n in [0usize, 1, 2] {
            let plan =
                resolve_site_effective_mbps(None, ParticipationMode::Leaf, default_site, false, n);
            assert_eq!(plan.effective_mbps, Some(DEFAULT_LEAF_MAX_UPLOAD_MBPS));
            assert!(!plan.site_cap_active, "N={n} should not activate site cap");
        }

        let n3 = resolve_site_effective_mbps(None, ParticipationMode::Leaf, default_site, false, 3);
        let expected_n3 = 8.0 / 3.0;
        assert!(
            (n3.effective_mbps.expect("n=3 cap") - expected_n3).abs() < 1e-9,
            "expected ~2.67 Mbps at N=3, got {:?}",
            n3.effective_mbps
        );
        assert!(n3.site_cap_active);

        let n4 = resolve_site_effective_mbps(None, ParticipationMode::Leaf, default_site, false, 4);
        assert_eq!(n4.effective_mbps, Some(2.0));
        assert!(n4.site_cap_active);

        for n in [8usize, 9, 12, 50] {
            let plan =
                resolve_site_effective_mbps(None, ParticipationMode::Leaf, default_site, false, n);
            assert_eq!(plan.effective_mbps, Some(1.0), "N={n} must hit 1.0 floor");
            assert!(plan.site_cap_active);
        }

        let off = resolve_site_effective_mbps(
            None,
            ParticipationMode::Leaf,
            resolve_site_max_upload_mbps(Some(0.0)),
            true,
            10,
        );
        assert_eq!(off.effective_mbps, Some(3.0));
        assert!(!off.site_cap_active);

        let explicit_high = resolve_site_effective_mbps(
            Some(5.0),
            ParticipationMode::Leaf,
            default_site,
            false,
            10,
        );
        assert_eq!(explicit_high.effective_mbps, Some(5.0));
        assert!(!explicit_high.site_cap_active);

        let explicit_low = resolve_site_effective_mbps(
            Some(2.0),
            ParticipationMode::Leaf,
            default_site,
            false,
            10,
        );
        assert_eq!(explicit_low.effective_mbps, Some(2.0));
        assert!(!explicit_low.site_cap_active);

        let explicit_off = resolve_site_effective_mbps(
            Some(0.0),
            ParticipationMode::Leaf,
            default_site,
            false,
            10,
        );
        assert_eq!(explicit_off.effective_mbps, None);
        assert!(!explicit_off.site_cap_active);

        let full_default =
            resolve_site_effective_mbps(None, ParticipationMode::Full, default_site, false, 10);
        assert_eq!(full_default.effective_mbps, None);
        assert!(!full_default.site_cap_active);

        let full_explicit = resolve_site_effective_mbps(
            Some(4.0),
            ParticipationMode::Full,
            default_site,
            false,
            10,
        );
        assert_eq!(full_explicit.effective_mbps, Some(4.0));
        assert!(!full_explicit.site_cap_active);
    }

    #[test]
    fn explicit_site_max_bounds_explicit_node_caps_without_floor_inflation() {
        let site_2 = resolve_site_max_upload_mbps(Some(2.0));
        assert_eq!(site_2, Some(2.0));

        // N=1: Mac explicit 2.0 -> 2.0, studio1 explicit 3.0 -> min(3.0, 2.0) = 2.0.
        let mac_n1 =
            resolve_site_effective_mbps(Some(2.0), ParticipationMode::Leaf, site_2, true, 1);
        assert_eq!(mac_n1.effective_mbps, Some(2.0));
        assert!(!mac_n1.site_cap_active);
        let studio1_n1 =
            resolve_site_effective_mbps(Some(3.0), ParticipationMode::Leaf, site_2, true, 1);
        assert_eq!(studio1_n1.effective_mbps, Some(2.0));
        assert!(studio1_n1.site_cap_active);

        // N=2: both explicit nodes share 2.0 / 2 = 1.0 Mbps each.
        for explicit_node in [None, Some(2.0), Some(3.0)] {
            let plan = resolve_site_effective_mbps(
                explicit_node,
                ParticipationMode::Leaf,
                site_2,
                true,
                2,
            );
            assert_eq!(plan.effective_mbps, Some(1.0));
            assert!(plan.site_cap_active);
        }

        // N=3, 4, 8: no 1.0 Mbps floor inflation on explicit site_max_upload_mbps.
        for (n, expected) in [(3usize, 2.0 / 3.0), (4, 0.5), (8, 0.25)] {
            let plan =
                resolve_site_effective_mbps(Some(2.0), ParticipationMode::Leaf, site_2, true, n);
            assert!(
                (plan.effective_mbps.expect("effective") - expected).abs() < 1e-9,
                "N={n}: expected {expected}, got {:?}",
                plan.effective_mbps
            );
            assert!(plan.site_cap_active);
        }

        // Small explicit budget: 1.5 / 2 = 0.75 Mbps (not inflated to 1.0).
        let small = resolve_site_effective_mbps(
            Some(2.0),
            ParticipationMode::Leaf,
            resolve_site_max_upload_mbps(Some(1.5)),
            true,
            2,
        );
        assert_eq!(small.effective_mbps, Some(0.75));
        assert!(small.site_cap_active);

        // Node cap lower than site share keeps node cap and site_cap_active = false.
        let lower_node =
            resolve_site_effective_mbps(Some(0.5), ParticipationMode::Leaf, site_2, true, 2);
        assert_eq!(lower_node.effective_mbps, Some(0.5));
        assert!(!lower_node.site_cap_active);

        // 0.0 per-node opt-out still disables the cap even with explicit site_max.
        let node_off =
            resolve_site_effective_mbps(Some(0.0), ParticipationMode::Leaf, site_2, true, 2);
        assert_eq!(node_off.effective_mbps, None);
        assert!(!node_off.site_cap_active);

        // Full mode remains untouched even with explicit site_max.
        let full_default =
            resolve_site_effective_mbps(None, ParticipationMode::Full, site_2, true, 4);
        assert_eq!(full_default.effective_mbps, None);
        assert!(!full_default.site_cap_active);
        let full_explicit =
            resolve_site_effective_mbps(Some(4.0), ParticipationMode::Full, site_2, true, 4);
        assert_eq!(full_explicit.effective_mbps, Some(4.0));
        assert!(!full_explicit.site_cap_active);
    }

    #[test]
    fn site_min_peers_validation_and_resolution() {
        assert!(validate_site_min_peers(None).is_ok());
        assert!(validate_site_min_peers(Some(1)).is_ok());
        assert!(validate_site_min_peers(Some(2)).is_ok());
        assert!(validate_site_min_peers(Some(64)).is_ok());

        let zero_err = validate_site_min_peers(Some(0)).unwrap_err();
        assert!(zero_err.contains("site_min_peers"));
        let high_err = validate_site_min_peers(Some(65)).unwrap_err();
        assert!(high_err.contains("site_min_peers"));

        assert_eq!(resolve_site_min_peers(None), 1);
        assert_eq!(resolve_site_min_peers(Some(0)), 1);
        assert_eq!(resolve_site_min_peers(Some(2)), 2);
        assert_eq!(resolve_site_min_peers(Some(64)), 64);
        assert_eq!(resolve_site_min_peers(Some(99)), 64);
    }

    #[test]
    fn flock_lease_census_counts_live_guards_releases_on_drop_and_ignores_stale_files() {
        let dir = tempfile::tempdir().expect("tempdir");
        let leases_dir = dir.path().join(SITE_LEASES_DIR_NAME);

        let id_a = machine(0x01);
        let id_b = machine(0x02);
        let id_c = machine(0x03);
        let id_stale = machine(0x04);

        let guard_a = SiteLeaseGuard::acquire(&leases_dir, id_a, true).expect("acquire a");
        let guard_b = SiteLeaseGuard::acquire(&leases_dir, id_b, true).expect("acquire b");
        let guard_c = SiteLeaseGuard::acquire(&leases_dir, id_c, false).expect("acquire c");

        std::fs::write(
            lease_file_path(&leases_dir, id_stale),
            "pid=999999\npromotable=1\n",
        )
        .expect("write stale lock");
        std::fs::write(leases_dir.join("not-a-machine.lock"), "pid=1\n").expect("write noise");
        std::fs::write(leases_dir.join("readme.txt"), "ignore\n").expect("write txt");

        let from_a = scan_host_lease_peers(&leases_dir, id_a);
        assert_eq!(from_a.len(), 2);
        assert!(from_a.contains(&HostLeasePeer {
            machine_id: id_b,
            promotable: true
        }));
        assert!(from_a.contains(&HostLeasePeer {
            machine_id: id_c,
            promotable: false
        }));

        drop(guard_b);
        let after_drop = scan_host_lease_peers(&leases_dir, id_a);
        assert_eq!(
            after_drop,
            vec![HostLeasePeer {
                machine_id: id_c,
                promotable: false
            }]
        );

        let reacquired_b =
            SiteLeaseGuard::acquire(&leases_dir, id_b, true).expect("reacquire after drop");
        let after_reacquire = scan_host_lease_peers(&leases_dir, id_a);
        assert_eq!(after_reacquire.len(), 2);

        drop(reacquired_b);
        drop(guard_c);
        drop(guard_a);
        assert!(scan_host_lease_peers(&leases_dir, id_a).is_empty());
    }

    #[test]
    fn census_deduplicates_across_sources_and_excludes_cgnat_and_relayed() {
        let self_id = machine(0x10);
        let peer_lan = machine(0x20);
        let peer_mdns_only = machine(0x30);
        let peer_cgnat = machine(0x40);
        let peer_relayed = machine(0x50);
        let peer_loopback = machine(0x60);

        let host_leases = [HostLeasePeer {
            machine_id: peer_lan,
            promotable: true,
        }];
        let mdns_peers = [self_id, peer_lan, peer_mdns_only];
        let origins = [
            SitePeerOrigin {
                machine_id: peer_lan,
                remote_addr: Some("192.168.1.25:5483".parse().expect("lan addr")),
                direct: true,
            },
            SitePeerOrigin {
                machine_id: peer_cgnat,
                remote_addr: Some("100.64.1.10:5483".parse().expect("cgnat addr")),
                direct: true,
            },
            SitePeerOrigin {
                machine_id: peer_relayed,
                remote_addr: Some("192.168.1.99:5483".parse().expect("relayed lan addr")),
                direct: false,
            },
            SitePeerOrigin {
                machine_id: peer_loopback,
                remote_addr: Some("127.0.0.1:5483".parse().expect("loopback")),
                direct: true,
            },
        ];

        let snap = collect_site_peers(&SiteCensusInput {
            mode: ParticipationMode::Leaf,
            self_machine_id: self_id,
            self_promotable: true,
            host_leases: &host_leases,
            mdns_browsing: true,
            mdns_advertising: true,
            ticks_since_start: OBSERVED_IP_GRACE_TICKS,
            site_observed_ip: SiteObservedIpMode::Auto,
            mdns_peer_ids: &mdns_peers,
            connected_origins: &origins,
            self_observed_addrs: &["93.184.216.34:5483".parse().expect("global")],
        });

        assert_eq!(snap.primary_peer_count, 3);
        assert_eq!(snap.site_peer_count, 3);
        assert_eq!(snap.observed_ip_peer_count, 0);
        assert!(!snap.observed_ip_applied);
        assert!(snap.site_promoter_elected);
    }

    #[test]
    fn parse_site_observed_ip_mode_accepts_known_values_and_rejects_unknown() {
        assert_eq!(
            parse_site_observed_ip_mode("auto").expect("auto"),
            SiteObservedIpMode::Auto
        );
        assert_eq!(
            parse_site_observed_ip_mode(" AUTO ").expect("AUTO"),
            SiteObservedIpMode::Auto
        );
        assert_eq!(
            parse_site_observed_ip_mode("always").expect("always"),
            SiteObservedIpMode::Always
        );
        assert_eq!(
            parse_site_observed_ip_mode("off").expect("off"),
            SiteObservedIpMode::Off
        );
        let err = parse_site_observed_ip_mode("sometimes").unwrap_err();
        assert!(
            err.contains("site_observed_ip") && err.contains("sometimes"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn observed_ip_corroboration_enabled_truth_table() {
        use ParticipationMode::{Full, Leaf};
        use SiteObservedIpMode::{Always, Auto, Off};

        let cases: &[(ParticipationMode, bool, bool, u32, SiteObservedIpMode, bool)] = &[
            // Auto + healthy mDNS (both browsing and advertising) -> always false.
            (Leaf, true, true, 0, Auto, false),
            (Leaf, true, true, 1, Auto, false),
            (Leaf, true, true, 2, Auto, false),
            (Leaf, true, true, 10, Auto, false),
            // Auto + !browsing -> false during 2-tick grace, true after grace.
            (Leaf, false, true, 0, Auto, false),
            (Leaf, false, true, 1, Auto, false),
            (Leaf, false, true, 2, Auto, true),
            (Leaf, false, true, 5, Auto, true),
            // Auto + !advertising -> false during 2-tick grace, true after grace.
            (Leaf, true, false, 0, Auto, false),
            (Leaf, true, false, 1, Auto, false),
            (Leaf, true, false, 2, Auto, true),
            (Leaf, true, false, 5, Auto, true),
            // Auto + neither (e.g. mDNS failed or loopback-only) -> false during grace, true after.
            (Leaf, false, false, 0, Auto, false),
            (Leaf, false, false, 1, Auto, false),
            (Leaf, false, false, 2, Auto, true),
            // Always ignores mDNS flags, still respects the 2-tick startup grace.
            (Leaf, true, true, 0, Always, false),
            (Leaf, true, true, 1, Always, false),
            (Leaf, true, true, 2, Always, true),
            (Leaf, false, true, 1, Always, false),
            (Leaf, false, true, 2, Always, true),
            (Leaf, true, false, 2, Always, true),
            (Leaf, false, false, 2, Always, true),
            // Off -> always false.
            (Leaf, true, true, 2, Off, false),
            (Leaf, false, true, 2, Off, false),
            (Leaf, true, false, 2, Off, false),
            (Leaf, false, false, 0, Off, false),
            (Leaf, false, false, 10, Off, false),
            // Full mode -> always false regardless of flags, ticks, or knob.
            (Full, false, false, 2, Auto, false),
            (Full, true, true, 2, Always, false),
            (Full, false, false, 10, Always, false),
            (Full, false, false, 10, Off, false),
        ];

        for &(mode, browsing, advertising, ticks, knob, expected) in cases {
            assert_eq!(
                observed_ip_corroboration_enabled(mode, browsing, advertising, ticks, knob),
                expected,
                "mode={mode:?} browsing={browsing} advertising={advertising} ticks={ticks} knob={knob:?}"
            );
        }

        // Re-evaluated each tick (not latched): recovering both flags disables it immediately.
        assert!(observed_ip_corroboration_enabled(
            Leaf, false, true, 2, Auto
        ));
        assert!(!observed_ip_corroboration_enabled(
            Leaf, true, true, 3, Auto
        ));
    }

    #[test]
    fn observed_ip_corroboration_respects_grace_knobs_cgnat_v4_mapped_cap_and_no_summing() {
        let self_id = machine(0x10);
        let global_ip: SocketAddr = "93.184.216.34:5483".parse().expect("global");
        let v4_mapped_global: SocketAddr = "[::ffff:93.184.216.34]:5484".parse().expect("mapped");
        let cgnat_ip: SocketAddr = "100.64.10.20:5483".parse().expect("cgnat");
        let lan_ip: SocketAddr = "192.168.1.50:5483".parse().expect("lan");
        let other_global: SocketAddr = "1.1.1.1:5483".parse().expect("other");

        let mut origins: Vec<SitePeerOrigin> = (1u8..=8)
            .map(|i| SitePeerOrigin {
                machine_id: machine(0x20 + i),
                remote_addr: Some(if i == 1 { v4_mapped_global } else { global_ip }),
                direct: true,
            })
            .collect();
        origins.push(SitePeerOrigin {
            machine_id: machine(0x90),
            remote_addr: Some(global_ip),
            direct: false,
        });
        origins.push(SitePeerOrigin {
            machine_id: machine(0x91),
            remote_addr: Some(other_global),
            direct: true,
        });

        // Auto + healthy mDNS (browsing && advertising): observed IP is NOT applied.
        let healthy = collect_site_peers(&SiteCensusInput {
            mode: ParticipationMode::Leaf,
            self_machine_id: self_id,
            self_promotable: true,
            host_leases: &[],
            mdns_browsing: true,
            mdns_advertising: true,
            ticks_since_start: 5,
            site_observed_ip: SiteObservedIpMode::Auto,
            mdns_peer_ids: &[],
            connected_origins: &origins,
            self_observed_addrs: &[global_ip],
        });
        assert_eq!(healthy.site_peer_count, 1);
        assert_eq!(healthy.observed_ip_peer_count, 0);
        assert!(!healthy.observed_ip_applied);

        // During 2-tick startup grace, even !browsing (Auto) and Always do not apply.
        for (browsing, advertising, knob) in [
            (false, true, SiteObservedIpMode::Auto),
            (true, true, SiteObservedIpMode::Always),
        ] {
            let in_grace = collect_site_peers(&SiteCensusInput {
                mode: ParticipationMode::Leaf,
                self_machine_id: self_id,
                self_promotable: true,
                host_leases: &[],
                mdns_browsing: browsing,
                mdns_advertising: advertising,
                ticks_since_start: 1,
                site_observed_ip: knob,
                mdns_peer_ids: &[],
                connected_origins: &origins,
                self_observed_addrs: &[global_ip],
            });
            assert_eq!(in_grace.observed_ip_peer_count, 0);
            assert_eq!(in_grace.site_peer_count, 1);
            assert!(!in_grace.observed_ip_applied);
        }

        // Post-grace with !advertising (Auto) or Always (silent multicast blackhole): cap 4 includes self.
        for (browsing, advertising, knob) in [
            (false, true, SiteObservedIpMode::Auto),
            (true, false, SiteObservedIpMode::Auto),
            (true, true, SiteObservedIpMode::Always),
        ] {
            let active = collect_site_peers(&SiteCensusInput {
                mode: ParticipationMode::Leaf,
                self_machine_id: self_id,
                self_promotable: true,
                host_leases: &[],
                mdns_browsing: browsing,
                mdns_advertising: advertising,
                ticks_since_start: OBSERVED_IP_GRACE_TICKS,
                site_observed_ip: knob,
                mdns_peer_ids: &[],
                connected_origins: &origins,
                self_observed_addrs: &[global_ip],
            });
            assert_eq!(active.primary_peer_count, 1);
            assert_eq!(active.observed_ip_peer_count, OBSERVED_IP_SITE_CAP);
            assert_eq!(active.site_peer_count, OBSERVED_IP_SITE_CAP);
            assert!(active.observed_ip_applied);
        }

        // Off never applies even post-grace with both mDNS flags false.
        let off = collect_site_peers(&SiteCensusInput {
            mode: ParticipationMode::Leaf,
            self_machine_id: self_id,
            self_promotable: true,
            host_leases: &[],
            mdns_browsing: false,
            mdns_advertising: false,
            ticks_since_start: 10,
            site_observed_ip: SiteObservedIpMode::Off,
            mdns_peer_ids: &[],
            connected_origins: &origins,
            self_observed_addrs: &[global_ip],
        });
        assert_eq!(off.observed_ip_peer_count, 0);
        assert_eq!(off.site_peer_count, 1);

        // IPv4-mapped IPv6 canonicalisation works on BOTH own observed addr and peer remote_addr.
        let v4_mapped_self = collect_site_peers(&SiteCensusInput {
            mode: ParticipationMode::Leaf,
            self_machine_id: self_id,
            self_promotable: true,
            host_leases: &[],
            mdns_browsing: false,
            mdns_advertising: true,
            ticks_since_start: OBSERVED_IP_GRACE_TICKS,
            site_observed_ip: SiteObservedIpMode::Auto,
            mdns_peer_ids: &[],
            connected_origins: &[SitePeerOrigin {
                machine_id: machine(0x21),
                remote_addr: Some(global_ip),
                direct: true,
            }],
            self_observed_addrs: &[v4_mapped_global],
        });
        assert_eq!(v4_mapped_self.observed_ip_peer_count, 2);
        assert_eq!(v4_mapped_self.site_peer_count, 2);

        // Relayed-only peers and self-only matches never trigger observed-IP corroboration.
        let relayed_or_self = collect_site_peers(&SiteCensusInput {
            mode: ParticipationMode::Leaf,
            self_machine_id: self_id,
            self_promotable: true,
            host_leases: &[],
            mdns_browsing: false,
            mdns_advertising: false,
            ticks_since_start: OBSERVED_IP_GRACE_TICKS,
            site_observed_ip: SiteObservedIpMode::Always,
            mdns_peer_ids: &[],
            connected_origins: &[
                SitePeerOrigin {
                    machine_id: machine(0x21),
                    remote_addr: Some(global_ip),
                    direct: false,
                },
                SitePeerOrigin {
                    machine_id: self_id,
                    remote_addr: Some(global_ip),
                    direct: true,
                },
            ],
            self_observed_addrs: &[global_ip],
        });
        assert_eq!(relayed_or_self.site_peer_count, 1);
        assert_eq!(relayed_or_self.observed_ip_peer_count, 0);

        // CGNAT 100.64/10 and non-global addresses are excluded on BOTH sides.
        let cgnat_and_non_global = collect_site_peers(&SiteCensusInput {
            mode: ParticipationMode::Leaf,
            self_machine_id: self_id,
            self_promotable: true,
            host_leases: &[],
            mdns_browsing: false,
            mdns_advertising: false,
            ticks_since_start: OBSERVED_IP_GRACE_TICKS,
            site_observed_ip: SiteObservedIpMode::Always,
            mdns_peer_ids: &[],
            connected_origins: &[
                SitePeerOrigin {
                    machine_id: machine(0x22),
                    remote_addr: Some(cgnat_ip),
                    direct: true,
                },
                SitePeerOrigin {
                    machine_id: machine(0x23),
                    remote_addr: Some("[::ffff:100.127.255.254]:5483".parse().expect("cgnat6")),
                    direct: true,
                },
                SitePeerOrigin {
                    machine_id: machine(0x24),
                    remote_addr: Some(lan_ip),
                    direct: true,
                },
            ],
            self_observed_addrs: &[
                cgnat_ip,
                "[::ffff:100.127.255.254]:5483".parse().expect("cgnat6"),
                lan_ip,
            ],
        });
        assert!(!is_eligible_observed_public_ip(cgnat_ip.ip()));
        assert!(!is_local_network_ip(cgnat_ip.ip()));
        assert!(!is_eligible_observed_public_ip(lan_ip.ip()));
        assert_eq!(cgnat_and_non_global.observed_ip_peer_count, 0);

        // N_site = max(primary_union, N_obs) — NO summing of N_obs with the primary union.
        let no_sum = collect_site_peers(&SiteCensusInput {
            mode: ParticipationMode::Leaf,
            self_machine_id: self_id,
            self_promotable: true,
            host_leases: &[HostLeasePeer {
                machine_id: machine(0x05),
                promotable: true,
            }],
            mdns_browsing: false,
            mdns_advertising: true,
            ticks_since_start: OBSERVED_IP_GRACE_TICKS,
            site_observed_ip: SiteObservedIpMode::Auto,
            mdns_peer_ids: &[],
            connected_origins: &[
                SitePeerOrigin {
                    machine_id: machine(0x31),
                    remote_addr: Some(global_ip),
                    direct: true,
                },
                SitePeerOrigin {
                    machine_id: machine(0x32),
                    remote_addr: Some(global_ip),
                    direct: true,
                },
            ],
            self_observed_addrs: &[global_ip],
        });
        assert_eq!(no_sum.primary_peer_count, 2);
        assert_eq!(no_sum.observed_ip_peer_count, 3);
        assert_eq!(no_sum.site_peer_count, 3);
        assert!(no_sum.observed_ip_applied);

        let primary_wins = collect_site_peers(&SiteCensusInput {
            mode: ParticipationMode::Leaf,
            self_machine_id: self_id,
            self_promotable: true,
            host_leases: &[
                HostLeasePeer {
                    machine_id: machine(0x05),
                    promotable: true,
                },
                HostLeasePeer {
                    machine_id: machine(0x06),
                    promotable: true,
                },
                HostLeasePeer {
                    machine_id: machine(0x07),
                    promotable: true,
                },
            ],
            mdns_browsing: false,
            mdns_advertising: true,
            ticks_since_start: OBSERVED_IP_GRACE_TICKS,
            site_observed_ip: SiteObservedIpMode::Auto,
            mdns_peer_ids: &[],
            connected_origins: &[SitePeerOrigin {
                machine_id: machine(0x31),
                remote_addr: Some(global_ip),
                direct: true,
            }],
            self_observed_addrs: &[global_ip],
        });
        assert_eq!(primary_wins.primary_peer_count, 4);
        assert_eq!(primary_wins.observed_ip_peer_count, 2);
        assert_eq!(primary_wins.site_peer_count, 4);
        assert!(!primary_wins.observed_ip_applied);
    }

    #[test]
    fn single_promoter_election_order_non_promotable_exclusion_and_failover() {
        let id_a = machine(0x01);
        let id_b = machine(0x02);
        let id_c = machine(0x03);

        assert!(is_site_promoter(id_a, &[id_b, id_c]));
        assert!(!is_site_promoter(id_b, &[id_a, id_c]));
        assert!(!is_site_promoter(id_c, &[id_a, id_b]));

        // After A exits, B wins election and C still defers to B.
        assert!(is_site_promoter(id_b, &[id_c]));
        assert!(!is_site_promoter(id_c, &[id_b]));

        // A non-promotable same-host peer with a lower MachineId counts in N_site
        // without stealing the promoter slot from an eligible peer.
        let snap_b = collect_site_peers(&SiteCensusInput {
            mode: ParticipationMode::Leaf,
            self_machine_id: id_b,
            self_promotable: true,
            host_leases: &[
                HostLeasePeer {
                    machine_id: id_a,
                    promotable: false,
                },
                HostLeasePeer {
                    machine_id: id_c,
                    promotable: true,
                },
            ],
            mdns_browsing: true,
            mdns_advertising: true,
            ticks_since_start: OBSERVED_IP_GRACE_TICKS,
            site_observed_ip: SiteObservedIpMode::Auto,
            mdns_peer_ids: &[],
            connected_origins: &[],
            self_observed_addrs: &[],
        });
        assert_eq!(snap_b.site_peer_count, 3);
        assert!(snap_b.site_promoter_elected);

        // Observed-IP peers never suppress single-promoter election (even under Always).
        let global: SocketAddr = "93.184.216.34:5483".parse().expect("global");
        let snap_obs = collect_site_peers(&SiteCensusInput {
            mode: ParticipationMode::Leaf,
            self_machine_id: id_b,
            self_promotable: true,
            host_leases: &[],
            mdns_browsing: false,
            mdns_advertising: false,
            ticks_since_start: OBSERVED_IP_GRACE_TICKS,
            site_observed_ip: SiteObservedIpMode::Always,
            mdns_peer_ids: &[],
            connected_origins: &[SitePeerOrigin {
                machine_id: id_a,
                remote_addr: Some(global),
                direct: true,
            }],
            self_observed_addrs: &[global],
        });
        assert_eq!(snap_obs.site_peer_count, 2);
        assert!(snap_obs.site_promoter_elected);
    }

    #[test]
    fn mdns_peers_count_in_site_census_but_never_enter_promoter_election() {
        let id_low = machine(0x01);
        let id_self = machine(0x10);
        let global: SocketAddr = "93.184.216.34:5483".parse().expect("global");
        let lan: SocketAddr = "192.168.1.25:5483".parse().expect("lan");

        // An mDNS-only lower MachineId counts toward N_site but never takes the promoter slot.
        let mdns_only = collect_site_peers(&SiteCensusInput {
            mode: ParticipationMode::Leaf,
            self_machine_id: id_self,
            self_promotable: true,
            host_leases: &[],
            mdns_browsing: true,
            mdns_advertising: true,
            ticks_since_start: OBSERVED_IP_GRACE_TICKS,
            site_observed_ip: SiteObservedIpMode::Auto,
            mdns_peer_ids: &[id_low],
            connected_origins: &[],
            self_observed_addrs: &[],
        });
        assert_eq!(mdns_only.primary_peer_count, 2);
        assert_eq!(mdns_only.site_peer_count, 2);
        assert!(mdns_only.site_promoter_elected);

        // Even when the claimed lower ID matches a connected peer over a relayed or
        // global origin (e.g. a public bootstrap seed), mDNS still cannot suppress promotion.
        for (addr, direct) in [(global, false), (global, true), (lan, false)] {
            let spoofed = collect_site_peers(&SiteCensusInput {
                mode: ParticipationMode::Leaf,
                self_machine_id: id_self,
                self_promotable: true,
                host_leases: &[],
                mdns_browsing: true,
                mdns_advertising: true,
                ticks_since_start: OBSERVED_IP_GRACE_TICKS,
                site_observed_ip: SiteObservedIpMode::Auto,
                mdns_peer_ids: &[id_low],
                connected_origins: &[SitePeerOrigin {
                    machine_id: id_low,
                    remote_addr: Some(addr),
                    direct,
                }],
                self_observed_addrs: &[],
            });
            assert_eq!(spoofed.primary_peer_count, 2);
            assert_eq!(spoofed.site_peer_count, 2);
            assert!(
                spoofed.site_promoter_elected,
                "mDNS claim matching addr={addr} direct={direct} must not steal promoter slot"
            );
        }
    }

    #[test]
    fn direct_local_network_peer_with_lower_machine_id_defers_promotion() {
        let id_low = machine(0x01);
        let id_self = machine(0x10);
        let id_high = machine(0x20);
        let lan: SocketAddr = "192.168.1.25:5483".parse().expect("lan");

        let deferred = collect_site_peers(&SiteCensusInput {
            mode: ParticipationMode::Leaf,
            self_machine_id: id_self,
            self_promotable: true,
            host_leases: &[],
            mdns_browsing: true,
            mdns_advertising: true,
            ticks_since_start: OBSERVED_IP_GRACE_TICKS,
            site_observed_ip: SiteObservedIpMode::Auto,
            mdns_peer_ids: &[],
            connected_origins: &[SitePeerOrigin {
                machine_id: id_low,
                remote_addr: Some(lan),
                direct: true,
            }],
            self_observed_addrs: &[],
        });
        assert_eq!(deferred.primary_peer_count, 2);
        assert_eq!(deferred.site_peer_count, 2);
        assert!(!deferred.site_promoter_elected);

        // A direct LocalNetwork peer with a higher MachineId counts in N_site while self wins.
        let elected = collect_site_peers(&SiteCensusInput {
            mode: ParticipationMode::Leaf,
            self_machine_id: id_self,
            self_promotable: true,
            host_leases: &[],
            mdns_browsing: true,
            mdns_advertising: true,
            ticks_since_start: OBSERVED_IP_GRACE_TICKS,
            site_observed_ip: SiteObservedIpMode::Auto,
            mdns_peer_ids: &[],
            connected_origins: &[SitePeerOrigin {
                machine_id: id_high,
                remote_addr: Some(lan),
                direct: true,
            }],
            self_observed_addrs: &[],
        });
        assert_eq!(elected.primary_peer_count, 2);
        assert_eq!(elected.site_peer_count, 2);
        assert!(elected.site_promoter_elected);
    }

    #[test]
    fn site_lease_ensure_acquired_retries_after_contention_and_truncates_cleanly() {
        let dir = tempfile::tempdir().expect("tempdir");
        let leases_dir = dir.path().join(SITE_LEASES_DIR_NAME);
        let id_self = machine(0x11);
        let id_observer = machine(0x22);

        // Pre-populate a longer stale lease file to verify write-before-truncate
        // trims trailing bytes and records promotable=0 accurately.
        std::fs::create_dir_all(&leases_dir).expect("create dir");
        std::fs::write(
            lease_file_path(&leases_dir, id_self),
            "pid=999999999999\npromotable=1\nextra-stale-padding-line\n",
        )
        .expect("seed longer stale file");

        let blocker = SiteLeaseGuard::acquire(&leases_dir, id_self, true).expect("blocker lock");
        let mut guard: Option<SiteLeaseGuard> = None;

        // Full mode never acquires a site lease.
        assert!(!SiteLeaseGuard::ensure_acquired(
            &mut guard,
            ParticipationMode::Full,
            &leases_dir,
            id_self,
            false,
        )
        .expect("full mode no-op"));
        assert!(guard.is_none());

        // Contended Leaf retry returns WouldBlock and leaves guard as None.
        let err = SiteLeaseGuard::ensure_acquired(
            &mut guard,
            ParticipationMode::Leaf,
            &leases_dir,
            id_self,
            false,
        )
        .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::WouldBlock);
        assert!(guard.is_none());

        // Once the competing holder drops, retry acquires and publishes promotable=0.
        drop(blocker);
        assert!(SiteLeaseGuard::ensure_acquired(
            &mut guard,
            ParticipationMode::Leaf,
            &leases_dir,
            id_self,
            false,
        )
        .expect("retry succeeds"));
        assert!(guard.is_some());

        // Subsequent tick with an already-held guard is a no-op.
        assert!(!SiteLeaseGuard::ensure_acquired(
            &mut guard,
            ParticipationMode::Leaf,
            &leases_dir,
            id_self,
            false,
        )
        .expect("already held no-op"));

        let peers = scan_host_lease_peers(&leases_dir, id_observer);
        assert_eq!(
            peers,
            vec![HostLeasePeer {
                machine_id: id_self,
                promotable: false,
            }]
        );
        let raw = std::fs::read_to_string(lease_file_path(&leases_dir, id_self)).expect("read");
        assert!(!raw.contains("extra-stale-padding"));
        assert!(raw.contains("promotable=0\n"));
    }
}
