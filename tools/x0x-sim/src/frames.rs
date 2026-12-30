//! Byte sizes and protocol constants. Each entry names its source:
//! `[D]` a design note, `[C]` x0x / saorsa-gossip 0.7.13 / ant-quic 0.37.4 code,
//! `[M]` the XX-315 capture, `[A]` an assumption of this model.

pub const SEC: u64 = 1_000_000;
pub const MS: u64 = 1_000;

/// `[C]` ML-DSA-65 public key and signature.
pub const PQ_KEY: u64 = 1_952;
pub const PQ_SIG: u64 = 3_309;
/// `[D]` 5.26 KB outer key + signature on a signed gossip frame.
pub const OUTER_SIG: u64 = PQ_KEY + PQ_SIG;
/// `[D]` ~6.7 KB signed `IdentitySummary`.
pub const IDENTITY_SUMMARY: u64 = 6_700;
/// `[A]` A signed `MachineRecord`: key, signature, addresses and flags.
pub const MACHINE_RECORD: u64 = OUTER_SIG + 180;
/// `[D]` `PushDigest`.
pub const PUSH_DIGEST: u64 = 48;
/// `[D]` `RECORD_HAVE`.
pub const RECORD_HAVE: u64 = 76;
/// `[D]` Typed-DM carrier cap.
pub const CARRIER_CAP: u64 = 49_152;
/// `[D]` `SGPX\x01` hint, upper bound per peer.
pub const SGPX_HINT: u64 = 112;

/// `[M]` Unsigned control op: 167,015,125 B / 2,217,075 ops on M5.
pub const CONTROL_OP: u64 = 75;
/// `[M]` 28,284,876 B / 37,731 anti-entropy messages on M5.
pub const ANTI_ENTROPY: u64 = 750;
/// `[M]` SWIM ping or ack: T1 Leaves send 1,950 B of membership traffic per minute at
/// about six messages per second. The datagram overhead comes on top.
pub const SWIM_MSG: u64 = 5;
/// `[A]` Shuffle entry without a hint.
pub const SHUFFLE_ENTRY: u64 = 34;
/// `[A]` Small request or reply: lease, sync, pull, ack.
pub const SMALL_RPC: u64 = 100;
/// `[A]` Typed DM carrying a short text plus its inner ML-DSA-65 signature.
pub const DM_FRAME: u64 = 6_000;
/// `[A]` Application payload with inner signature, before the outer signature.
pub const APP_INNER: u64 = 4_500;

/// `[A]` Datagram payload and per-datagram QUIC header + AEAD overhead.
pub const DATAGRAM: u64 = 1_200;
pub const DATAGRAM_OVERHEAD: u64 = 40;
/// `[A]` QUIC acknowledges every second datagram with a packet of its own.
pub const ACK_BYTES: f64 = 45.0 / 2.0;
/// `[M]` One presence beacon: T1 sends 237,248 B to 44 peers per round. `[C]` Every 60 s
/// to every peer; Step 4 retires it.
pub const BEACON: u64 = 5_392;
/// `[M]` Signed `KEY_CACHE_CONTROL` frame, and how many a node returns per gossip payload
/// it receives: 85 for 375 in T1 base45, 185 for 1,131 in netem45, mean of the two ratios.
pub const KEY_CACHE_CONTROL: u64 = 5_440;
pub const KEY_CACHE_PER_PAYLOAD: f64 = 0.196;
/// `[A]` QUIC handshake with ML-KEM-768 and mutual raw ML-DSA-65 keys: a padded
/// two-datagram ClientHello plus client key+sig, against ciphertext plus server key+sig.
pub const HANDSHAKE_CLIENT: u64 = 2_400 + OUTER_SIG;
pub const HANDSHAKE_SERVER: u64 = 1_088 + OUTER_SIG + 200;
/// `[A]` A dial to a dead peer: three padded Initials.
pub const DEAD_DIAL: u64 = 3 * DATAGRAM;

/// `[M]` 74,309,848,337 ns / 211,525 verifies on M5.
pub const VERIFY_US: u64 = 351;
/// `[M]` `dispatcher.pubsub_workers` on M5.
pub const VERIFY_WORKERS: u64 = 2;

/// `[C]` PlumTree constants.
pub const GRAFT_PRIMARY: u64 = 80 * MS;
pub const GRAFT_FALLBACK: u64 = 120 * MS;
/// `IHAVE_FLUSH_INTERVAL_MS`. The crate uses it for sessions without Wave 2 control
/// frames; `WAVE2_NORMAL_COALESCE_INTERVAL` is 300 ms. The team settled on 100 ms for the
/// model, and `--ihave-flush-ms 300` measures the difference.
pub const COALESCE_NORMAL: u64 = 100 * MS;
pub const COALESCE_CRITICAL: u64 = 20 * MS;
pub const MAINTAIN: u64 = 30 * SEC;
/// `DUPLICATE_PRUNE_BACKOFF`: no graft of a pruned peer for this long.
pub const PRUNE_BACKOFF: u64 = 10 * SEC;
/// A duplicate triggers at most one wire PRUNE per peer in this time.
pub const WIRE_PRUNE_EVERY: u64 = SEC;
pub const D_LAZY: usize = 6;
/// `[C]` x0x installs `FULL_EAGER_DEGREE_CEILING = 3` (`src/gossip/pubsub.rs`), below the
/// 6 to 12 of saorsa-gossip-pubsub 0.7.12 and 0.7.13. The crate refills to `6.min(ceiling)`
/// and refuses a GRAFT at the ceiling, so 3 is both bounds. v0.70.0 and v0.73.0 agree.
/// Plane D leaf links are outside these three slots.
pub const FULL_EAGER: usize = 3;
/// `[M]` `egress_budget.leaf_max_eager_degree`.
pub const LEAF_EAGER: usize = 2;
pub const MAX_FALLBACK_PEERS: usize = 8;
pub const CACHE_AGE: u64 = 60 * SEC;

/// `[C]` Publication cadences in seconds.
pub const HEARTBEAT_S: f64 = 600.0;
pub const REANNOUNCE_MIN_S: u64 = 30;
pub const REANNOUNCE_MAX_S: u64 = 600;
pub const REANNOUNCE_RESET_S: u64 = 1_200;
pub const SNAPSHOT_SETTLE: u64 = 2 * SEC;
pub const SNAPSHOT_COOLDOWN: u64 = 600 * SEC;
pub const SNAPSHOT_BURST: u8 = 2;
pub const SNAPSHOT_REFILL: u64 = 300 * SEC;
pub const SNAPSHOT_FALLBACK_S: f64 = 7_200.0;
/// `[C]` Keepalive for translated paths, shuffle period, SWIM probes per second.
pub const KEEPALIVE_S: f64 = 22.0;
pub const SHUFFLE_S: f64 = 30.0;
pub const SHUFFLE_PEERS: u64 = 7;
pub const SWIM_PROBES_PER_S: f64 = 3.0;
/// `[C]` Half of the 300 s default lease.
pub const LEASE_RENEW_S: f64 = 150.0;
/// `[A]` 20 Mbit/s physical uplink.
pub const UPLINK_BYTES_PER_S: f64 = 2.5e6;
/// `[C]` Lowest cap that `upload_cap.rs` gives a Leaf: the 1 Mbps floor of a shared site,
/// which T1 ran at. A Leaf alone on its site gets 3 Mbps (375,000 B/s).
pub const LEAF_CAP_BYTES_PER_S: f64 = 125_000.0;
/// `[A]` Time to give up on a peer that does not answer a dial.
pub const DIAL_TIMEOUT: u64 = 5 * SEC;

pub const TOPICS: usize = 12;
pub const IDENT: usize = 0;
pub const MACHINE: usize = 1;
pub const CAPS: usize = 2;
pub const CAPS_REQ: usize = 3;
pub const CAPS_DIGEST: usize = 4;
pub const REV1: usize = 5;
pub const REV2: usize = 6;
pub const REV3: usize = 7;
pub const CARDS: usize = 8;
pub const GROUP: usize = 9;
pub const APP: usize = 10;
pub const DM_BUS: usize = 11;

pub const TOPIC_NAMES: [&str; TOPICS] = [
    "identity",
    "machine",
    "caps",
    "caps_request",
    "caps_digest",
    "revocation_v1",
    "revocation_v2",
    "revocation_v3",
    "space_cards",
    "group",
    "app",
    "dm_bus",
];

/// `[M]` Mean M5 eager frame per topic, outer signature included. `APP` is `[A]`;
/// `DM_BUS` and `GROUP` average M5 and Studio1.
pub const TOPIC_FRAME: [u64; TOPICS] = [
    16_463,
    19_023,
    11_054,
    8_962,
    12_444,
    10_433,
    9_222,
    9_225,
    20_620,
    18_277,
    APP_INNER + OUTER_SIG,
    22_064,
];
