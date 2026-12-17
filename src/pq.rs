//! `PQ_KEM_ACTIVATION_MS` (protocol §8.1.6, sdk-rust 0.18.0): the instant from
//! which nodes refuse classic (v1) key wraps. Compiled into every client and
//! node release, never taken from a node; mirrors sdk-js `pqActivation.ts`.
//!
//! The network that selects the value is the client's CONFIGURED network, never
//! the `network` a node reports in `/health` (a hostile mainnet node could
//! otherwise claim "testnet" and harvest classic wraps).

use crate::types::Health;

/// Mainnet: hybrid-only from launch.
pub const PQ_KEM_ACTIVATION_MS_MAINNET: Option<u64> = Some(0);
/// Testnet: 2027-01-08T00:00:00Z (sdk-rust 0.19.0, plan Phase 7; the same
/// value as sdk-js 0.75.0 and l2-node 0.157.0). Unset (`None`) before 0.19.0.
pub const PQ_KEM_ACTIVATION_MS_TESTNET: Option<u64> = Some(1_799_366_400_000);

/// This client's activation instant for `network`. An unknown network is
/// treated as already active (`Some(0)`): fail closed, never wrap classic.
pub fn pq_kem_activation_ms(network: &str) -> Option<u64> {
    match network {
        "mainnet" => PQ_KEM_ACTIVATION_MS_MAINNET,
        "testnet" => PQ_KEM_ACTIVATION_MS_TESTNET,
        _ => Some(0),
    }
}

/// Whether a key envelope signed at `envelope_ts` (unix ms) on the configured
/// `network` must be hybrid (a device without a verified KEM key gets no wrap).
pub fn pq_required_at(network: &str, envelope_ts: u64) -> bool {
    matches!(pq_kem_activation_ms(network), Some(a) if envelope_ts >= a)
}

/// Whether `health` carries the same activation value as this client for the
/// configured `network`. `false` = refuse to wrap on this node ("node/client
/// mismatch"); never adopt the node's value.
pub fn pq_activation_matches(health: &Health, network: &str) -> bool {
    health.pq_kem_activation_ms == pq_kem_activation_ms(network)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn health(v: Option<u64>) -> Health {
        Health {
            status: "ok".into(),
            version: "0".into(),
            peers: 0,
            node_id: None,
            network: None,
            features: vec![],
            pq_kem_activation_ms: v,
        }
    }

    #[test]
    fn activation_table_fails_closed() {
        assert!(pq_required_at("mainnet", 1));
        assert!(!pq_required_at("testnet", 1_799_366_400_000 - 1));
        assert!(pq_required_at("testnet", 1_799_366_400_000));
        assert!(pq_required_at("devnet", 1));
        assert!(pq_required_at("", 1));
        assert!(!pq_activation_matches(&health(None), "testnet"));
        assert!(pq_activation_matches(&health(Some(1_799_366_400_000)), "testnet"));
        assert!(!pq_activation_matches(&health(Some(5)), "testnet"));
        assert!(pq_activation_matches(&health(Some(0)), "mainnet"));
        assert!(!pq_activation_matches(&health(None), "mainnet"));
    }
}
