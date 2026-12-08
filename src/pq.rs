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
/// Testnet: unset (never active) until the fleet and clients switch.
pub const PQ_KEM_ACTIVATION_MS_TESTNET: Option<u64> = None;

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
        assert!(!pq_required_at("testnet", u64::MAX));
        assert!(pq_required_at("devnet", 1));
        assert!(pq_required_at("", 1));
        assert!(pq_activation_matches(&health(None), "testnet"));
        assert!(!pq_activation_matches(&health(Some(5)), "testnet"));
        assert!(pq_activation_matches(&health(Some(0)), "mainnet"));
        assert!(!pq_activation_matches(&health(None), "mainnet"));
    }
}
