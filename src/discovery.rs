//! Finds nodes in the Ogmara smart contract on Klever, without a fixed server.
//!
//! Registering needs a transaction signed by the node's wallet, and a node's ID
//! is computed from its public key. So the ID of a registered node is known
//! before the node is asked.
//!
//! Limit: a node that anchors with a separate wallet (`[anchoring] wallet_key`)
//! is registered under that wallet and reports the ID of another key. The
//! contract does not link the two, so [`crate::OgmaraClient::connect`] refuses
//! such a node. It needs a hand-set `ClientConfig::node_url` and
//! `expected_node_id`.
//!
//! This trusts the Klever RPC server to report the contract correctly. Run your
//! own and set [`Registry::rpc`] to avoid that.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use base64::Engine;
use futures_util::StreamExt;
use sha2::{Digest, Sha256};

use crate::client::read_bounded_body;
use crate::error::{clean_text, SdkError};

/// Longest wait for one contract query.
const QUERY_TIMEOUT: Duration = Duration::from_secs(8);
const MAX_QUERY_ANSWER: usize = 1024 * 1024;
/// The contract's own page limit, and how many pages are read (320 nodes).
const PAGE: usize = 64;
const MAX_PAGES: usize = 5;
const PARALLEL_QUERIES: usize = 4;
const RETRY_AFTER: Duration = Duration::from_secs(1);
/// Longest time for reading all addresses. Leaves `OgmaraClient::connect` time to
/// try the nodes that were read.
const MAX_ADDRESS_TIME: Duration = Duration::from_secs(25);
/// The contract allows 8 addresses per node. More would come from a bad RPC.
const MAX_ADDRESSES: usize = 16;
const MAX_ADDRESS_LEN: usize = 512;

/// Where the node registry of one Klever network lives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Registry {
    /// Base URL of a Klever RPC server.
    pub rpc: String,
    /// Address of the Ogmara contract (`klv1...`).
    pub contract: String,
}

/// A node from the registry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisteredNode {
    /// The node's wallet address (`klv1...`).
    pub address: String,
    /// The Ogmara node ID, computed from the wallet's public key. Use it as
    /// `ClientConfig::expected_node_id`. Not the ID of a node that anchors with a
    /// separate wallet, see the module docs.
    pub node_id: String,
    /// `https://` address of the node's API, derived from its first public
    /// multiaddr. `None` if it published none.
    pub endpoint: Option<String>,
    /// libp2p PeerId.
    pub peer_id: Option<String>,
    /// Unix seconds of the last anchor, 0 if there was none.
    pub last_anchor_at: u64,
}

impl Registry {
    /// The official registry of `network` ("mainnet" or "testnet").
    pub fn for_network(network: &str) -> Result<Self, SdkError> {
        let (rpc, contract) = match network {
            "mainnet" => (
                "https://node.mainnet.klever.org",
                "klv1qqqqqqqqqqqqqpgq8c9yag9vuc2pe64fwvqsq9e8ul8w5zuglf5qfgh7z3",
            ),
            "testnet" => (
                "https://node.testnet.klever.org",
                "klv1qqqqqqqqqqqqqpgq0ja2j7xwz843ryfsk9vlz6xzsaak590h6pgq7nwr02",
            ),
            _ => {
                return Err(SdkError::InvalidInput(
                    "network must be \"mainnet\" or \"testnet\"".into(),
                ))
            }
        };
        Ok(Self { rpc: rpc.into(), contract: contract.into() })
    }

    /// All registered nodes, also ones that are offline.
    ///
    /// Private and local addresses are left out. A public name can still point
    /// to a private address, so don't treat an endpoint as trusted.
    ///
    /// A node whose addresses could not be read has no `endpoint`.
    pub async fn nodes(&self) -> Result<Vec<RegisteredNode>, SdkError> {
        Ok(self.read().await?.0)
    }

    /// [`Self::nodes`], and an error if the addresses of some node are missing
    /// because a query failed.
    pub(crate) async fn read(&self) -> Result<(Vec<RegisteredNode>, Option<SdkError>), SdkError> {
        let http = reqwest::Client::builder()
            .timeout(QUERY_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()?;

        let mut found = Vec::new();
        for page in 0..MAX_PAGES {
            let args = [minimal_hex(page * PAGE), minimal_hex(PAGE)];
            // The contract refuses an offset past the end.
            let Some(items) = self.query(&http, "getActiveNodes", &args).await? else {
                if page == 0 {
                    return Err(SdkError::Protocol("the contract refused to list its nodes".into()));
                }
                break;
            };
            if items.len() % 2 != 0 {
                return Err(SdkError::Protocol("malformed node list from the contract".into()));
            }
            for [key, anchored_at] in items.as_chunks::<2>().0 {
                if let Ok(key) = <[u8; 32]>::try_from(key.as_slice()) {
                    found.push((key, decode_u64(anchored_at)));
                }
            }
            if items.len() / 2 < PAGE {
                break;
            }
        }

        // Complete without addresses, which are then filled in as they arrive.
        let mut all = found
            .iter()
            .map(|(key, last_anchor_at)| registered_node(key, *last_anchor_at, &[]))
            .collect::<Result<Vec<_>, _>>()?;
        let nodes = futures_util::stream::iter(found.into_iter().enumerate()).map(|(at, (key, last_anchor_at))| {
            let http = &http;
            async move {
                // One unreadable entry must not hide the other nodes.
                let args = [hex::encode(key)];
                let mut answer = self.query(http, "getNodeMetadata", &args).await;
                if answer.is_err() {
                    // Most likely the server's rate limit.
                    tokio::time::sleep(RETRY_AFTER).await;
                    answer = self.query(http, "getNodeMetadata", &args).await;
                }
                let (addresses, error) = match answer {
                    Ok(addresses) => (addresses.unwrap_or_default(), None),
                    Err(error) => (Vec::new(), Some(error)),
                };
                Ok::<_, SdkError>((at, registered_node(&key, last_anchor_at, &addresses)?, error))
            }
        });
        let mut nodes = std::pin::pin!(nodes.buffer_unordered(PARALLEL_QUERIES));
        let mut failed = None;
        let deadline = tokio::time::Instant::now() + MAX_ADDRESS_TIME;
        loop {
            match tokio::time::timeout_at(deadline, nodes.next()).await {
                Ok(Some(result)) => {
                    let (at, node, error) = result?;
                    all[at] = node;
                    failed = failed.or(error);
                }
                Ok(None) => break,
                Err(_) => {
                    failed = failed.or(Some(SdkError::NodeUnreachable("the Klever server is too slow".into())));
                    break;
                }
            }
        }
        Ok((all, failed))
    }

    /// Call a read-only contract function. `None` if the contract refused.
    async fn query(
        &self,
        http: &reqwest::Client,
        function: &str,
        args: &[String],
    ) -> Result<Option<Vec<Vec<u8>>>, SdkError> {
        #[derive(serde::Deserialize)]
        struct Answer {
            #[serde(default)]
            error: String,
            data: Option<Outer>,
        }
        #[derive(serde::Deserialize)]
        struct Outer {
            data: Option<Inner>,
        }
        #[derive(serde::Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Inner {
            return_data: Option<Vec<Option<String>>>,
            #[serde(default)]
            return_code: String,
        }

        let url = format!("{}/vm/query", self.rpc.trim_end_matches('/'));
        let body = serde_json::json!({
            "scAddress": self.contract, "funcName": function, "args": args,
        });
        let resp = http.post(url).json(&body).send().await?;
        let status = resp.status();
        let body = read_bounded_body(resp, MAX_QUERY_ANSWER).await?;
        if !status.is_success() {
            let message = clean_text(&String::from_utf8_lossy(&body));
            return Err(SdkError::Api { status: status.as_u16(), message });
        }
        let answer: Answer = serde_json::from_slice(&body)?;
        if !answer.error.is_empty() {
            return Err(SdkError::Protocol(format!("contract query: {}", clean_text(&answer.error))));
        }
        let inner = answer
            .data
            .and_then(|outer| outer.data)
            .ok_or_else(|| SdkError::Protocol("contract query: empty answer".into()))?;
        if inner.return_code != "Ok" {
            return Ok(None);
        }
        let decode = |item: Option<String>| {
            base64::engine::general_purpose::STANDARD
                .decode(item.unwrap_or_default())
                .map_err(|_| SdkError::Protocol("contract query: invalid base64".into()))
        };
        inner.return_data.unwrap_or_default().into_iter().map(decode).collect::<Result<_, _>>().map(Some)
    }
}

/// The Ogmara node ID of a wallet: Base58 of the first 20 bytes of the public
/// key's SHA-256, as in `l2-node/src/crypto/mod.rs::compute_node_id`.
pub fn node_id_of(public_key: &[u8; 32]) -> String {
    bs58::encode(&Sha256::digest(public_key)[..20]).into_string()
}

fn registered_node(
    key: &[u8; 32],
    last_anchor_at: u64,
    addresses: &[Vec<u8>],
) -> Result<RegisteredNode, SdkError> {
    let hrp = bech32::Hrp::parse("klv").map_err(|e| SdkError::Protocol(e.to_string()))?;
    let address = bech32::encode::<bech32::Bech32>(hrp, key)
        .map_err(|e| SdkError::Protocol(e.to_string()))?;
    let addresses: Vec<&str> = addresses
        .iter()
        .take(MAX_ADDRESSES)
        .filter(|a| a.len() <= MAX_ADDRESS_LEN)
        .filter_map(|a| std::str::from_utf8(a).ok())
        .collect();
    let peer_id = addresses
        .iter()
        .find_map(|a| multiaddr_value(a, &["p2p", "ipfs"]))
        .map(str::to_string);
    Ok(RegisteredNode {
        address,
        node_id: node_id_of(key),
        endpoint: addresses.iter().find_map(|a| public_endpoint(a)),
        peer_id,
        last_anchor_at,
    })
}

/// The value after the first of `protocols` in a multiaddr.
fn multiaddr_value<'a>(multiaddr: &'a str, protocols: &[&str]) -> Option<&'a str> {
    let mut parts = multiaddr.split('/');
    parts.find(|part| protocols.contains(part))?;
    parts.next().filter(|value| !value.is_empty())
}

/// `https://<host>` for a multiaddr with a public host.
fn public_endpoint(multiaddr: &str) -> Option<String> {
    let host = multiaddr_value(multiaddr, &["dns4", "dns6", "dns", "dnsaddr", "ip4", "ip6"])?;
    let host = match host.parse::<Ipv6Addr>() {
        Ok(_) => format!("[{host}]"),
        // Nothing that could add a port, a path or a user name.
        Err(_) if host.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-') => host.into(),
        Err(_) => return None,
    };
    // The parser also turns forms like `0x7f.1` into the address they mean.
    let url = reqwest::Url::parse(&format!("https://{host}")).ok()?;
    let host = url.host_str()?;
    let public = match host.trim_matches(['[', ']']).parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => is_public_v4(ip),
        Ok(IpAddr::V6(ip)) => is_public_v6(ip),
        Err(_) => is_public_name(host),
    };
    public.then(|| format!("https://{host}"))
}

fn is_public_name(name: &str) -> bool {
    let name = name.trim_end_matches('.');
    // A name without a dot is a machine in the local network.
    name.contains('.')
        && !["localhost", "local", "internal", "lan", "home", "arpa"]
            .contains(&name.rsplit('.').next().unwrap_or_default())
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    !(a == 0
        || a >= 224
        || ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || (a == 100 && (64..128).contains(&b)))
}

/// Only ordinary global addresses (2000::/3), without the ranges that carry an
/// IPv4 address inside (6to4, Teredo).
fn is_public_v6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    s[0] & 0xe000 == 0x2000 && s[0] != 0x2002 && !(s[0] == 0x2001 && s[1] == 0)
}

/// Big-endian hex without leading zero bytes, the contract's number format.
fn minimal_hex(value: usize) -> String {
    let hex = format!("{value:x}");
    if hex.len() % 2 == 0 { hex } else { format!("0{hex}") }
}

fn decode_u64(bytes: &[u8]) -> u64 {
    if bytes.len() > 8 {
        return 0;
    }
    bytes.iter().fold(0, |n, b| (n << 8) | u64::from(*b))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Values of a live testnet node: its key in the contract and the ID its
    /// `/health` reports.
    #[test]
    fn a_registered_key_gives_the_id_the_node_reports() {
        let key = base64::engine::general_purpose::STANDARD
            .decode("wyY1ryh8gUX/HzziZPQajR7U9NcA+ajSLf1c/ba4llY=")
            .unwrap();
        let addresses = [
            b"/dns4/darkw0rld.mine.nu/tcp/41720/p2p/12D3KooWNx9TnsmVQux3fMm6sUUe5tFdeXjECUSyDqYtYfsbt3Mo".to_vec(),
        ];
        let node = registered_node(&key.try_into().unwrap(), 5, &addresses).unwrap();
        assert_eq!(node.node_id, "4CkwNrEMF6KQukhGuiaA9zUCHivs");
        assert_eq!(node.endpoint.as_deref(), Some("https://darkw0rld.mine.nu"));
        assert_eq!(node.peer_id.as_deref(), Some("12D3KooWNx9TnsmVQux3fMm6sUUe5tFdeXjECUSyDqYtYfsbt3Mo"));
        assert!(node.address.starts_with("klv1"));
    }

    #[test]
    fn only_public_hosts_become_endpoints() {
        for (multiaddr, want) in [
            ("/dns4/node.example.org/tcp/1", "https://node.example.org"),
            ("/ip4/93.184.216.34/tcp/1", "https://93.184.216.34"),
            ("/ip6/2606:2800:220:1::1/tcp/1", "https://[2606:2800:220:1::1]"),
        ] {
            assert_eq!(public_endpoint(multiaddr).as_deref(), Some(want));
        }
        for bad in [
            "", "/", "/dns4", "/dns4//tcp/1", "/tcp/1", "/dns4/localhost", "/dns4/a.localhost",
            "/dns4/db", "/dns4/x.internal", "/dns4/x.local.", "/dns4/a.example:22", "/dns4/u@a.example",
            "/dns4/127.0.0.1", "/dns4/0x7f.1", "/dns4/2130706433", "/ip4/10.0.0.1", "/ip4/172.16.0.1",
            "/ip4/192.168.1.1", "/ip4/169.254.169.254", "/ip4/100.64.0.1", "/ip4/0.0.0.0", "/ip4/224.0.0.1",
            "/ip6/::1", "/ip6/::", "/ip6/fe80::1", "/ip6/fc00::1", "/ip6/ff02::1", "/ip6/::ffff:127.0.0.1",
            "/ip6/64:ff9b::7f00:1", "/ip6/2002:7f00:1::1", "/ip6/2001:0:1::1",
        ] {
            assert_eq!(public_endpoint(bad), None, "{bad}");
        }
    }

    #[test]
    fn numbers_use_the_contract_format() {
        for (value, want) in [(0, "00"), (15, "0f"), (64, "40"), (256, "0100")] {
            assert_eq!(minimal_hex(value), want);
        }
        assert_eq!(decode_u64(&[1, 0]), 256);
        assert_eq!(decode_u64(&[]), 0);
        assert_eq!(decode_u64(&[1; 9]), 0);
    }
}
