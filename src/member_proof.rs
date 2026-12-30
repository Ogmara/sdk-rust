//! Checks who belongs to a private channel, without trusting the node
//! (protocol §3.9.2).
//!
//! Before the key of a private channel goes to someone, their membership is proven
//! from what was signed: the creator made the channel, the creator or a moderator
//! invited them, they joined, and nobody removed them since. Same rules as sdk-js
//! `privateChannelProof.ts` and the node.
//!
//! What stays possible for a hostile node is to hide that somebody was removed.

use std::collections::HashMap;
use std::rc::Rc;

use serde::{Deserialize, Serialize};
use sha3::{Digest, Keccak256};

use crate::auth::address_to_public_key;
use crate::proof::{base64_bytes, device_wallet, peek_envelope, verify_envelope, Bytes, DeviceClaim, VerifiedEnvelope, MAX_EVIDENCE_BYTES};
use crate::{MessageType, OgmaraClient, SdkError};

/// Most addresses in one question to the node.
const MAX_ADDRESSES: usize = 100;
/// The same for members whose evidence did not fit into the first answer.
const RETRY_ADDRESSES: usize = 20;
/// Most signatures that are checked for one answer.
const MAX_CHECKS: usize = 2000;
/// Nodes serve at most this many. More could hide the one that matters.
const MAX_REMOVALS: usize = 16;
const MAX_GRANTS: usize = 4;
pub(crate) const MAX_INVITE_BYTES: usize = 2048;
pub(crate) const MAX_GRANT_BYTES: usize = 1024;
const MAX_CLOCK_DRIFT_MS: u64 = 5 * 60 * 1000;
pub(crate) const DEFAULT_INVITE_TTL_MS: u64 = 7 * 24 * 3600 * 1000;
pub(crate) const MAX_INVITE_TTL_MS: u64 = 14 * 24 * 3600 * 1000;
/// Testnet: joins before this needed no invite.
const TESTNET_INVITES_REQUIRED_MS: u64 = 1_793_491_200_000;
/// Private channel IDs are below this, so that JavaScript can hold them.
const ID_MODULUS: u64 = (1 << 53) - 1;

/// The ID of a private channel follows from who made it, its slug and a time. So
/// nobody else can claim to have made it.
pub(crate) fn private_channel_id(creator: &str, slug: &str, derivation_ts: u64) -> u64 {
    let hash = Keccak256::digest(format!("{creator}{slug}{derivation_ts}"));
    u64::from_be_bytes(hash[..8].try_into().expect("8 bytes")) % ID_MODULUS
}

/// What the node answers.
#[derive(Deserialize)]
pub(crate) struct Evidence {
    channel_id: u64,
    #[serde(default)]
    channel_create: Option<String>,
    members: Vec<Member>,
    #[serde(default)]
    moderator_grants: HashMap<String, Vec<String>>,
    #[serde(default)]
    moderator_removals: HashMap<String, Vec<String>>,
    #[serde(default)]
    device_claims: HashMap<String, DeviceClaim>,
}

#[derive(Deserialize)]
struct Member {
    address: String,
    basis: String,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    join: Option<String>,
    #[serde(default)]
    removals: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct Create {
    channel_id: u64,
    slug: String,
    channel_type: ChannelType,
    #[serde(default)]
    #[allow(dead_code)]
    display_name: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    description: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    content_rating: Option<serde::de::IgnoredAny>,
    #[serde(default)]
    #[allow(dead_code)]
    moderation: Option<serde::de::IgnoredAny>,
    #[serde(default)]
    #[allow(dead_code)]
    encryption_enabled: Option<bool>,
    #[serde(default)]
    #[allow(dead_code)]
    history_visibility: Option<u8>,
    #[serde(default)]
    id_derivation_ts: Option<u64>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum ChannelType {
    Number(u64),
    Name(String),
}

impl ChannelType {
    fn is_private(&self) -> bool {
        match self {
            Self::Number(n) => *n == u64::from(crate::CHANNEL_TYPE_PRIVATE),
            Self::Name(name) => name == "Private",
        }
    }
}

#[derive(Deserialize)]
struct Join {
    channel_id: u64,
    #[serde(default)]
    invite: Option<Bytes>,
}

#[derive(Deserialize)]
pub(crate) struct InvitePayload {
    pub channel_id: u64,
    pub target_user: String,
    #[serde(default)]
    pub anchor_node: Option<String>,
    #[serde(default)]
    expires_at: Option<u64>,
    #[serde(default)]
    inviter_grant: Option<Bytes>,
}

impl InvitePayload {
    /// Until when an invite from `since` counts. `None` if no node accepts it.
    pub(crate) fn valid_until(&self, since: u64) -> Option<u64> {
        match self.expires_at {
            None => Some(since.saturating_add(DEFAULT_INVITE_TTL_MS)),
            Some(at) => (at > since && at - since <= MAX_INVITE_TTL_MS).then_some(at),
        }
    }
}

/// A kick, a ban, or a moderator who was added or removed.
#[derive(Deserialize)]
struct AboutUser {
    channel_id: u64,
    target_user: String,
}

/// The evidence is not sufficient. The text is for the log.
type Doubt = &'static str;

/// Checks one answer.
struct Check<'a> {
    channel_id: u64,
    network: &'a str,
    /// Joins before this needed no invite.
    invites_required_ms: u64,
    evidence: &'a Evidence,
    /// By type and envelope, as many members share the same ones.
    checked: HashMap<(u8, Vec<u8>), Option<Rc<VerifiedEnvelope>>>,
    exhausted: bool,
}

fn payload<T: serde::de::DeserializeOwned>(envelope: &VerifiedEnvelope) -> Option<T> {
    rmp_serde::from_slice(&envelope.payload).ok()
}

impl Check<'_> {
    fn envelope(&mut self, raw: &[u8], msg_type: u8) -> Option<Rc<VerifiedEnvelope>> {
        let name = (msg_type, raw.to_vec());
        if let Some(known) = self.checked.get(&name) {
            return known.clone();
        }
        if self.checked.len() >= MAX_CHECKS {
            self.exhausted = true;
            return None;
        }
        let envelope = verify_envelope(raw, self.network, msg_type).map(Rc::new);
        self.checked.insert(name, envelope.clone());
        envelope
    }

    fn served(&mut self, raw: &str, msg_type: u8) -> Option<Rc<VerifiedEnvelope>> {
        self.envelope(&base64_bytes(raw, MAX_EVIDENCE_BYTES)?, msg_type)
    }

    /// The wallet that signed: directly, or through a device linked to it then.
    fn wallet_of(&self, signer: &str, at: u64) -> Option<String> {
        if signer.starts_with("klv1") {
            return Some(signer.into());
        }
        device_wallet(self.evidence.device_claims.get(signer)?, self.network, signer, at)
    }

    fn creator(&mut self, pinned: Option<&str>) -> Result<String, Doubt> {
        let Some(raw) = &self.evidence.channel_create else {
            return pinned.map(Into::into).ok_or("no proof who made the channel");
        };
        let envelope = self.served(raw, MessageType::CHANNEL_CREATE).ok_or("wrong channel creation")?;
        let create: Create = payload(&envelope).ok_or("wrong channel creation")?;
        if create.channel_id != self.channel_id || !create.channel_type.is_private() {
            return Err("creation of another channel");
        }
        let creator = self.wallet_of(&envelope.signer, envelope.timestamp).ok_or("unknown creator")?;
        match (create.id_derivation_ts, pinned) {
            (Some(ts), _) if private_channel_id(&creator, &create.slug, ts) != self.channel_id => {
                Err("the channel ID belongs to someone else")
            }
            (_, Some(pinned)) if pinned != creator => Err("another creator than before"),
            // Anyone can claim to have made a channel from before IDs proved it.
            (None, None) => Err("no proof who made the channel"),
            _ => Ok(creator),
        }
    }

    /// When `moderator` was removed as such.
    fn demotions(&mut self, moderator: &str, creator: &str) -> Result<Vec<u64>, Doubt> {
        let Some(list) = self.evidence.moderator_removals.get(moderator) else { return Ok(vec![]) };
        if list.len() > MAX_REMOVALS {
            return Err("too much evidence");
        }
        let mut times = Vec::new();
        for raw in list {
            let Some(envelope) = self.served(raw, MessageType::CHANNEL_REMOVE_MODERATOR) else { continue };
            let about = payload::<AboutUser>(&envelope);
            if about.is_some_and(|a| a.channel_id == self.channel_id && a.target_user == moderator)
                && self.wallet_of(&envelope.signer, envelope.timestamp).as_deref() == Some(creator)
            {
                times.push(envelope.timestamp);
            }
        }
        Ok(times)
    }

    /// Whether the creator had made `who` a moderator, still valid at `at`.
    fn was_moderator(&mut self, who: &str, creator: &str, at: u64, grant: Option<&[u8]>) -> Result<bool, Doubt> {
        let served = self.evidence.moderator_grants.get(who).into_iter().flatten().take(MAX_GRANTS);
        let served = served.filter_map(|raw| base64_bytes(raw, MAX_EVIDENCE_BYTES));
        let grants: Vec<_> = grant.map(<[u8]>::to_vec).into_iter().chain(served).collect();
        for raw in grants {
            let Some(envelope) = self.envelope(&raw, MessageType::CHANNEL_ADD_MODERATOR) else { continue };
            let since = envelope.timestamp;
            let about = payload::<AboutUser>(&envelope);
            if since > at
                || !about.is_some_and(|a| a.channel_id == self.channel_id && a.target_user == who)
                || self.wallet_of(&envelope.signer, since).as_deref() != Some(creator)
            {
                continue;
            }
            if !self.demotions(who, creator)?.iter().any(|t| *t > since && *t <= at) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// The last time `wallet` was kicked or banned, if after `since`.
    fn removed_at(&mut self, wallet: &str, list: &[String], creator: &str, since: u64) -> Result<Option<u64>, Doubt> {
        if list.len() > MAX_REMOVALS {
            return Err("too much evidence");
        }
        let mut last = None;
        for raw in list {
            let Some(raw) = base64_bytes(raw, MAX_EVIDENCE_BYTES) else { continue };
            let msg_type = match peek_envelope(&raw) {
                Some(e) if e.timestamp >= since => match e.msg_type.as_str() {
                    "ChannelKick" => MessageType::CHANNEL_KICK,
                    "ChannelBan" => MessageType::CHANNEL_BAN,
                    _ => continue,
                },
                _ => continue,
            };
            let Some(envelope) = self.envelope(&raw, msg_type) else { continue };
            let about = payload::<AboutUser>(&envelope);
            if !about.is_some_and(|a| a.channel_id == self.channel_id && a.target_user == wallet) {
                continue;
            }
            let at = envelope.timestamp;
            let by = self.wallet_of(&envelope.signer, at).ok_or("removed by an unknown wallet")?;
            // The node took it seriously, so ignoring it would be wrong.
            if by != creator && !self.was_moderator(&by, creator, at, None)? {
                return Err("removed by someone without a proven right to");
            }
            last = last.max(Some(at));
        }
        Ok(last)
    }

    fn member(&mut self, member: &Member, creator: &str, removals: &mut Removals) -> Result<(), Doubt> {
        let wallet = member.address.as_str();
        if member.basis == "unavailable" {
            return Err("the node has no evidence");
        }
        if wallet == creator {
            return Ok(());
        }
        let join = self.served(member.join.as_ref().ok_or("no join")?, MessageType::CHANNEL_JOIN).ok_or("wrong join")?;
        if self.wallet_of(&join.signer, join.timestamp).as_deref() != Some(wallet) {
            return Err("joined by someone else");
        }
        let details: Join = payload(&join).ok_or("wrong join")?;
        if details.channel_id != self.channel_id {
            return Err("joined another channel");
        }
        let no_removals = Vec::new();
        let list = member.removals.as_ref().unwrap_or(&no_removals);
        let name = (self.channel_id, wallet.to_string());
        let mut removed_since = |check: &mut Self, since: u64| -> Result<bool, Doubt> {
            if let Some(at) = check.removed_at(wallet, list, creator, since)? {
                let known = removals.entry(name.clone()).or_default();
                *known = at.max(*known);
            }
            Ok(removals.get(&name).is_some_and(|at| *at >= since))
        };

        let Some(invite) = details.invite else {
            if join.timestamp >= self.invites_required_ms {
                return Err("joined without an invite");
            }
            return if removed_since(self, join.timestamp)? { Err("removed") } else { Ok(()) };
        };
        if invite.0.len() > MAX_INVITE_BYTES {
            return Err("invite too large");
        }
        let invite = self.envelope(&invite.0, MessageType::CHANNEL_INVITE).ok_or("wrong invite")?;
        let details: InvitePayload = payload(&invite).ok_or("wrong invite")?;
        let grant = details.inviter_grant.as_ref().map(|g| g.0.as_slice());
        if grant.is_some_and(|g| g.is_empty() || g.len() > MAX_GRANT_BYTES) {
            return Err("wrong moderator grant");
        }
        if details.channel_id != self.channel_id || details.target_user != wallet {
            return Err("invite for another channel or wallet");
        }
        let expires = details.valid_until(invite.timestamp).ok_or("impossible expiry of the invite")?;
        if invite.timestamp > join.timestamp.saturating_add(MAX_CLOCK_DRIFT_MS) || join.timestamp > expires {
            return Err("the invite was not valid when joining");
        }
        if removed_since(self, invite.timestamp.min(join.timestamp))? {
            return Err("removed");
        }
        let inviter = self.wallet_of(&invite.signer, invite.timestamp).ok_or("unknown inviter")?;
        if inviter != creator && !self.was_moderator(&inviter, creator, invite.timestamp, grant)? {
            return Err("invited by someone without the right to");
        }
        Ok(())
    }
}

/// When wallets were last removed from channels. Kept, so that a node cannot
/// later hide it.
pub(crate) type Removals = HashMap<(u64, String), u64>;

/// Result for some of the wallets in question.
#[derive(Default)]
pub(crate) struct Members {
    /// Proven to be members.
    pub proven: Vec<String>,
    /// Who made the channel. Proven, unless it was given.
    pub creator: Option<String>,
    /// Their evidence did not fit into the answer.
    truncated: Vec<String>,
}

/// Check the evidence for `wallets`. Remembers removals in `removals`.
pub(crate) fn check_members(
    evidence: &Evidence,
    channel_id: u64,
    network: &str,
    invites_required_ms: u64,
    creator: Option<&str>,
    wallets: &[String],
    removals: &mut Removals,
) -> Members {
    let mut result = Members::default();
    if evidence.channel_id != channel_id {
        return result;
    }
    let mut check = Check { channel_id, network, invites_required_ms, evidence, checked: HashMap::new(), exhausted: false };
    let creator = match check.creator(creator) {
        Ok(creator) => creator,
        Err(doubt) => {
            tracing::debug!(channel_id, doubt, "cannot verify the members of a private channel");
            return result;
        }
    };
    for wallet in wallets {
        let Some(member) = evidence.members.iter().find(|m| m.address == *wallet) else { continue };
        if member.basis == "unavailable" && member.reason.as_deref() == Some("truncated") {
            result.truncated.push(wallet.clone());
            continue;
        }
        let verdict = check.member(member, &creator, removals);
        // Something not checked could have been a removal.
        if check.exhausted {
            tracing::debug!(channel_id, "too much evidence in one answer");
            break;
        }
        match verdict {
            Ok(()) => result.proven.push(wallet.clone()),
            Err(doubt) => tracing::debug!(channel_id, %wallet, doubt, "not a proven member"),
        }
    }
    result.creator = Some(creator);
    result
}

#[derive(Serialize)]
struct Question<'a> {
    addresses: &'a [String],
}

impl OgmaraClient {
    async fn member_evidence(&self, channel_id: u64, wallets: &[String]) -> Result<Evidence, SdkError> {
        let path = format!("/api/v1/channels/{channel_id}/member-proofs");
        let question = Question { addresses: wallets };
        self.send_authenticated(reqwest::Method::POST, &path, |request| request.json(&question)).await
    }

    /// Which of `wallets` are proven members of a private channel. `creator` is who
    /// made it, if known from an earlier answer.
    pub(crate) async fn proven_members(
        &self,
        channel_id: u64,
        mut creator: Option<String>,
        wallets: &[String],
        removals: &mut Removals,
    ) -> Result<Members, SdkError> {
        let network = self.network()?;
        let invites_required = if network == "testnet" { TESTNET_INVITES_REQUIRED_MS } else { 0 };
        // The node refuses the whole question if one address is not a wallet.
        let wallets: Vec<_> =
            wallets.iter().filter(|w| address_to_public_key(w, false).is_ok()).cloned().collect();
        let mut all = Members::default();
        // One after the other: the node works on one question per wallet.
        for size in [MAX_ADDRESSES, RETRY_ADDRESSES] {
            let batch = if size == MAX_ADDRESSES { wallets.clone() } else { std::mem::take(&mut all.truncated) };
            for part in batch.chunks(size) {
                let evidence = self.member_evidence(channel_id, part).await?;
                let found = check_members(&evidence, channel_id, network, invites_required, creator.as_deref(), part, removals);
                creator = creator.or(found.creator);
                all.proven.extend(found.proven);
                all.truncated.extend(found.truncated);
            }
        }
        all.creator = creator;
        Ok(all)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    /// The cases of the node (`tests/fixtures/phase2/vectors.json` there).
    #[test]
    fn decides_like_the_node() {
        let vectors: Value = serde_json::from_str(include_str!("../tests/fixtures/member-proofs.json")).unwrap();
        let cases = vectors["cases"].as_array().unwrap();
        assert_eq!(cases.len(), 23);
        for case in cases {
            let name = case["name"].as_str().unwrap();
            let id = case["channel_id"].as_u64().unwrap();
            let wallet = case["wallet"].as_str().unwrap().to_string();
            let evidence: Evidence = serde_json::from_value(json!({
                "channel_id": id,
                "channel_create": case["channel_create"],
                "members": [{ "address": wallet, "basis": "invite", "join": case["join"], "removals": case["removals"] }],
                "moderator_grants": case["moderator_grants"],
                "moderator_removals": case["moderator_removals"],
                "device_claims": case["device_claims"],
            }))
            .unwrap();
            let required = case["activation_ms"].as_u64().unwrap();
            let verdict = |creator: Option<&str>| {
                check_members(&evidence, id, "testnet", required, creator, std::slice::from_ref(&wallet), &mut Removals::new())
            };
            let expected = usize::from(case["expected"] == "valid");
            let creator = case["creator"].as_str().unwrap();
            assert_eq!(verdict(Some(creator)).proven.len(), expected, "{name}");
            assert!(verdict(Some(&wallet)).creator.is_none(), "{name}: another creator than before");
        }
    }
}
