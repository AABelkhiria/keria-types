//! Request bodies a KERIA agent reads, typed once for server and client.
//!
//! # Signed events
//!
//! A request carries the events it asks the agent to store as [`RawEvent`]: the exact JSON text
//! that was received. The agent verifies a SAID and signatures over those bytes, so they are never
//! decoded into a record and written back.
//!
//! # Required fields
//!
//! A field is required where KERIA refuses or fails without it, and optional where KERIA reads it
//! only when present. Where KERIA picks between alternatives, the record holds each as an option
//! and a method names the one KERIA would pick: [`IdentifierEvent::action`],
//! [`KeeperParams::chosen`], [`ReEncryptedKeys::kind`].
//!
//! A key-manager block is a [`Block`]: KERIA reads it only on the routes that store it, so one
//! that does not fit its record is kept as sent rather than refusing the body.
//!
//! Outside a block, a body that repeats a field is refused; KERIA takes the last occurrence.
//!
//! # Unknown fields
//!
//! | Record | Unknown fields |
//! |---|---|
//! | [`SaltyParams`], [`RandyParams`] | not that record: KERIA passes the block on as named arguments and fails on a name it does not know, so the block is kept as [`Block::Unread`] |
//! | [`ExternParams`], [`OpenObject`], [`MemberHab`] | kept |
//! | every other record | ignored |

use std::collections::BTreeMap;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use serde_json::{Map, Value};

use super::error::ApiError;
use super::identifier::{KeyTier, RandyState, SaltyState};
use super::message::Seal;

/// One JSON object kept as the text it arrived in.
#[derive(Clone, Debug, Serialize)]
#[serde(transparent)]
pub struct RawEvent(Box<RawValue>);

impl RawEvent {
    /// Takes the JSON text of one event.
    ///
    /// # Errors
    ///
    /// Returns [`ApiError::Json`] when the text is not one JSON object.
    pub fn parse(text: impl Into<String>) -> Result<Self, ApiError> {
        RawValue::from_string(text.into())
            .and_then(Self::object)
            .map_err(|source| ApiError::Json {
                source: Box::new(source),
            })
    }

    fn object<E: serde::de::Error>(raw: Box<RawValue>) -> Result<Self, E> {
        if raw.get().starts_with('{') {
            Ok(Self(raw))
        } else {
            Err(E::custom("an event must be a JSON object"))
        }
    }

    /// The JSON text, byte for byte.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.get()
    }

    /// The bytes a SAID and signatures are checked against.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.0.get().as_bytes()
    }
}

impl<'de> Deserialize<'de> for RawEvent {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Self::object(Box::<RawValue>::deserialize(deserializer)?)
    }
}

impl PartialEq for RawEvent {
    fn eq(&self, other: &Self) -> bool {
        self.as_str() == other.as_str()
    }
}

impl Eq for RawEvent {}

/// The `salty` block of a request, in the order a key manager writes it.
///
/// KERIA requires `sxlt`, `icodes` and `ncodes` to create an identifier and every field but
/// `dcode` to rotate one.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SaltyParams {
    /// The salt, encrypted to the agent.
    #[serde(rename = "sxlt")]
    pub encrypted_salt: String,
    /// Index of the identifier among those derived from the salt.
    #[serde(rename = "pidx", default, skip_serializing_if = "Option::is_none")]
    pub key_pair_index: Option<u32>,
    /// Index of the first signing key.
    #[serde(rename = "kidx", default, skip_serializing_if = "Option::is_none")]
    pub key_index: Option<u32>,
    /// Derivation path stem.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stem: Option<String>,
    /// Stretching tier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tier: Option<KeyTier>,
    /// Derivation codes of the signing keys.
    #[serde(rename = "icodes")]
    pub inception_codes: Vec<String>,
    /// Derivation codes of the next keys.
    #[serde(rename = "ncodes")]
    pub next_codes: Vec<String>,
    /// Derivation code of the next key digests.
    #[serde(rename = "dcode", default, skip_serializing_if = "Option::is_none")]
    pub digest_code: Option<String>,
    /// Whether the keys are transferable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transferable: Option<bool>,
}

impl From<&SaltyState> for SaltyParams {
    fn from(state: &SaltyState) -> Self {
        Self {
            encrypted_salt: state.encrypted_salt.clone(),
            key_pair_index: Some(state.key_pair_index),
            key_index: Some(state.key_index),
            stem: Some(state.stem.clone()),
            tier: Some(state.tier),
            inception_codes: state.inception_codes.clone(),
            next_codes: state.next_codes.clone(),
            digest_code: Some(state.digest_code.clone()),
            transferable: Some(state.transferable),
        }
    }
}

/// The `randy` block of a request.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RandyParams {
    /// The next private keys, encrypted to the agent.
    #[serde(rename = "nxts")]
    pub encrypted_next_keys: Vec<String>,
    /// The signing private keys, encrypted to the agent.
    #[serde(rename = "prxs")]
    pub encrypted_signing_keys: Vec<String>,
    /// Whether the keys are transferable.
    pub transferable: bool,
}

impl RandyParams {
    /// The block for a stored state; the state does not record transferability.
    #[must_use]
    pub fn from_state(state: &RandyState, transferable: bool) -> Self {
        Self {
            encrypted_next_keys: state.encrypted_next_keys.clone(),
            encrypted_signing_keys: state.encrypted_signing_keys.clone(),
            transferable,
        }
    }
}

/// The local member's identifier record inside a `group` block. KERIA reads `prefix` only.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct MemberHab {
    /// The member's identifier prefix.
    pub prefix: String,
    /// Every other field of the record.
    #[serde(flatten)]
    pub additional: Map<String, Value>,
}

/// The `group` block of a request.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct GroupParams {
    /// The member this agent signs as.
    #[serde(rename = "mhab")]
    pub member: MemberHab,
    /// The group's signing keys.
    pub keys: Vec<String>,
    /// The group's next key digests.
    #[serde(rename = "ndigs")]
    pub next_key_digests: Vec<String>,
}

/// The `extern` block of a request: whatever the external key manager needs.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
#[serde(transparent)]
pub struct ExternParams(pub Map<String, Value>);

/// One key-manager block: read into its record, or kept as sent when it does not fit one.
///
/// KERIA reads a block only on the routes that store it, so a body is not refused for a block
/// that is malformed.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(untagged)]
pub enum Block<T> {
    /// The block fits its record.
    Read(T),
    /// The block as sent.
    Unread(Value),
}

impl<T> Block<T> {
    /// The record, when the block fits one.
    pub const fn read(&self) -> Option<&T> {
        match self {
            Self::Read(record) => Some(record),
            Self::Unread(_) => None,
        }
    }
}

impl<'de, T: DeserializeOwned> Deserialize<'de> for Block<T> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        // Through a value, so a repeated field takes its last occurrence, as it does in KERIA.
        let value = Value::deserialize(deserializer)?;
        Ok(T::deserialize(&value).map_or(Self::Unread(value), Self::Read))
    }
}

/// The key-manager blocks a request may carry beside its events.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
pub struct KeeperParams {
    /// Keys derived from a salt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub salty: Option<Block<SaltyParams>>,
    /// Randomly generated keys.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub randy: Option<Block<RandyParams>>,
    /// A group identifier's member and keys.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<Block<GroupParams>>,
    /// An external key manager.
    #[serde(rename = "extern", default, skip_serializing_if = "Option::is_none")]
    pub external: Option<Block<ExternParams>>,
}

/// The block KERIA acts on when a request names a key manager.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Keeper<'a> {
    /// A group identifier.
    Group(&'a GroupParams),
    /// Keys derived from a salt.
    Salty(&'a SaltyParams),
    /// Randomly generated keys.
    Randy(&'a RandyParams),
    /// An external key manager.
    Extern(&'a ExternParams),
    /// The named block does not fit its record.
    Unread(&'static str),
}

impl KeeperParams {
    /// The block KERIA uses: `group` before `salty` before `randy` before `extern`.
    #[must_use]
    pub fn chosen(&self) -> Option<Keeper<'_>> {
        if let Some(group) = &self.group {
            Some(group.read().map_or(Keeper::Unread("group"), Keeper::Group))
        } else if let Some(salty) = &self.salty {
            Some(salty.read().map_or(Keeper::Unread("salty"), Keeper::Salty))
        } else if let Some(randy) = &self.randy {
            Some(randy.read().map_or(Keeper::Unread("randy"), Keeper::Randy))
        } else {
            self.external
                .as_ref()
                .map(|external| external.read().map_or(Keeper::Unread("extern"), Keeper::Extern))
        }
    }
}

impl From<SaltyParams> for KeeperParams {
    fn from(salty: SaltyParams) -> Self {
        Self {
            salty: Some(Block::Read(salty)),
            ..Self::default()
        }
    }
}

impl From<RandyParams> for KeeperParams {
    fn from(randy: RandyParams) -> Self {
        Self {
            randy: Some(Block::Read(randy)),
            ..Self::default()
        }
    }
}

impl From<GroupParams> for KeeperParams {
    fn from(group: GroupParams) -> Self {
        Self {
            group: Some(Block::Read(group)),
            ..Self::default()
        }
    }
}

impl From<ExternParams> for KeeperParams {
    fn from(external: ExternParams) -> Self {
        Self {
            external: Some(Block::Read(external)),
            ..Self::default()
        }
    }
}

/// `POST /boot`: the controller's inception and its signature.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct Boot {
    /// The controller's inception event.
    pub icp: RawEvent,
    /// The controller's indexed signature over it.
    pub sig: String,
    /// Sent by signify clients; KERIA does not read it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stem: Option<String>,
    /// Sent by signify clients; KERIA does not read it.
    #[serde(rename = "pidx", default, skip_serializing_if = "Option::is_none")]
    pub key_pair_index: Option<u32>,
    /// Sent by signify clients; KERIA does not read it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tier: Option<String>,
}

/// The re-encrypted secrets of one identifier in a passcode rotation.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct ReEncryptedKeys {
    /// The re-encrypted salt of a salty identifier.
    #[serde(rename = "sxlt", default, skip_serializing_if = "Option::is_none")]
    pub encrypted_salt: Option<String>,
    /// The re-encrypted signing keys of a randy identifier.
    #[serde(rename = "prxs", default, skip_serializing_if = "Option::is_none")]
    pub encrypted_signing_keys: Option<Vec<String>>,
    /// The re-encrypted next keys of a randy identifier.
    #[serde(rename = "nxts", default, skip_serializing_if = "Option::is_none")]
    pub encrypted_next_keys: Option<Vec<String>>,
}

/// What KERIA stores from one [`ReEncryptedKeys`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReEncryptedKind<'a> {
    /// A salt.
    Salty(&'a str),
    /// Signing keys, and next keys when present.
    Randy {
        /// The signing keys.
        signing: &'a [String],
        /// The next keys.
        next: Option<&'a [String]>,
    },
}

impl ReEncryptedKeys {
    /// The entry KERIA acts on: `sxlt` before `prxs`; neither is ignored.
    #[must_use]
    pub fn kind(&self) -> Option<ReEncryptedKind<'_>> {
        if let Some(salt) = &self.encrypted_salt {
            Some(ReEncryptedKind::Salty(salt))
        } else {
            self.encrypted_signing_keys
                .as_deref()
                .map(|signing| ReEncryptedKind::Randy {
                    signing,
                    next: self.encrypted_next_keys.as_deref(),
                })
        }
    }
}

/// `PUT /agent/{caid}`: a passcode rotation.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct RotatePasscode {
    /// The controller's rotation event.
    pub rot: RawEvent,
    /// The controller's signatures over it.
    pub sigs: Vec<String>,
    /// The controller's salt under the new passcode.
    #[serde(rename = "sxlt")]
    pub encrypted_salt: String,
    /// Re-encrypted secrets by identifier prefix.
    pub keys: BTreeMap<String, ReEncryptedKeys>,
}

/// `PUT /agent/{caid}?type=ixn`: a controller interaction event.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct AgentInteraction {
    /// The interaction event.
    pub ixn: RawEvent,
    /// The controller's signatures over it.
    pub sigs: Vec<String>,
}

/// `POST /identifiers`: a new identifier.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct CreateIdentifier {
    /// The alias.
    pub name: String,
    /// The inception event.
    pub icp: RawEvent,
    /// Signatures over it.
    pub sigs: Vec<String>,
    /// Sent by signify clients for a delegated identifier; KERIA does not read it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<String>,
    /// Signing members; required with a `group` block.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub smids: Option<Vec<String>>,
    /// Rotation members; required with a `group` block.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rmids: Option<Vec<String>>,
    /// The key-manager block; KERIA requires one.
    #[serde(flatten)]
    pub keeper: KeeperParams,
}

/// What a `POST /identifiers/{name}/events` body asks for.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum EventAction<'a> {
    /// Rotate with this event.
    Rotate(&'a RawEvent),
    /// Interact with this event.
    Interact(&'a RawEvent),
    /// Send the latest event to the witnesses again.
    Submit,
}

/// `POST /identifiers/{name}/events`: a rotation, an interaction or a resubmission.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
pub struct IdentifierEvent {
    /// A rotation event.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rot: Option<RawEvent>,
    /// An interaction event.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ixn: Option<RawEvent>,
    /// Any value but `null` asks for a resubmission.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub submit: Option<Value>,
    /// The witness authentication code of a resubmission.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<Value>,
    /// Signatures over the event; required with `rot` or `ixn`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sigs: Option<Vec<String>>,
    /// Signing members; required when a group rotates.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub smids: Option<Vec<String>>,
    /// Rotation members; required when a group rotates.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rmids: Option<Vec<String>>,
    /// The key-manager block.
    #[serde(flatten)]
    pub keeper: KeeperParams,
}

impl IdentifierEvent {
    /// A rotation.
    #[must_use]
    pub fn rotation(rot: RawEvent, sigs: Vec<String>, keeper: KeeperParams) -> Self {
        Self {
            rot: Some(rot),
            sigs: Some(sigs),
            keeper,
            ..Self::default()
        }
    }

    /// An interaction.
    #[must_use]
    pub fn interaction(ixn: RawEvent, sigs: Vec<String>, keeper: KeeperParams) -> Self {
        Self {
            ixn: Some(ixn),
            sigs: Some(sigs),
            keeper,
            ..Self::default()
        }
    }

    /// The action KERIA takes: `rot` before `ixn` before `submit`.
    #[must_use]
    pub fn action(&self) -> Option<EventAction<'_>> {
        if let Some(rot) = &self.rot {
            Some(EventAction::Rotate(rot))
        } else if let Some(ixn) = &self.ixn {
            Some(EventAction::Interact(ixn))
        } else {
            self.submit.as_ref().map(|_| EventAction::Submit)
        }
    }
}

/// `PUT /identifiers/{name}` and `PUT /identifiers/{name}/registries/{registry}`: a new name.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Rename {
    /// The new name.
    pub name: String,
}

/// `POST /identifiers/{name}/endroles` and `/locschemes`: a signed reply.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct SignedReply {
    /// The reply message.
    pub rpy: RawEvent,
    /// Signatures over it.
    pub sigs: Vec<String>,
}

/// `POST /oobis`: an OOBI to resolve. KERIA needs `url`; `rpy` alone is answered 501.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
pub struct ResolveOobi {
    /// The OOBI URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// The alias to store the resolved identifier under.
    #[serde(rename = "oobialias", default, skip_serializing_if = "Option::is_none")]
    pub alias: Option<String>,
    /// An OOBI reply message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rpy: Option<RawEvent>,
}

/// `POST /queries`: a key state query. KERIA uses `anchor` before `sn`.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct QueryKeyState {
    /// The identifier to query.
    #[serde(rename = "pre")]
    pub prefix: String,
    /// Wait for this sequence number, as hex text.
    #[serde(rename = "sn", default, skip_serializing_if = "Option::is_none")]
    pub sequence_number: Option<String>,
    /// Wait for the event anchoring this seal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor: Option<Seal>,
}

/// `POST /identifiers/{name}/registries`: a new credential registry.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct CreateRegistry {
    /// The registry name.
    pub name: String,
    /// The registry inception event.
    pub vcp: RawEvent,
    /// The interaction event anchoring it.
    pub ixn: RawEvent,
    /// A rotation event, read for an establishment-only identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rot: Option<RawEvent>,
    /// Signatures over the anchoring event.
    pub sigs: Vec<String>,
    /// The key-manager block.
    #[serde(flatten)]
    pub keeper: KeeperParams,
}

/// `POST /identifiers/{name}/credentials`: a credential to issue.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct IssueCredential {
    /// The credential.
    pub acdc: RawEvent,
    /// The issuance event.
    pub iss: RawEvent,
    /// The interaction event anchoring it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ixn: Option<RawEvent>,
    /// The rotation event anchoring it, when `ixn` is absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rot: Option<RawEvent>,
    /// Signatures over the anchoring event.
    pub sigs: Vec<String>,
    /// The key-manager block.
    #[serde(flatten)]
    pub keeper: KeeperParams,
}

/// `DELETE /identifiers/{name}/credentials/{said}`: a credential to revoke.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct RevokeCredential {
    /// The revocation event.
    pub rev: RawEvent,
    /// The interaction event anchoring it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ixn: Option<RawEvent>,
    /// The rotation event anchoring it, for an establishment-only identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rot: Option<RawEvent>,
    /// Signatures over the anchoring event.
    pub sigs: Vec<String>,
    /// The key-manager block.
    #[serde(flatten)]
    pub keeper: KeeperParams,
}

/// `POST /credentials/verify`: a credential and its issuance to verify.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct VerifyCredential {
    /// The credential.
    pub acdc: RawEvent,
    /// The issuance event.
    pub iss: RawEvent,
}

/// `POST /credentials/query` and `POST /exchanges/query`: a filtered, sorted page.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
pub struct Query {
    /// Field filters; none when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter: Option<Map<String, Value>>,
    /// Sort keys; none when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sort: Option<Vec<Value>>,
    /// Entries to skip; 0 when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skip: Option<i64>,
    /// Entries to return; 25 when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<i64>,
}

/// `POST /identifiers/{name}/exchanges`: a peer-to-peer message to send.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct SendExchange {
    /// The topic recipients receive it under.
    #[serde(rename = "tpc")]
    pub topic: String,
    /// The message.
    pub exn: RawEvent,
    /// Signatures over it.
    pub sigs: Vec<String>,
    /// Attachments of its embedded events.
    #[serde(rename = "atc")]
    pub attachments: String,
    /// Recipient identifiers.
    #[serde(rename = "rec")]
    pub recipients: Vec<String>,
}

/// `POST /identifiers/{name}/ipex/{admit,grant,apply,offer,agree}`: an IPEX message to send.
///
/// KERIA requires `atc` for `admit`, `grant` and `offer`, and for `apply` and `agree` only when a
/// group sends them.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct IpexMessage {
    /// The message.
    pub exn: RawEvent,
    /// Signatures over it.
    pub sigs: Vec<String>,
    /// Attachments of its embedded events.
    #[serde(rename = "atc", default, skip_serializing_if = "Option::is_none")]
    pub attachments: Option<String>,
    /// Recipient identifiers.
    #[serde(rename = "rec")]
    pub recipients: Vec<String>,
}

/// `POST /identifiers/{name}/multisig/request`: a message to the other group members.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct MultisigRequest {
    /// The message.
    pub exn: RawEvent,
    /// Signatures over it.
    pub sigs: Vec<String>,
    /// Attachments of its embedded events.
    #[serde(rename = "atc")]
    pub attachments: String,
}

/// `POST /identifiers/{name}/multisig/join`: join a group through its rotation.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct JoinGroup {
    /// Sent by signify clients; KERIA does not read it.
    #[serde(rename = "tpc", default, skip_serializing_if = "Option::is_none")]
    pub topic: Option<String>,
    /// The group's rotation event.
    pub rot: RawEvent,
    /// Signatures over it.
    pub sigs: Vec<String>,
    /// The group identifier.
    #[serde(rename = "gid")]
    pub group: String,
    /// Signing members.
    pub smids: Vec<String>,
    /// Rotation members.
    pub rmids: Vec<String>,
}

/// `POST /identifiers/{name}/delegation`: approve a delegation by anchoring it.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct ApproveDelegation {
    /// The anchoring interaction event.
    pub ixn: RawEvent,
    /// Signatures over it; required unless the event is already in the log.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sigs: Option<Vec<String>>,
    /// The key-manager block.
    #[serde(flatten)]
    pub keeper: KeeperParams,
}

/// `POST /challenges/{name}`: a signed challenge response to send.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct RespondToChallenge {
    /// The response message.
    pub exn: RawEvent,
    /// The attached signature group.
    pub sig: String,
    /// The challenger's identifier.
    pub recipient: String,
}

/// `POST /challenges_verify/{source}`: the words a response must have signed.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct VerifyChallenge {
    /// The challenge words.
    pub words: Vec<String>,
}

/// `PUT /challenges_verify/{source}`: mark a response as accepted.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct AcceptChallenge {
    /// SAID of the response message.
    pub said: String,
}

/// `POST` and `PUT /contacts/{prefix}`: any JSON object.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
#[serde(transparent)]
pub struct OpenObject(pub Map<String, Value>);

impl OpenObject {
    /// The fields KERIA stores: all but `id`, which the path supplies.
    #[must_use]
    pub fn without_id(mut self) -> Map<String, Value> {
        self.0.remove("id");
        self.0
    }
}

/// The `Range` unit of a notification list.
pub const NOTIFICATION_RANGE: &str = "notes";

/// The `Range` unit of an identifier list.
pub const IDENTIFIER_RANGE: &str = "aids";

/// The inclusive bounds a list request asks for.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ListRange {
    /// First index.
    pub start: i64,
    /// Last index.
    pub end: i64,
}

impl Default for ListRange {
    fn default() -> Self {
        Self { start: 0, end: 9 }
    }
}

impl ListRange {
    /// Reads a `Range` header value such as `aids=0-9` the way KERIA does.
    ///
    /// Anything KERIA cannot read gives the default, 0 to 9. KERIA removes every leading and
    /// trailing character found in `<unit>=` rather than the prefix alone, and reads the bounds
    /// as Python integers; a bound outside `i64` gives the default here.
    #[must_use]
    pub fn parse(header: &str, unit: &str) -> Self {
        let default = Self::default();
        let Some(_) = header.strip_prefix(unit).and_then(|rest| rest.strip_prefix('=')) else {
            return default;
        };
        let value = header.trim_matches(|character| character == '=' || unit.contains(character));
        let read = || {
            if let Some(end) = value.strip_prefix('-') {
                return Some(Self {
                    start: default.start,
                    end: python_int(end)?,
                });
            }
            if let Some(start) = value.strip_suffix('-') {
                return Some(Self {
                    start: python_int(start)?,
                    end: default.end,
                });
            }
            let mut parts = value.split('-');
            match (parts.next(), parts.next(), parts.next()) {
                (Some(start), Some(end), None) => Some(Self {
                    start: python_int(start)?,
                    end: python_int(end)?,
                }),
                _ => Some(default),
            }
        };
        read().unwrap_or(default)
    }
}

/// Reads decimal text as Python's `int()` does: surrounding whitespace, a sign, and single
/// underscores between digits are allowed.
fn python_int(text: &str) -> Option<i64> {
    let text = text.trim_matches(|character: char| character.is_whitespace() || ('\x1c'..='\x1f').contains(&character));
    let (negative, digits) = match text.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, text.strip_prefix('+').unwrap_or(text)),
    };
    let mut value: i64 = 0;
    let mut previous_digit = false;
    for character in digits.chars() {
        if character == '_' {
            if !previous_digit {
                return None;
            }
            previous_digit = false;
            continue;
        }
        let digit = i64::from(character.to_digit(10)?);
        value = value.checked_mul(10)?;
        value = if negative {
            value.checked_sub(digit)?
        } else {
            value.checked_add(digit)?
        };
        previous_digit = true;
    }
    previous_digit.then_some(value)
}
