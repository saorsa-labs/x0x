#![cfg(test)]
//! Shared test data: one admin, one member, and the member's own leave.

use super::super::NamedGroupMetadataEvent;
use super::departures::{DepartureEntry, JoinPath, Phase, SavedJoin, SavedLeave};
use super::machine::{note_sent, JOIN_DEADLINE_MS};
use super::wire::JoinRejoin;
use crate::groups::rejoin::{LeaveRef, RejoinStatementV1};
use crate::groups::{GroupInfo, GroupPolicyPreset, GroupRole, GroupStateCommit};
use crate::identity::{AgentCertificate, AgentKeypair, UserKeypair};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};

/// When the member sealed its leave.
pub(super) const T0: u64 = 1_700_000_000_000;

pub(super) fn digest(n: u8) -> String {
    hex::encode([n; 32])
}

pub(super) struct World {
    admin: AgentKeypair,
    member: AgentKeypair,
    /// The head `P` that the member leaves.
    pub(super) base: GroupInfo,
}

impl World {
    pub(super) fn new() -> Self {
        let admin = AgentKeypair::generate().unwrap();
        let member = AgentKeypair::generate().unwrap();
        let mut base = GroupInfo::with_policy(
            "g".into(),
            String::new(),
            admin.agent_id(),
            "29".repeat(32),
            GroupPolicyPreset::PublicOpen.to_policy(),
        );
        base.seal_commit(&admin, T0 - 2).unwrap();
        base.add_member(
            hex::encode(member.agent_id().as_bytes()),
            GroupRole::Member,
            None,
            None,
        );
        base.seal_commit(&admin, T0 - 1).unwrap();
        Self {
            admin,
            member,
            base,
        }
    }

    pub(super) fn admin_id(&self) -> String {
        hex::encode(self.admin.agent_id().as_bytes())
    }

    pub(super) fn member_id(&self) -> String {
        hex::encode(self.member.agent_id().as_bytes())
    }

    pub(super) fn group_id(&self) -> String {
        self.base.stable_group_id().to_string()
    }

    pub(super) fn head_revision(&self) -> u64 {
        self.base.state_revision
    }

    pub(super) fn head_hash(&self) -> String {
        self.base.state_hash.clone()
    }

    fn removal_from(
        &self,
        parent: &GroupInfo,
        signer: &AgentKeypair,
        at_ms: u64,
    ) -> NamedGroupMetadataEvent {
        let actor = hex::encode(signer.agent_id().as_bytes());
        let mut next = parent.clone();
        next.remove_member(&self.member_id(), Some(actor.clone()));
        let commit: GroupStateCommit = next.seal_commit(signer, at_ms).unwrap();
        NamedGroupMetadataEvent::MemberRemoved {
            group_id: self.group_id(),
            revision: 1,
            actor,
            agent_id: self.member_id(),
            treekem_commit_b64: None,
            treekem_epoch: None,
            secret_epoch: None,
            commit: Some(commit),
            target_key_package_b64: None,
        }
    }

    pub(super) fn leave_event(&self) -> NamedGroupMetadataEvent {
        self.removal_from(&self.base, &self.member, T0)
    }

    /// An admin's removal of the member.
    pub(super) fn removal_event(&self) -> NamedGroupMetadataEvent {
        self.removal_from(&self.base, &self.admin, T0)
    }

    pub(super) fn leave_sealed_at(&self, at_ms: u64) -> SavedLeave {
        let event = self.removal_from(&self.base, &self.member, at_ms);
        SavedLeave::new(event, vec![self.admin_id()]).unwrap()
    }

    /// A leave whose parent is one commit after `P`.
    pub(super) fn later_leave(&self) -> SavedLeave {
        let mut parent = self.base.clone();
        parent.name = "later".into();
        parent.seal_commit(&self.admin, T0 + 1).unwrap();
        let event = self.removal_from(&parent, &self.member, T0 + 2);
        SavedLeave::new(event, vec![self.admin_id()]).unwrap()
    }

    pub(super) fn sign(&self, seq: u64, leaves: Vec<LeaveRef>) -> RejoinStatementV1 {
        RejoinStatementV1::sign(self.group_id(), seq, leaves, &self.member).unwrap()
    }

    pub(super) fn statement(&self, seq: u64, leaves: usize) -> RejoinStatementV1 {
        let refs = (0..leaves)
            .map(|n| LeaveRef {
                leave_digest: digest(n as u8 + 1),
                leave_revision: u64::MAX,
            })
            .collect();
        self.sign(seq, refs)
    }

    pub(super) fn member_joined(&self, rejoin: Option<JoinRejoin>) -> NamedGroupMetadataEvent {
        NamedGroupMetadataEvent::MemberJoined {
            group_id: self.group_id(),
            stable_group_id: Some(self.group_id()),
            member_agent_id: self.member_id(),
            member_public_key_b64: BASE64.encode(self.member.public_key().as_bytes()),
            role: GroupRole::Member,
            display_name: None,
            inviter_agent_id: self.admin_id(),
            invite_secret: "ab".repeat(32),
            ts_ms: T0,
            treekem_key_package_b64: None,
            kem_public_key_b64: None,
            kem_signature_b64: None,
            certificate_b64: None,
            recovery_authority_agent_id: None,
            recovery_authority_public_key_b64: None,
            recovery_authority_signature_b64: None,
            recovery_authority_commit: None,
            signature_b64: BASE64.encode([0u8; 3309]),
            rejoin,
        }
    }

    /// A GSS invite join with an owner certificate and a 256-byte name.
    pub(super) fn largest_member_joined(
        &self,
        rejoin: Option<JoinRejoin>,
    ) -> NamedGroupMetadataEvent {
        let owner = UserKeypair::generate().unwrap();
        let certificate = AgentCertificate::issue(&owner, &self.member).unwrap();
        let mut event = self.member_joined(rejoin);
        if let NamedGroupMetadataEvent::MemberJoined {
            display_name,
            kem_public_key_b64,
            kem_signature_b64,
            certificate_b64,
            ..
        } = &mut event
        {
            *display_name = Some("n".repeat(256));
            *kem_public_key_b64 = Some(BASE64.encode([0u8; 1184]));
            *kem_signature_b64 = Some(BASE64.encode([0u8; 3309]));
            *certificate_b64 = Some(BASE64.encode(bincode::serialize(&certificate).unwrap()));
        }
        event
    }

    /// An entry after one leave at `T0`, in the given phase.
    pub(super) fn entry(&self, phase: Phase, acknowledged: bool) -> DepartureEntry {
        let mut entry = DepartureEntry::first_leave(
            self.group_id(),
            Vec::new(),
            self.leave_sealed_at(T0),
            self.head_revision(),
        );
        entry.phase = phase;
        entry.acknowledged = acknowledged;
        entry.last_seq = T0;
        if matches!(phase, Phase::Joining | Phase::Seated) {
            entry.statement = Some(self.sign(T0, entry.leave_refs()));
            entry.deadline_ms = Some(T0 + JOIN_DEADLINE_MS);
            entry.join = Some(SavedJoin {
                path: JoinPath::OpenJoin,
                message: "secret-value".into(),
            });
        }
        if phase != Phase::Left {
            note_sent(&mut entry, &self.admin_id());
        }
        entry
    }
}
