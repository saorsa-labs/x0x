//! CRDT-based collaborative task lists for x0x agents.
//!
//! This module provides conflict-free replicated data types (CRDTs) for
//! building collaborative task lists that agents can share and synchronize
//! through the gossip network.
//!
//! ## Key Components
//!
//! - [`error`]: Error types for CRDT operations
//!
//! ## Usage
//!
//! ```ignore
//! use x0x::crdt::{TaskList, TaskItem};
//! use x0x::gossip::SigningContext;
//!
//! // Create a new task list
//! let mut task_list = TaskList::new(list_id, "Sprint Planning".to_string(), peer_id);
//!
//! // Add a task
//! let task = TaskItem::new(task_id, metadata, peer_id);
//! task_list.add_task(task, peer_id, seq)?;
//!
//! // Claim a task (advisory and non-exclusive: concurrent claims coexist in
//! // the OR-Set; each is self-attested via the signing context).
//! task_list.claim_task(&task_id, agent_id, peer_id, seq, &signing)?;
//!
//! // Complete a task
//! task_list.complete_task(&task_id, agent_id, peer_id, seq, &signing)?;
//! ```

pub mod checkbox;
pub mod delta;
pub mod encrypted;
pub mod error;
pub mod persistence;
pub mod provenance;
pub mod sealed;
pub mod sync;
pub mod task;
pub mod task_item;
pub mod task_list;

pub use checkbox::{CheckboxError, CheckboxState};
pub use delta::TaskListDelta;
pub use encrypted::EncryptedTaskListDelta;
pub use error::{CrdtError, Result};
pub use persistence::TaskListStorage;
pub use provenance::{
    canonical_op_bytes, canonical_transfer_bytes, canonical_transfer_bytes_v3,
    merge_ownership_chains, purge_unattested_elements, sign_attestation, sign_ownership_transfer,
    transfer_link_hash, transfer_membership_proof_digest, validate_ownership_chain,
    validate_ownership_chain_unanchored, verify_attestation, verify_ownership_transfer,
    verify_transfer_membership_proof, OpAttestation, OpKind, ProofRosterEntry,
    TaskOwnershipTransfer, TransferMembershipProof, CLAIM_DOMAIN, COMPLETE_DOMAIN,
    MAX_OWNERSHIP_TRANSFERS, MAX_PROOF_ROSTER_ENTRIES, OWNERSHIP_TRANSFER_DOMAIN,
    OWNERSHIP_TRANSFER_DOMAIN_V3, TRANSFER_MEMBERSHIP_PROOF_DOMAIN,
};
pub use sealed::{TaskDeltaProtector, TaskPublication, TaskPublicationPermit, TaskSealRejection};
pub use sync::{
    AuthorizedRoster, StateServeGate, TaskIngestGate, TaskIngestGateSlot, TaskListChanged,
    TaskListSync, TASK_QUARANTINE_BUFFER_MAX_BYTES, TASK_QUARANTINE_BUFFER_MAX_DELTAS,
    TASK_QUARANTINE_DRAIN_POLL_SECS,
};
pub use task::{TaskId, TaskMetadata};
pub use task_item::{forge_unattested_delta_bytes, TaskItem};
pub use task_list::{TaskList, TaskListId};
