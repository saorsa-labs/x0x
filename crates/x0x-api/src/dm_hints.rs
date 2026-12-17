//! Actionable hint strings returned by `POST /direct/send` on `403 recipient_rejected`.

/// Reason code when the recipient queued the DM for owner approval.
pub const DM_ACK_REASON_QUEUED_PENDING_APPROVAL: &str = "queued_pending_approval";

/// Reason code when the recipient rejected an unverified sender without queueing.
pub const DM_ACK_REASON_REJECT_UNVERIFIED_SENDER: &str = "reject_unverified_sender";

/// Server-provided actionable hint for a `403 recipient_rejected` DM response.
pub fn recipient_rejected_hint(reason: &str) -> Option<&'static str> {
    match reason {
        DM_ACK_REASON_QUEUED_PENDING_APPROVAL => Some(
            "the recipient holds this message pending their approval; do not resend (a resend queues a second copy); on the recipient, run: x0x direct requests list, then: x0x direct requests accept <id>",
        ),
        DM_ACK_REASON_REJECT_UNVERIFIED_SENDER => Some(
            "this message was NOT held; on the recipient, run: x0x trust set <id of this agent> trusted (x0x agent shows the id) or grant dm; or on this side, run: x0x announce --include-user --consent (needs a user key) so subsequent sends queue pending approval",
        ),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recipient_rejected_hint_covers_documented_reasons() {
        let queued = recipient_rejected_hint(DM_ACK_REASON_QUEUED_PENDING_APPROVAL)
            .expect("queued_pending_approval must have a hint");
        assert!(queued.contains("x0x direct requests list"));
        assert!(queued.contains("x0x direct requests accept <id>"));

        let unverified = recipient_rejected_hint(DM_ACK_REASON_REJECT_UNVERIFIED_SENDER)
            .expect("reject_unverified_sender must have a hint");
        assert!(unverified.contains("x0x trust set <id of this agent> trusted"));
        assert!(unverified.contains("x0x announce --include-user --consent"));

        assert_eq!(recipient_rejected_hint("reject_blocked"), None);
    }
}
