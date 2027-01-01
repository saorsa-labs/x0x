//! The optional rejoin fields on joins (W1) and catch-up messages (W2).

use super::super::{NamedGroupMetadataEvent, TreeKemCatchupRequest, TreeKemCatchupResponse};
use crate::groups::rejoin::{is_canonical_hex, RejoinStatementV1};
use crate::groups::GroupStateCommit;
use serde::{Deserialize, Deserializer, Serialize};

/// Decode an optional field, reading a value this build cannot parse as
/// absent. A bad `rejoin` must not cost the member its ordinary join.
pub(in crate::server) fn lenient<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: serde::de::DeserializeOwned,
{
    let Some(value) = Option::<serde_json::Value>::deserialize(deserializer)? else {
        return Ok(None);
    };
    match serde_json::from_value(value) {
        Ok(parsed) => Ok(Some(parsed)),
        Err(error) => {
            tracing::debug!(%error, "ignoring an unreadable rejoin field");
            Ok(None)
        }
    }
}

/// What a listed member still lacks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(in crate::server) enum RejoinNeeds {
    Seat,
    Key,
    #[serde(other)]
    Unrecognized,
}

/// `rejoin` on `OpenJoinRequest` and `MemberJoined` (W1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(in crate::server) struct JoinRejoin {
    pub(in crate::server) statement: RejoinStatementV1,
    /// "Admit me only if a listed leave ended my seat."
    #[serde(default)]
    pub(in crate::server) check: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::server) needs: Option<RejoinNeeds>,
}

/// What an admin asks the member to confirm live.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(in crate::server) enum GoAheadAction {
    Admit,
    Remove,
    #[serde(other)]
    Unrecognized,
}

/// At most one full `MemberRemoved` event.
type OptionalEvent = Option<Box<NamedGroupMetadataEvent>>;

/// The question in a `rejoin_query`, selected by `want`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "want", rename_all = "snake_case")]
pub(in crate::server) enum RejoinWant {
    /// Did this member rejoin after this leave?
    Status { leave_digest: String },
    /// May I seal this now?
    GoAhead {
        action: GoAheadAction,
        seq: u64,
        /// The leave that ended the seat, for `admit`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        leave_digest: Option<String>,
    },
    /// The member asks to be off the roster.
    Withdraw {
        seq: u64,
        min_revision: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        leave: OptionalEvent,
    },
    #[serde(other)]
    Unrecognized,
}

/// `rejoin_query` on `TreeKemCatchupRequest` (W2).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(in crate::server) struct RejoinQuery {
    pub(in crate::server) query_id: String,
    pub(in crate::server) member_agent_id: String,
    #[serde(flatten)]
    pub(in crate::server) want: RejoinWant,
}

/// The content of a `rejoin_answer`, selected by `answer`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "answer", rename_all = "snake_case")]
pub(in crate::server) enum RejoinReply {
    Rejoined {
        statement: Box<RejoinStatementV1>,
    },
    Left {
        leave_digest: String,
        min_revision: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        leave: OptionalEvent,
    },
    Unknown,
    Go,
    Removed,
    /// Unsolicited: the admin sees the member active and holds its statement.
    Stored {
        seq: u64,
        head_revision: u64,
    },
    /// Unsolicited: this join attempt is refused. `event` is only the
    /// member's own removal.
    Refused {
        seq: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        event: OptionalEvent,
    },
    /// Unsolicited: a listed leave has landed on the admin's chain.
    Ended {
        seq: u64,
        leave_digest: String,
    },
    #[serde(other)]
    Unrecognized,
}

/// `rejoin_answer` on `TreeKemCatchupResponse` (W2).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(in crate::server) struct RejoinAnswer {
    /// Present on an answer to a query and absent otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::server) query_id: Option<String>,
    #[serde(flatten)]
    pub(in crate::server) reply: RejoinReply,
}

fn is_query_id(value: &str) -> bool {
    value.len() == 16
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// The commit of a pure self-leave by `member` for this group, or `None`.
///
/// An admin removal rotates keys and a self-leave does not, so any TreeKEM,
/// epoch or key-package field makes the event something else.
#[must_use]
pub(in crate::server) fn self_leave_commit<'a>(
    event: &'a NamedGroupMetadataEvent,
    group_id: &str,
    member: &str,
) -> Option<&'a GroupStateCommit> {
    let NamedGroupMetadataEvent::MemberRemoved {
        group_id: event_group,
        actor,
        agent_id,
        treekem_commit_b64: None,
        treekem_epoch: None,
        secret_epoch: None,
        commit: Some(commit),
        target_key_package_b64: None,
        ..
    } = event
    else {
        return None;
    };
    (event_group == group_id
        && commit.group_id == group_id
        && actor == member
        && agent_id == member
        && commit.committed_by == member
        && !commit.withdrawn
        && commit.verify_structure().is_ok())
    .then_some(commit)
}

fn leave_is_valid(leave: &OptionalEvent, group_id: &str, member: &str) -> bool {
    leave
        .as_deref()
        .is_none_or(|event| self_leave_commit(event, group_id, member).is_some())
}

impl RejoinQuery {
    /// True if every field is canonical. An invalid query gets silence.
    #[must_use]
    pub(in crate::server) fn is_valid(&self, group_id: &str) -> bool {
        is_query_id(&self.query_id)
            && is_canonical_hex(&self.member_agent_id)
            && match &self.want {
                RejoinWant::Status { leave_digest } => is_canonical_hex(leave_digest),
                RejoinWant::GoAhead {
                    action,
                    leave_digest,
                    ..
                } => match action {
                    GoAheadAction::Admit => leave_digest.as_deref().is_none_or(is_canonical_hex),
                    GoAheadAction::Remove => leave_digest.is_none(),
                    GoAheadAction::Unrecognized => false,
                },
                RejoinWant::Withdraw { leave, .. } => {
                    leave_is_valid(leave, group_id, &self.member_agent_id)
                }
                RejoinWant::Unrecognized => false,
            }
    }

    /// The catch-up request that carries this query. It names no local head.
    #[must_use]
    pub(in crate::server) fn into_request(
        self,
        group_id: &str,
        requester_agent_id: &str,
    ) -> TreeKemCatchupRequest {
        TreeKemCatchupRequest {
            message_type: "treekem_catchup_request".to_string(),
            group_id: group_id.to_string(),
            requester_agent_id: requester_agent_id.to_string(),
            from_revision: u64::MAX,
            from_treekem_epoch: u64::MAX,
            current_state_hash: String::new(),
            missing_prev_state_hash: None,
            target_member_id: None,
            limit: 1,
            rejoin_query: Some(self),
        }
    }
}

impl RejoinAnswer {
    /// True if the answer has the form its kind needs. `member` is the member
    /// the exchange is about. The caller still verifies a statement against
    /// its own head and a removal event against its own roster.
    #[must_use]
    pub(in crate::server) fn is_valid(&self, group_id: &str, member: &str) -> bool {
        let solicited = self.query_id.as_deref().is_some_and(is_query_id);
        match &self.reply {
            RejoinReply::Rejoined { .. }
            | RejoinReply::Unknown
            | RejoinReply::Go
            | RejoinReply::Removed => solicited,
            RejoinReply::Left {
                leave_digest,
                leave,
                ..
            } => {
                solicited
                    && is_canonical_hex(leave_digest)
                    && leave_is_valid(leave, group_id, member)
            }
            RejoinReply::Stored { .. } | RejoinReply::Refused { .. } => self.query_id.is_none(),
            RejoinReply::Ended { leave_digest, .. } => {
                self.query_id.is_none() && is_canonical_hex(leave_digest)
            }
            RejoinReply::Unrecognized => false,
        }
    }

    /// The catch-up response that carries this answer. It names no head, so a
    /// node that has left the group can send it.
    #[must_use]
    pub(in crate::server) fn into_response(self, group_id: &str) -> TreeKemCatchupResponse {
        TreeKemCatchupResponse {
            message_type: "treekem_catchup_response".to_string(),
            group_id: group_id.to_string(),
            events: Vec::new(),
            truncated: false,
            responder_state_hash: None,
            responder_state_revision: None,
            rejoin_answer: Some(self),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::super::{
        signed_public_bootstrap_snapshot, treekem_catchup_link_is_ahead, JoinResultMessage,
    };
    use super::super::fixtures::{digest, World};
    use super::*;
    use crate::dm::BASELINE_MAX_PAYLOAD_BYTES;
    use crate::groups::rejoin::MAX_STATEMENT_LEAVES;
    use serde_json::json;

    const QID: &str = "0123456789abcdef";

    fn query(member: &str, want: RejoinWant) -> RejoinQuery {
        RejoinQuery {
            query_id: QID.into(),
            member_agent_id: member.into(),
            want,
        }
    }

    fn solicited(reply: RejoinReply) -> RejoinAnswer {
        RejoinAnswer {
            query_id: Some(QID.into()),
            reply,
        }
    }

    fn pushed(reply: RejoinReply) -> RejoinAnswer {
        RejoinAnswer {
            query_id: None,
            reply,
        }
    }

    fn all_wants(w: &World) -> Vec<RejoinWant> {
        let leave = Some(Box::new(w.leave_event()));
        vec![
            RejoinWant::Status {
                leave_digest: digest(1),
            },
            RejoinWant::GoAhead {
                action: GoAheadAction::Admit,
                seq: u64::MAX,
                leave_digest: Some(digest(1)),
            },
            RejoinWant::GoAhead {
                action: GoAheadAction::Admit,
                seq: 1,
                leave_digest: None,
            },
            RejoinWant::GoAhead {
                action: GoAheadAction::Remove,
                seq: 1,
                leave_digest: None,
            },
            RejoinWant::Withdraw {
                seq: 1,
                min_revision: u64::MAX,
                leave,
            },
            RejoinWant::Withdraw {
                seq: 1,
                min_revision: 5,
                leave: None,
            },
        ]
    }

    fn all_answers(w: &World) -> Vec<RejoinAnswer> {
        vec![
            solicited(RejoinReply::Rejoined {
                statement: Box::new(w.statement(9, MAX_STATEMENT_LEAVES)),
            }),
            solicited(RejoinReply::Left {
                leave_digest: digest(1),
                min_revision: u64::MAX,
                leave: Some(Box::new(w.leave_event())),
            }),
            solicited(RejoinReply::Unknown),
            solicited(RejoinReply::Go),
            solicited(RejoinReply::Removed),
            pushed(RejoinReply::Stored {
                seq: 9,
                head_revision: u64::MAX,
            }),
            pushed(RejoinReply::Refused {
                seq: 9,
                event: None,
            }),
            pushed(RejoinReply::Refused {
                seq: 9,
                event: Some(Box::new(w.removal_event())),
            }),
            pushed(RejoinReply::Ended {
                seq: 9,
                leave_digest: digest(1),
            }),
        ]
    }

    #[test]
    fn every_query_round_trips_and_serves_no_page_on_an_old_peer() {
        let w = World::new();
        let member = w.member_id();
        for want in all_wants(&w) {
            let sent = query(&member, want);
            assert!(sent.is_valid(&w.group_id()));
            let request = sent.clone().into_request(&w.group_id(), &member);
            let bytes = serde_json::to_vec(&request).unwrap();
            let got: TreeKemCatchupRequest = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(got.rejoin_query, Some(sent));
            for event in [w.leave_event(), w.removal_event()] {
                assert!(!treekem_catchup_link_is_ahead(
                    &event,
                    got.from_revision,
                    got.from_treekem_epoch
                ));
            }
        }
    }

    #[test]
    fn every_answer_round_trips() {
        let w = World::new();
        for sent in all_answers(&w) {
            assert!(sent.is_valid(&w.group_id(), &w.member_id()), "{sent:?}");
            let bytes = serde_json::to_vec(&sent.clone().into_response(&w.group_id())).unwrap();
            let got: TreeKemCatchupResponse = serde_json::from_slice(&bytes).unwrap();
            assert!(got.events.is_empty());
            assert_eq!(got.rejoin_answer, Some(sent));
        }
    }

    #[test]
    fn the_wire_names_are_frozen() {
        let to = |value: &RejoinWant| serde_json::to_value(value).unwrap();
        assert_eq!(
            to(&RejoinWant::GoAhead {
                action: GoAheadAction::Admit,
                seq: 1,
                leave_digest: None
            }),
            json!({"want": "go_ahead", "action": "admit", "seq": 1})
        );
        assert_eq!(
            to(&RejoinWant::Withdraw {
                seq: 1,
                min_revision: 2,
                leave: None
            }),
            json!({"want": "withdraw", "seq": 1, "min_revision": 2})
        );
        assert_eq!(
            serde_json::to_value(pushed(RejoinReply::Stored {
                seq: 1,
                head_revision: 2
            }))
            .unwrap(),
            json!({"answer": "stored", "seq": 1, "head_revision": 2})
        );
        assert_eq!(
            serde_json::to_value(solicited(RejoinReply::Unknown)).unwrap(),
            json!({"query_id": QID, "answer": "unknown"})
        );
    }

    #[test]
    fn a_query_id_belongs_only_to_solicited_answers() {
        let w = World::new();
        for mut answer in all_answers(&w) {
            answer.query_id = match answer.query_id {
                Some(_) => None,
                None => Some(QID.into()),
            };
            assert!(
                !answer.is_valid(&w.group_id(), &w.member_id()),
                "{answer:?}"
            );
        }
        for bad in ["0123456789ABCDEF", "0123", ""] {
            let mut answer = solicited(RejoinReply::Go);
            answer.query_id = Some(bad.into());
            assert!(!answer.is_valid(&w.group_id(), &w.member_id()));
            let mut asked = query(
                &w.member_id(),
                RejoinWant::Status {
                    leave_digest: digest(1),
                },
            );
            asked.query_id = bad.into();
            assert!(!asked.is_valid(&w.group_id()));
        }
    }

    #[test]
    fn non_canonical_ids_and_bad_leaves_are_invalid() {
        let w = World::new();
        let (group, member) = (w.group_id(), w.member_id());
        let upper = digest(0xab).to_uppercase();
        let withdraw = |event| RejoinWant::Withdraw {
            seq: 1,
            min_revision: 5,
            leave: Some(Box::new(event)),
        };
        let mut forged = w.leave_event();
        if let NamedGroupMetadataEvent::MemberRemoved {
            commit: Some(commit),
            ..
        } = &mut forged
        {
            commit.committed_at += 1;
        }
        let mut keyed = w.leave_event();
        if let NamedGroupMetadataEvent::MemberRemoved { secret_epoch, .. } = &mut keyed {
            *secret_epoch = Some(1);
        }
        for want in [
            RejoinWant::Status {
                leave_digest: upper.clone(),
            },
            RejoinWant::GoAhead {
                action: GoAheadAction::Admit,
                seq: 1,
                leave_digest: Some(upper.clone()),
            },
            RejoinWant::GoAhead {
                action: GoAheadAction::Remove,
                seq: 1,
                leave_digest: Some(digest(1)),
            },
            withdraw(forged),
            withdraw(keyed),
            withdraw(w.removal_event()),
        ] {
            assert!(!query(&member, want.clone()).is_valid(&group), "{want:?}");
        }
        assert!(!query(&upper, all_wants(&w).remove(0)).is_valid(&group));
        assert!(self_leave_commit(&w.leave_event(), "other", &member).is_none());
        assert!(self_leave_commit(&w.leave_event(), &group, &digest(1)).is_none());

        let left = solicited(RejoinReply::Left {
            leave_digest: digest(1),
            min_revision: 1,
            leave: Some(Box::new(w.removal_event())),
        });
        assert!(!left.is_valid(&group, &member));
    }

    #[test]
    fn unknown_values_read_as_silence_and_do_not_break_the_message() {
        let w = World::new();
        let member = w.member_id();
        let base =
            serde_json::to_value(query(&member, all_wants(&w).remove(2)).into_request("g", "r"))
                .unwrap();
        for (path, value) in [("want", json!("later")), ("action", json!("later"))] {
            let mut json = base.clone();
            json["rejoin_query"][path] = value;
            let got: TreeKemCatchupRequest = serde_json::from_value(json).unwrap();
            assert!(!got.rejoin_query.unwrap().is_valid("g"));
        }
        for broken in [json!(7), json!({"want": "status"}), json!(null)] {
            let mut json = base.clone();
            json["rejoin_query"] = broken;
            let got: TreeKemCatchupRequest = serde_json::from_value(json).unwrap();
            assert_eq!(got.rejoin_query, None);
        }

        let mut response =
            serde_json::to_value(pushed(RejoinReply::Unrecognized).into_response("g")).unwrap();
        response["rejoin_answer"] = json!({"answer": "later", "extra": 1});
        let got: TreeKemCatchupResponse = serde_json::from_value(response).unwrap();
        assert!(!got.rejoin_answer.unwrap().is_valid("g", &member));
    }

    #[test]
    fn a_bad_rejoin_leaves_the_join_itself_readable() {
        let w = World::new();
        let rejoin = JoinRejoin {
            statement: w.statement(9, 1),
            check: true,
            needs: Some(RejoinNeeds::Key),
        };
        let mut joined = serde_json::to_value(w.member_joined(Some(rejoin.clone()))).unwrap();
        assert_eq!(joined["rejoin"]["needs"], "key");
        joined["rejoin"]["needs"] = json!("later");
        let NamedGroupMetadataEvent::MemberJoined { rejoin: got, .. } =
            serde_json::from_value(joined.clone()).unwrap()
        else {
            panic!("MemberJoined");
        };
        assert_eq!(got.unwrap().needs, Some(RejoinNeeds::Unrecognized));
        joined["rejoin"] = json!({"statement": 1});
        let event: NamedGroupMetadataEvent = serde_json::from_value(joined).unwrap();
        assert_eq!(event, w.member_joined(None));

        let mut open = serde_json::to_value(JoinResultMessage::OpenJoinRequest {
            group_id: w.group_id(),
            member_agent_id: w.member_id(),
            display_name: None,
            rejoin: Some(rejoin),
        })
        .unwrap();
        let decode = |json: &serde_json::Value| {
            let JoinResultMessage::OpenJoinRequest { rejoin, .. } =
                serde_json::from_value(json.clone()).unwrap()
            else {
                panic!("OpenJoinRequest");
            };
            rejoin
        };
        assert!(decode(&open).is_some());
        open["rejoin"] = json!("later");
        assert!(decode(&open).is_none());
    }

    #[test]
    fn old_and_new_peers_read_each_other() {
        #[derive(serde::Deserialize)]
        struct OldRequest {
            message_type: String,
            from_revision: u64,
            from_treekem_epoch: u64,
        }
        #[derive(serde::Deserialize)]
        struct OldResponse {
            events: Vec<serde_json::Value>,
            truncated: bool,
        }
        #[derive(serde::Deserialize)]
        #[serde(tag = "type", rename_all = "snake_case")]
        enum OldJoin {
            OpenJoinRequest { member_agent_id: String },
        }
        #[derive(serde::Deserialize)]
        #[serde(tag = "event", rename_all = "snake_case")]
        enum OldEvent {
            MemberJoined { member_agent_id: String },
        }
        let w = World::new();
        let member = w.member_id();
        for want in all_wants(&w) {
            let request = query(&member, want).into_request("g", &member);
            let old: OldRequest =
                serde_json::from_slice(&serde_json::to_vec(&request).unwrap()).unwrap();
            assert_eq!(old.message_type, "treekem_catchup_request");
            assert_eq!(
                (old.from_revision, old.from_treekem_epoch),
                (u64::MAX, u64::MAX)
            );
        }
        for answer in all_answers(&w) {
            let old: OldResponse =
                serde_json::from_slice(&serde_json::to_vec(&answer.into_response("g")).unwrap())
                    .unwrap();
            assert!(old.events.is_empty() && !old.truncated);
        }
        let rejoin = Some(JoinRejoin {
            statement: w.statement(9, 1),
            check: false,
            needs: None,
        });
        let open = JoinResultMessage::OpenJoinRequest {
            group_id: w.group_id(),
            member_agent_id: member.clone(),
            display_name: None,
            rejoin: rejoin.clone(),
        };
        let OldJoin::OpenJoinRequest { member_agent_id } =
            serde_json::from_slice(&serde_json::to_vec(&open).unwrap()).unwrap();
        assert_eq!(member_agent_id, member);
        let OldEvent::MemberJoined { member_agent_id } =
            serde_json::from_slice(&serde_json::to_vec(&w.member_joined(rejoin)).unwrap()).unwrap();
        assert_eq!(member_agent_id, member);

        let without = [
            serde_json::to_value(w.member_joined(None)).unwrap(),
            serde_json::to_value(JoinResultMessage::OpenJoinRequest {
                group_id: "g".into(),
                member_agent_id: member,
                display_name: None,
                rejoin: None,
            })
            .unwrap(),
        ];
        for json in without {
            assert!(json.get("rejoin").is_none());
        }
        let mut plain = query(&w.member_id(), all_wants(&w).remove(0)).into_request("g", "r");
        plain.rejoin_query = None;
        let json = serde_json::to_value(&plain).unwrap();
        assert!(json.get("rejoin_query").is_none());
        let back: TreeKemCatchupRequest = serde_json::from_value(json).unwrap();
        assert_eq!(back.rejoin_query, None);
        let mut plain = solicited(RejoinReply::Go).into_response("g");
        plain.rejoin_answer = None;
        let json = serde_json::to_value(&plain).unwrap();
        assert!(json.get("rejoin_answer").is_none());
        let back: TreeKemCatchupResponse = serde_json::from_value(json).unwrap();
        assert_eq!(back.rejoin_answer, None);
    }

    #[test]
    fn a_bootstrap_snapshot_never_carries_statements() {
        let w = World::new();
        let mut info = w.base.clone();
        info.store_member_rejoin(&w.statement(9, 1), 0);
        assert_eq!(info.member_rejoins.len(), 1);
        let snapshot = signed_public_bootstrap_snapshot(info).unwrap();
        assert!(snapshot.member_rejoins.is_empty());
    }

    fn size<T: serde::Serialize>(value: &T) -> usize {
        serde_json::to_vec(value).unwrap().len()
    }

    /// The design estimated these sizes. The format is frozen on the measured
    /// ones: every message must fit one direct message.
    #[test]
    fn the_largest_messages_fit_one_direct_message() {
        let w = World::new();
        let member = w.member_id();
        let group = w.group_id();
        let statement = w.statement(u64::MAX, MAX_STATEMENT_LEAVES);
        let rejoin = Some(JoinRejoin {
            statement: statement.clone(),
            check: true,
            needs: Some(RejoinNeeds::Seat),
        });

        let bare = size(&w.largest_member_joined(None));
        let largest_join = size(&w.largest_member_joined(rejoin.clone()));
        let open = size(&JoinResultMessage::OpenJoinRequest {
            group_id: group.clone(),
            member_agent_id: member.clone(),
            display_name: Some("n".repeat(256)),
            rejoin,
        });
        println!("statement {} bytes", size(&statement));
        println!("MemberJoined {bare} bytes, with rejoin {largest_join} bytes");
        println!("OpenJoinRequest with rejoin {open} bytes");
        assert!(size(&statement) <= 9 * 1024);
        assert!(largest_join <= 32 * 1024 && open <= 10 * 1024);
        assert!(largest_join < BASELINE_MAX_PAYLOAD_BYTES);

        for want in all_wants(&w) {
            let label = format!("{:.12}", serde_json::to_value(&want).unwrap()["want"]);
            let has_leave = matches!(&want, RejoinWant::Withdraw { leave: Some(_), .. });
            let bytes = size(&query(&member, want).into_request(&group, &member));
            println!("query {label} {bytes} bytes");
            let limit = if has_leave { 20 } else { 10 };
            assert!(bytes <= limit * 1024, "{label}: {bytes}");
        }
        for answer in all_answers(&w) {
            let json = serde_json::to_value(&answer).unwrap();
            let label = json["answer"].to_string();
            let has_event = json.get("leave").is_some() || json.get("event").is_some();
            let bytes = size(&answer.into_response(&group));
            println!("answer {label} {bytes} bytes");
            let limit = if has_event { 20 } else { 10 };
            assert!(bytes <= limit * 1024, "{label}: {bytes}");
        }
    }
}
