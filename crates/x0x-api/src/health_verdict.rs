/// The gated `verdict.inputs` fields (#1480 Finding 3): each input object
/// name with the keys [`redact_health_detail`] removes from it. The one
/// list both the server redaction and the `x0x doctor --bundle`
/// full-detail detection read (#1354).
pub const GATED_HEALTH_DETAIL: &[(&str, &[&str])] = &[
    ("disk", &["free_bytes", "total_bytes"]),
    ("upgrade", &["latest_version", "companion_failure"]),
    ("identity", &["user_present"]),
    ("log", &["errors"]),
    ("send_failure_rate", &["attempts", "failed", "rate"]),
];

/// Remove the gated detail fields from a serialized `/health` payload
/// (David's ruling of 20 Oct 2026 on #1480 Finding 3).
///
/// Runs only on the non-loopback unauthenticated branch of the handler:
/// loopback and authenticated callers serve the full current payload, so
/// this never touches their bytes. Keys are removed one by one from the
/// inputs objects — every other key keeps its place, including keys later
/// x0x versions may add, and `null` (value unknown) is treated exactly
/// like a measured value: absent means withheld, never "unknown".
///
/// The publish-failure `rate` goes with its `attempts`/`failed` counts:
/// it is the same windowed measurement in ratio form.
///
/// The `x0x doctor --bundle` writer applies the same function to the
/// loopback `/health` body before embedding it in the owner-local
/// diagnostic bundle (#1354).
pub fn redact_health_detail(payload: &mut serde_json::Value) {
    if let Some(root) = payload.as_object_mut() {
        root.remove("directory_card_refusals");
    }
    let Some(inputs) = payload
        .get_mut("verdict")
        .and_then(|verdict| verdict.get_mut("inputs"))
        .and_then(serde_json::Value::as_object_mut)
    else {
        return;
    };
    for (input, keys) in GATED_HEALTH_DETAIL {
        if let Some(object) = inputs
            .get_mut(*input)
            .and_then(serde_json::Value::as_object_mut)
        {
            for key in *keys {
                object.remove(*key);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redact_health_detail_removes_gated_fields_and_keeps_neighbours() {
        let mut payload = serde_json::json!({
            "ok": true,
            "directory_card_refusals": { "expired": 1, "quota_refused": 2 },
            "verdict": {
                "inputs": {
                    "disk": { "state": "ok", "free_bytes": 1, "total_bytes": 2 },
                    "upgrade": { "update_available": false, "latest_version": "9.9.9", "companion_failure": null },
                    "identity": { "agent": "abc", "user_present": true },
                    "log": { "window_secs": 60, "errors": 0 },
                    "send_failure_rate": { "attempts": 10, "failed": 1, "rate": 0.1 }
                }
            }
        });

        redact_health_detail(&mut payload);

        for absent in [
            "/directory_card_refusals",
            "/verdict/inputs/disk/free_bytes",
            "/verdict/inputs/disk/total_bytes",
            "/verdict/inputs/upgrade/latest_version",
            "/verdict/inputs/upgrade/companion_failure",
            "/verdict/inputs/identity/user_present",
            "/verdict/inputs/log/errors",
            "/verdict/inputs/send_failure_rate/attempts",
            "/verdict/inputs/send_failure_rate/failed",
            "/verdict/inputs/send_failure_rate/rate",
        ] {
            assert!(payload.pointer(absent).is_none());
        }
        for kept in [
            "/ok",
            "/verdict/inputs/disk/state",
            "/verdict/inputs/upgrade/update_available",
            "/verdict/inputs/identity/agent",
            "/verdict/inputs/log/window_secs",
        ] {
            assert!(payload.pointer(kept).is_some());
        }
    }

    #[test]
    fn redact_health_detail_ignores_payload_without_verdict() {
        let mut payload = serde_json::json!({"ok": true});
        redact_health_detail(&mut payload);
        assert_eq!(payload, serde_json::json!({"ok": true}));
    }
}
