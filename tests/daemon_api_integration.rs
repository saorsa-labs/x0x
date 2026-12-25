//! Integration tests for x0xd REST + WebSocket API.
//!
//! All tests are `#[ignore]` — they require a running x0xd daemon.
//! Run with: cargo nextest run -E 'test(daemon_api)' -- --ignored
//!
//! Before running: cargo build --release --bin x0xd

use anyhow::{ensure, Context, Result};
use base64::Engine;
use reqwest::StatusCode;
use serde_json::Value;
use std::time::Duration;

#[path = "harness/src/daemon.rs"]
mod daemon;

use daemon::DaemonFixture;

// Re-exports for WebSocket tests
use futures::{SinkExt, StreamExt};

async fn daemon() -> DaemonFixture {
    DaemonFixture::start("api-test").await
}

fn c() -> reqwest::Client {
    DaemonFixture::client(Duration::from_secs(10))
}

/// Authenticated client with Bearer token in default headers.
fn ca(d: &DaemonFixture) -> reqwest::Client {
    d.authed_client(Duration::from_secs(10))
}
fn fake_id() -> String {
    hex::encode(rand::random::<[u8; 32]>())
}
fn b64(s: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(s)
}

// ===========================================================================
// System (6)
// ===========================================================================

#[tokio::test]
#[ignore]
async fn daemon_api_health() {
    let d = daemon().await;
    // /health is exempt from auth — deliberately use unauthenticated client
    let r: Value = c()
        .get(d.url("/health"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r["ok"], true);
    assert!(r["status"].is_string());
}

#[tokio::test]
#[ignore]
async fn daemon_api_status() {
    let d = daemon().await;
    let r: Value = ca(&d)
        .get(d.url("/status"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r["ok"], true);
    assert!(r["agent_id"].as_str().unwrap().len() == 64);
}

#[tokio::test]
#[ignore]
async fn daemon_api_agent() {
    let d = daemon().await;
    let r: Value = ca(&d)
        .get(d.url("/agent"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r["ok"], true);
    assert!(r["agent_id"].is_string());
    assert!(r["machine_id"].is_string());
}

/// GET /onboard (#894): the install-and-join recipe must target THIS
/// daemon's agent id, carry a signed card link in the default (file)
/// delivery, omit it on `?card=lookup`, and refuse an unknown delivery.
#[tokio::test]
#[ignore]
async fn daemon_api_onboard_recipe() {
    let d = daemon().await;
    let agent: Value = ca(&d)
        .get(d.url("/agent"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let agent_id = agent["agent_id"].as_str().unwrap();

    let r: Value = ca(&d)
        .get(d.url("/onboard"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r["ok"], true);
    assert_eq!(r["inviter_agent_id"].as_str().unwrap(), agent_id);
    assert_eq!(r["card_delivery"], "file");
    let recipe = r["recipe"].as_str().unwrap();
    assert!(recipe.contains(&format!("x0x direct send {agent_id}")));
    assert!(recipe.contains("install.sh"));
    assert!(recipe.contains("--trust known"));
    assert!(!recipe.contains("--trust trusted"));
    // Default delivery keeps the ~20 KB link OUT of the recipe text and in
    // its own field for the caller to hand over. The recipe may still NAME
    // the link scheme (a placeholder in the reply-with-your-card step), so
    // the check is for the signed link itself, not the scheme prefix.
    let link = r["card_link"].as_str().unwrap();
    assert!(link.starts_with("x0x://agent/"));
    assert!(!recipe.contains(link));
    assert!(!r["steps"].as_array().unwrap().is_empty());
    let windows_install = r["windows_install"].as_str().unwrap();
    assert!(
        windows_install.contains("install.ps1.sha256"),
        "windows_install must reference .sha256"
    );
    assert!(
        windows_install.contains("Get-FileHash"),
        "windows_install must use Get-FileHash"
    );
    assert!(
        !windows_install.contains("raw.githubusercontent.com"),
        "windows_install must not use raw.githubusercontent.com"
    );
    assert!(
        !windows_install.contains("| iex"),
        "windows_install must not use pipe-to-iex"
    );

    let lookup: Value = ca(&d)
        .get(d.url("/onboard?card=lookup"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(lookup["ok"], true);
    assert!(lookup["card_link"].is_null());
    assert!(lookup["recipe"].as_str().unwrap().contains(&format!(
        "x0x contacts add {agent_id} --trust known --label inviter"
    )));

    let bad = ca(&d)
        .get(d.url("/onboard?card=bogus"))
        .send()
        .await
        .unwrap();
    assert_eq!(bad.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
#[ignore]
async fn daemon_api_agent_sign_roundtrip() {
    let d = daemon().await;

    // Sign an arbitrary payload under a mandatory external context.
    let payload = b"the bytes a downstream app would put into an audit record";
    let context = "audit.record.v1";
    let body = serde_json::json!({ "context": context, "payload_b64": b64(payload) });

    let r: Value = ca(&d)
        .post(d.url("/agent/sign"))
        .json(&body)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    assert_eq!(r["ok"], true);
    assert_eq!(r["algorithm"], "x0x.agent-sign.v2.ml-dsa-65");
    assert_eq!(r["context"], context, "response must echo the context");
    let agent_id_hex = r["agent_id"].as_str().expect("agent_id is a hex string");
    let public_key_b64 = r["public_key_b64"]
        .as_str()
        .expect("public_key_b64 is a base64 string");
    let signature_b64 = r["signature_b64"]
        .as_str()
        .expect("signature_b64 is a base64 string");

    // agent_id matches the agent's hex id.
    let agent_resp: Value = ca(&d)
        .get(d.url("/agent"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(agent_resp["agent_id"].as_str().unwrap(), agent_id_hex);

    // Signature verifies under the returned public key.
    let pk_bytes = base64::engine::general_purpose::STANDARD
        .decode(public_key_b64)
        .expect("public key decodes from base64");
    let sig_bytes = base64::engine::general_purpose::STANDARD
        .decode(signature_b64)
        .expect("signature decodes from base64");

    let public_key = ant_quic::MlDsaPublicKey::from_bytes(&pk_bytes)
        .expect("public_key_b64 parses as an ML-DSA-65 public key");
    let signature = ant_quic::crypto::raw_public_keys::pqc::MlDsaSignature::from_bytes(&sig_bytes)
        .expect("signature_b64 parses as an ML-DSA-65 signature");

    // The signature is over the external DST, NOT the raw payload.
    let canonical = x0x::api::agent_signing::assemble_buffer(context, payload);
    ant_quic::crypto::raw_public_keys::pqc::verify_with_ml_dsa(&public_key, &canonical, &signature)
        .expect("signature verifies over the domain-separated buffer");
    assert!(
        ant_quic::crypto::raw_public_keys::pqc::verify_with_ml_dsa(
            &public_key,
            payload,
            &signature
        )
        .is_err(),
        "signature must NOT verify over the raw payload"
    );
}

#[tokio::test]
#[ignore]
async fn daemon_api_agent_sign_context_roundtrip_and_mismatch_rejected() {
    let d = daemon().await;

    // Domain-separated signing (issue #133): the signature is over the
    // external DST assembled from `context`, so it verifies only when the
    // verifier supplies the SAME context — a signature issued for one
    // protocol context cannot be replayed as another.
    let payload = b"register envelope bytes";
    let context = "community.jams.pair.v1.register-pop";
    let r: Value = ca(&d)
        .post(d.url("/agent/sign"))
        .json(&serde_json::json!({ "context": context, "payload_b64": b64(payload) }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    assert_eq!(r["ok"], true);
    assert_eq!(r["context"], context, "response must echo the context");

    let pk_bytes = base64::engine::general_purpose::STANDARD
        .decode(r["public_key_b64"].as_str().unwrap())
        .unwrap();
    let sig_bytes = base64::engine::general_purpose::STANDARD
        .decode(r["signature_b64"].as_str().unwrap())
        .unwrap();
    let public_key = ant_quic::MlDsaPublicKey::from_bytes(&pk_bytes).unwrap();
    let signature =
        ant_quic::crypto::raw_public_keys::pqc::MlDsaSignature::from_bytes(&sig_bytes).unwrap();

    // Verifies over the DST built from the matching context.
    let canonical = x0x::api::agent_signing::assemble_buffer(context, payload);
    ant_quic::crypto::raw_public_keys::pqc::verify_with_ml_dsa(&public_key, &canonical, &signature)
        .expect("signature verifies over the context's DST");

    // Must NOT verify over the raw payload, nor over a DIFFERENT context's DST.
    assert!(ant_quic::crypto::raw_public_keys::pqc::verify_with_ml_dsa(
        &public_key,
        payload,
        &signature
    )
    .is_err());
    let other = x0x::api::agent_signing::assemble_buffer("a.different.context.v2", payload);
    assert!(ant_quic::crypto::raw_public_keys::pqc::verify_with_ml_dsa(
        &public_key,
        &other,
        &signature
    )
    .is_err());
}

#[tokio::test]
#[ignore]
async fn daemon_api_agent_sign_rejects_missing_context() {
    // `context` is required (issue #133): omitting it must never fall back to
    // raw-payload signing — it is rejected with a client error.
    let d = daemon().await;
    let r = ca(&d)
        .post(d.url("/agent/sign"))
        .json(&serde_json::json!({ "payload_b64": b64(b"x") }))
        .send()
        .await
        .unwrap();
    assert!(
        r.status().is_client_error(),
        "missing context must be rejected: {}",
        r.status()
    );
}

#[tokio::test]
#[ignore]
async fn daemon_api_agent_sign_rejects_invalid_context() {
    let d = daemon().await;
    let r = ca(&d)
        .post(d.url("/agent/sign"))
        .json(&serde_json::json!({ "context": "Has Space!", "payload_b64": b64(b"x") }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        r.status(),
        StatusCode::BAD_REQUEST,
        "context not matching [a-z0-9._-] must be 400"
    );
}

#[tokio::test]
#[ignore]
async fn daemon_api_agent_sign_rejects_internal_context_denylist() {
    // Defense in depth: even though the namespace tag guarantees
    // disjointness, a context naming an internal signing domain is denied.
    let d = daemon().await;
    let r = ca(&d)
        .post(d.url("/agent/sign"))
        .json(&serde_json::json!({ "context": "announcement", "payload_b64": b64(b"x") }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        r.status(),
        StatusCode::BAD_REQUEST,
        "internal context must be denied"
    );
}

#[tokio::test]
#[ignore]
async fn daemon_api_agent_sign_requires_authentication() {
    // Loopback + bearer-token only (issue #133): an unauthenticated request
    // never produces a signature.
    let d = daemon().await;
    let r = c()
        .post(d.url("/agent/sign"))
        .json(&serde_json::json!({ "context": "test.auth.v1", "payload_b64": b64(b"x") }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
#[ignore]
async fn daemon_api_agent_sign_rejects_empty_payload() {
    let d = daemon().await;
    let r = ca(&d)
        .post(d.url("/agent/sign"))
        .json(&serde_json::json!({ "context": "test.empty.v1", "payload_b64": "" }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
#[ignore]
async fn daemon_api_agent_sign_rejects_invalid_base64() {
    let d = daemon().await;
    let r = ca(&d)
        .post(d.url("/agent/sign"))
        .json(
            &serde_json::json!({ "context": "test.badb64.v1", "payload_b64": "@@@not-base64@@@" }),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
#[ignore]
async fn daemon_api_agent_sign_rejects_oversize_payload() {
    let d = daemon().await;
    // Just over the 64 KiB cap (issue #133 lowered it from 256 KiB).
    let oversize = vec![0u8; 64 * 1024 + 1];
    let r = ca(&d)
        .post(d.url("/agent/sign"))
        .json(&serde_json::json!({ "context": "test.oversize.v1", "payload_b64": b64(&oversize) }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::PAYLOAD_TOO_LARGE);
}

// ── POST /agent/verify (issue #106) ─────────────────────────────────────

/// Sign `payload` via POST /agent/sign and return (signature_b64, public_key_b64).
async fn sign_via_daemon(d: &DaemonFixture, payload: &[u8], context: &str) -> (String, String) {
    let body = serde_json::json!({ "context": context, "payload_b64": b64(payload) });
    let r: Value = ca(d)
        .post(d.url("/agent/sign"))
        .json(&body)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r["ok"], true, "sign must succeed before verify: {r}");
    (
        r["signature_b64"].as_str().unwrap().to_string(),
        r["public_key_b64"].as_str().unwrap().to_string(),
    )
}

#[tokio::test]
#[ignore]
async fn daemon_api_agent_verify_roundtrip() {
    let d = daemon().await;
    let payload = b"audit record bytes read back from storage";
    let (sig, pk) = sign_via_daemon(&d, payload, "test.ctx.v1").await;

    let resp = ca(&d)
        .post(d.url("/agent/verify"))
        .json(&serde_json::json!({
            "context": "test.ctx.v1",
            "payload_b64": b64(payload),
            "signature_b64": sig,
            "public_key_b64": pk,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let r: Value = resp.json().await.unwrap();
    assert_eq!(r["ok"], true);
    assert_eq!(r["valid"], true);
    assert_eq!(r["algorithm"], "x0x.agent-sign.v2.ml-dsa-65");
}

#[tokio::test]
#[ignore]
async fn daemon_api_agent_verify_independent_keypair() {
    // The primary third-party use case: the verifying daemon never authored
    // the signature and holds none of the key material — a record signed by
    // an arbitrary ML-DSA-65 keypair must verify from the supplied bytes alone.
    let d = daemon().await;
    let (public_key, secret_key) =
        ant_quic::crypto::raw_public_keys::pqc::generate_ml_dsa_keypair()
            .expect("keypair generation");
    let payload = b"record authored on a machine this daemon has never seen";
    let context = "third.party.record.v1";
    // Sign the EXTERNAL DST locally (the daemon would assemble the same
    // bytes for this context + payload), then verify via the endpoint.
    let canonical = x0x::api::agent_signing::assemble_buffer(context, payload);
    let signature =
        ant_quic::crypto::raw_public_keys::pqc::sign_with_ml_dsa(&secret_key, &canonical)
            .expect("local signing over the DST");

    let r: Value = ca(&d)
        .post(d.url("/agent/verify"))
        .json(&serde_json::json!({
            "context": context,
            "payload_b64": b64(payload),
            "signature_b64": b64(signature.as_bytes()),
            "public_key_b64": b64(public_key.as_bytes()),
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r["ok"], true);
    assert_eq!(
        r["valid"], true,
        "a signature from a caller-supplied keypair must verify"
    );
}

#[tokio::test]
#[ignore]
async fn daemon_api_agent_verify_tampered_payload_is_result_not_error() {
    let d = daemon().await;
    let (sig, pk) = sign_via_daemon(&d, b"the original payload", "test.ctx.v1").await;

    let resp = ca(&d)
        .post(d.url("/agent/verify"))
        .json(&serde_json::json!({
            "context": "test.ctx.v1",
            "payload_b64": b64(b"the tampered payload"),
            "signature_b64": sig,
            "public_key_b64": pk,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "a failed signature check is a result, not an error"
    );
    let r: Value = resp.json().await.unwrap();
    assert_eq!(r["ok"], true);
    assert_eq!(r["valid"], false);
}

#[tokio::test]
#[ignore]
async fn daemon_api_agent_verify_tampered_signature_is_result_not_error() {
    let d = daemon().await;
    let payload = b"payload whose signature gets corrupted in storage";
    let (sig, pk) = sign_via_daemon(&d, payload, "test.ctx.v1").await;

    // Flip one bit mid-signature: still 3309 bytes, so it passes the
    // malformed-input checks and must fail as `valid: false`, not 400.
    let mut sig_bytes = base64::engine::general_purpose::STANDARD
        .decode(&sig)
        .unwrap();
    sig_bytes[100] ^= 0x01;

    let resp = ca(&d)
        .post(d.url("/agent/verify"))
        .json(&serde_json::json!({
            "context": "test.ctx.v1",
            "payload_b64": b64(payload),
            "signature_b64": b64(&sig_bytes),
            "public_key_b64": pk,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let r: Value = resp.json().await.unwrap();
    assert_eq!(r["ok"], true);
    assert_eq!(r["valid"], false);
}

#[tokio::test]
#[ignore]
async fn daemon_api_agent_verify_context_mismatch_is_result_not_error() {
    let d = daemon().await;
    let payload = b"register envelope bytes";
    let context = "x0x.test.v1.verify";
    let (sig, pk) = sign_via_daemon(&d, payload, context).await;

    // With the matching context the signature verifies.
    let r: Value = ca(&d)
        .post(d.url("/agent/verify"))
        .json(&serde_json::json!({
            "context": context,
            "payload_b64": b64(payload),
            "signature_b64": sig.clone(),
            "public_key_b64": pk.clone(),
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r["valid"], true);

    // The same signature under a DIFFERENT context must not verify — the DST
    // binds the signature to its context, so a signature for one protocol
    // cannot be replayed as another.
    let r: Value = ca(&d)
        .post(d.url("/agent/verify"))
        .json(&serde_json::json!({
            "context": "a.different.context.v2",
            "payload_b64": b64(payload),
            "signature_b64": sig,
            "public_key_b64": pk,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r["ok"], true);
    assert_eq!(
        r["valid"], false,
        "a signature must NOT verify under a mismatched context"
    );
}

#[tokio::test]
#[ignore]
async fn daemon_api_agent_verify_accepts_explicit_algorithm() {
    let d = daemon().await;
    let payload = b"payload";
    let (sig, pk) = sign_via_daemon(&d, payload, "test.ctx.v1").await;

    let r: Value = ca(&d)
        .post(d.url("/agent/verify"))
        .json(&serde_json::json!({
            "context": "test.ctx.v1",
            "payload_b64": b64(payload),
            "signature_b64": sig,
            "public_key_b64": pk,
            "algorithm": "x0x.agent-sign.v2.ml-dsa-65",
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r["valid"], true);
}

/// Assert a rejection response: expected status, `ok: false`, and an error
/// string naming the gate that fired.
///
/// The substring assertion is load-bearing: every rejection test sends a
/// request that is fully valid except for the one field under test, so
/// without it a deleted guard could go unnoticed when a *different* check
/// downstream happens to return the same status.
async fn assert_rejection(resp: reqwest::Response, status: StatusCode, needle: &str) {
    assert_eq!(resp.status(), status);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["ok"], false);
    let err = body["error"].as_str().unwrap_or_default();
    assert!(
        err.contains(needle),
        "error must identify the failing gate: expected substring {needle:?}, got {err:?}"
    );
}

#[tokio::test]
#[ignore]
async fn daemon_api_agent_verify_rejects_unknown_algorithm() {
    let d = daemon().await;
    // Real signature and key: with the algorithm gate removed this request
    // would verify as 200 valid:true — the silent scheme migration the
    // explicit 400 exists to prevent.
    let payload = b"x";
    let (sig, pk) = sign_via_daemon(&d, payload, "test.ctx.v1").await;
    let r = ca(&d)
        .post(d.url("/agent/verify"))
        .json(&serde_json::json!({
            "context": "test.ctx.v1",
            "payload_b64": b64(payload),
            "signature_b64": sig,
            "public_key_b64": pk,
            "algorithm": "x0x.agent-sign.v2.something-else",
        }))
        .send()
        .await
        .unwrap();
    assert_rejection(r, StatusCode::BAD_REQUEST, "unsupported algorithm").await;
}

#[tokio::test]
#[ignore]
async fn daemon_api_agent_verify_rejects_null_algorithm() {
    let d = daemon().await;
    // JSON null is a *present* algorithm field, not an omitted one: an
    // `Option<String>` request field would fold it to None and silently
    // accept — this pins the explicit 400 instead.
    let payload = b"x";
    let (sig, pk) = sign_via_daemon(&d, payload, "test.ctx.v1").await;
    let r = ca(&d)
        .post(d.url("/agent/verify"))
        .json(&serde_json::json!({
            "context": "test.ctx.v1",
            "payload_b64": b64(payload),
            "signature_b64": sig,
            "public_key_b64": pk,
            "algorithm": null,
        }))
        .send()
        .await
        .unwrap();
    assert_rejection(r, StatusCode::BAD_REQUEST, "unsupported algorithm").await;
}

#[tokio::test]
#[ignore]
async fn daemon_api_agent_verify_requires_auth() {
    let d = daemon().await;
    // Bearer-token like every other endpoint — stateless or not, an
    // unauthenticated carve-out isn't worth the inconsistency (issue #106,
    // maintainer refinement 6).
    let r = c()
        .post(d.url("/agent/verify"))
        .json(&serde_json::json!({
            "context": "test.ctx.v1",
            "payload_b64": b64(b"x"),
            "signature_b64": b64(b"sig"),
            "public_key_b64": b64(b"pk"),
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
#[ignore]
async fn daemon_api_agent_verify_accepts_exact_boundary_sizes() {
    let d = daemon().await;
    // Exactly AT the caps must round-trip: the limits reject payloads *over*
    // 64 KiB and contexts *over* 64 chars, not at them.
    let payload = vec![0xA5u8; 64 * 1024];
    let context = "c".repeat(64);
    let (sig, pk) = sign_via_daemon(&d, &payload, &context).await;
    let r: Value = ca(&d)
        .post(d.url("/agent/verify"))
        .json(&serde_json::json!({
            "context": context,
            "payload_b64": b64(&payload),
            "signature_b64": sig,
            "public_key_b64": pk,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r["ok"], true);
    assert_eq!(r["valid"], true);
}

#[tokio::test]
#[ignore]
async fn daemon_api_agent_verify_wrong_key_is_result_not_error() {
    let d = daemon().await;
    // A well-formed 1952-byte key that simply isn't the signer's: that is
    // a verification *result* (valid:false), never malformed input.
    let payload = b"signed by the daemon, checked against a stranger's key";
    let (sig, _pk) = sign_via_daemon(&d, payload, "test.ctx.v1").await;
    let (other_pk, _sk) = ant_quic::crypto::raw_public_keys::pqc::generate_ml_dsa_keypair()
        .expect("keypair generation");
    let resp = ca(&d)
        .post(d.url("/agent/verify"))
        .json(&serde_json::json!({
            "context": "test.ctx.v1",
            "payload_b64": b64(payload),
            "signature_b64": sig,
            "public_key_b64": b64(other_pk.as_bytes()),
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let r: Value = resp.json().await.unwrap();
    assert_eq!(r["ok"], true);
    assert_eq!(r["valid"], false);
}

#[tokio::test]
#[ignore]
async fn daemon_api_agent_verify_rejects_invalid_base64_payload() {
    let d = daemon().await;
    let (sig, pk) = sign_via_daemon(&d, b"x", "test.ctx.v1").await;
    let r = ca(&d)
        .post(d.url("/agent/verify"))
        .json(&serde_json::json!({
            "context": "test.ctx.v1",
            "payload_b64": "@@@not-base64@@@",
            "signature_b64": sig,
            "public_key_b64": pk,
        }))
        .send()
        .await
        .unwrap();
    assert_rejection(r, StatusCode::BAD_REQUEST, "invalid base64 payload").await;
}

#[tokio::test]
#[ignore]
async fn daemon_api_agent_verify_rejects_invalid_base64_signature() {
    let d = daemon().await;
    let payload = b"x";
    let (_sig, pk) = sign_via_daemon(&d, payload, "test.ctx.v1").await;
    let r = ca(&d)
        .post(d.url("/agent/verify"))
        .json(&serde_json::json!({
            "context": "test.ctx.v1",
            "payload_b64": b64(payload),
            "signature_b64": "@@@not-base64@@@",
            "public_key_b64": pk,
        }))
        .send()
        .await
        .unwrap();
    assert_rejection(r, StatusCode::BAD_REQUEST, "invalid base64 signature").await;
}

#[tokio::test]
#[ignore]
async fn daemon_api_agent_verify_rejects_invalid_base64_public_key() {
    let d = daemon().await;
    let payload = b"x";
    let (sig, _pk) = sign_via_daemon(&d, payload, "test.ctx.v1").await;
    let r = ca(&d)
        .post(d.url("/agent/verify"))
        .json(&serde_json::json!({
            "context": "test.ctx.v1",
            "payload_b64": b64(payload),
            "signature_b64": sig,
            "public_key_b64": "@@@not-base64@@@",
        }))
        .send()
        .await
        .unwrap();
    assert_rejection(r, StatusCode::BAD_REQUEST, "invalid base64 public key").await;
}

#[tokio::test]
#[ignore]
async fn daemon_api_agent_verify_rejects_empty_payload() {
    let d = daemon().await;
    let (sig, pk) = sign_via_daemon(&d, b"x", "test.ctx.v1").await;
    let r = ca(&d)
        .post(d.url("/agent/verify"))
        .json(&serde_json::json!({
            "context": "test.ctx.v1",
            "payload_b64": "",
            "signature_b64": sig,
            "public_key_b64": pk,
        }))
        .send()
        .await
        .unwrap();
    assert_rejection(r, StatusCode::BAD_REQUEST, "payload must be non-empty").await;
}

#[tokio::test]
#[ignore]
async fn daemon_api_agent_verify_rejects_oversize_payload() {
    let d = daemon().await;
    let (sig, pk) = sign_via_daemon(&d, b"x", "test.ctx.v1").await;
    // Just over the 64 KiB cap — same limit as /agent/sign.
    let oversize = vec![0u8; 64 * 1024 + 1];
    let r = ca(&d)
        .post(d.url("/agent/verify"))
        .json(&serde_json::json!({
            "context": "test.ctx.v1",
            "payload_b64": b64(&oversize),
            "signature_b64": sig,
            "public_key_b64": pk,
        }))
        .send()
        .await
        .unwrap();
    assert_rejection(
        r,
        StatusCode::PAYLOAD_TOO_LARGE,
        "exceeds maximum verifiable size",
    )
    .await;
}

#[tokio::test]
#[ignore]
async fn daemon_api_agent_verify_rejects_wrong_public_key_length() {
    let d = daemon().await;
    let payload = b"x";
    let (sig, _pk) = sign_via_daemon(&d, payload, "test.ctx.v1").await;
    // A 32-byte value is a plausible wrong-key-type paste (e.g. an agent id
    // or an Ed25519 key) — it must be 400, never a confusing valid:false.
    let r = ca(&d)
        .post(d.url("/agent/verify"))
        .json(&serde_json::json!({
            "context": "test.ctx.v1",
            "payload_b64": b64(payload),
            "signature_b64": sig,
            "public_key_b64": b64(&[0u8; 32]),
        }))
        .send()
        .await
        .unwrap();
    assert_rejection(r, StatusCode::BAD_REQUEST, "public key must be exactly").await;
}

#[tokio::test]
#[ignore]
async fn daemon_api_agent_verify_rejects_wrong_signature_length() {
    let d = daemon().await;
    let payload = b"x";
    let (_sig, pk) = sign_via_daemon(&d, payload, "test.ctx.v1").await;
    // A truncated signature is malformed input, not a failed check.
    let r = ca(&d)
        .post(d.url("/agent/verify"))
        .json(&serde_json::json!({
            "context": "test.ctx.v1",
            "payload_b64": b64(payload),
            "signature_b64": b64(&[0u8; 100]),
            "public_key_b64": pk,
        }))
        .send()
        .await
        .unwrap();
    assert_rejection(r, StatusCode::BAD_REQUEST, "signature must be exactly").await;
}

#[tokio::test]
#[ignore]
async fn daemon_api_agent_verify_rejects_invalid_context() {
    // The same context validation as /agent/sign applies to verify: an
    // invalid context is 400, never a `valid: false`.
    let d = daemon().await;
    let payload = b"x";
    let (sig, pk) = sign_via_daemon(&d, payload, "test.ctx.v1").await;
    let r = ca(&d)
        .post(d.url("/agent/verify"))
        .json(&serde_json::json!({
            "context": "Has Space!",
            "payload_b64": b64(payload),
            "signature_b64": sig,
            "public_key_b64": pk,
        }))
        .send()
        .await
        .unwrap();
    assert_rejection(r, StatusCode::BAD_REQUEST, "context must match").await;
}

#[tokio::test]
#[ignore]
async fn daemon_api_agent_verify_rejects_internal_context() {
    // A denylisted (internal) context is rejected on verify too.
    let d = daemon().await;
    let payload = b"x";
    let (sig, pk) = sign_via_daemon(&d, payload, "test.ctx.v1").await;
    let r = ca(&d)
        .post(d.url("/agent/verify"))
        .json(&serde_json::json!({
            "context": "announcement",
            "payload_b64": b64(payload),
            "signature_b64": sig,
            "public_key_b64": pk,
        }))
        .send()
        .await
        .unwrap();
    assert_rejection(r, StatusCode::BAD_REQUEST, "internal x0x signing domain").await;
}

#[tokio::test]
#[ignore]
async fn daemon_api_peers() {
    let d = daemon().await;
    let r = ca(&d).get(d.url("/peers")).send().await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
}

#[tokio::test]
#[ignore]
async fn daemon_api_network_status() {
    let d = daemon().await;
    let r = ca(&d).get(d.url("/network/status")).send().await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
}

#[tokio::test]
#[ignore]
async fn daemon_api_announce() {
    let d = daemon().await;
    let r = ca(&d)
        .post(d.url("/announce"))
        .json(&serde_json::json!({"include_user_identity": false, "human_consent": false}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
}

#[tokio::test]
#[ignore]
async fn daemon_api_shutdown_with_sse_client() {
    let mut d = DaemonFixture::start("shutdown-test").await;

    let sse_client = reqwest::Client::new();
    let session = d.session_token().await;
    let sse_response = sse_client
        .get(format!("{}?token={session}", d.url("/events")))
        .send()
        .await
        .unwrap();
    assert_eq!(sse_response.status(), StatusCode::OK);

    let shutdown_response = reqwest::Client::new()
        .post(d.url("/shutdown"))
        .header("Authorization", d.auth_header())
        .send()
        .await
        .unwrap();
    assert_eq!(shutdown_response.status(), StatusCode::OK);

    // GHA runners are noticeably slower than local — a 5 s deadline flaked
    // intermittently. Bumped to 30 s; observed local shutdown is <1 s.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        if let Some(status) = d.try_wait().unwrap() {
            assert!(status.success(), "daemon exited with {status}");
            break;
        }
        if tokio::time::Instant::now() > deadline {
            panic!("daemon did not exit with an active SSE client");
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    drop(sse_response);
    let port_file = d.port_file();
    assert!(
        !port_file.exists(),
        "port file should be removed on shutdown"
    );
}

// ===========================================================================
// Gossip (4)
// ===========================================================================

#[tokio::test]
#[ignore]
async fn daemon_api_subscribe_publish() {
    let d = daemon().await;
    let topic = format!("test-{}", rand::random::<u32>());
    let r: Value = ca(&d)
        .post(d.url("/subscribe"))
        .json(&serde_json::json!({"topic": topic}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r["ok"], true);
    assert!(r["subscription_id"].is_string());

    let r: Value = ca(&d)
        .post(d.url("/publish"))
        .json(&serde_json::json!({"topic": topic, "payload": b64(b"hello")}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r["ok"], true);
}

#[tokio::test]
#[ignore]
async fn daemon_api_unsubscribe() {
    let d = daemon().await;
    let r: Value = ca(&d)
        .post(d.url("/subscribe"))
        .json(&serde_json::json!({"topic": "unsub-test"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let sid = r["subscription_id"].as_str().unwrap();
    let r = ca(&d)
        .delete(d.url(&format!("/subscribe/{sid}")))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
}

#[tokio::test]
#[ignore]
async fn daemon_api_events_sse() {
    let d = daemon().await;
    let r = ca(&d).get(d.url("/events")).send().await.unwrap();
    assert!(r
        .headers()
        .get("content-type")
        .unwrap()
        .to_str()
        .unwrap()
        .contains("text/event-stream"));
}

#[tokio::test]
#[ignore]
async fn daemon_api_publish_bad_base64() {
    let d = daemon().await;
    let r = ca(&d)
        .post(d.url("/publish"))
        .json(&serde_json::json!({"topic": "t", "payload": "!!!"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
}

// ===========================================================================
// Direct Messaging (4)
// ===========================================================================

#[tokio::test]
#[ignore]
async fn daemon_api_direct_send_not_found() -> Result<()> {
    let d = daemon().await;
    let r = ca(&d)
        .post(d.url("/direct/send"))
        // Opt out of default 24 h queueing so this integration test checks
        // the synchronous 404 recipient_key_unavailable contract.
        .json(&serde_json::json!({"agent_id": fake_id(), "payload": b64(b"hi"), "queue_on_ack_timeout_ms": 0}))
        .send()
        .await?;
    let status = r.status();
    let body: Value = r.json().await?;
    ensure!(
        status == StatusCode::NOT_FOUND,
        "unknown direct-send recipient returned {status}: {body:?}"
    );
    ensure!(
        body["ok"].as_bool() == Some(false),
        "unexpected direct-send error body: {body:?}"
    );
    ensure!(
        body["error"].as_str() == Some("recipient_key_unavailable"),
        "unexpected direct-send error body: {body:?}"
    );
    Ok(())
}

#[tokio::test]
#[ignore]
async fn daemon_api_direct_connections() {
    let d = daemon().await;
    let r: Value = ca(&d)
        .get(d.url("/direct/connections"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r["ok"], true);
    assert!(r["connections"].is_array());
}

/// #1109: the receipt query answers `unknown` for a logical id this daemon
/// never sent under, and refuses a malformed one.
#[tokio::test]
#[ignore]
async fn daemon_api_direct_receipt_unknown_and_invalid() {
    let d = daemon().await;
    let peer = "ab".repeat(32);
    let r: Value = ca(&d)
        .get(d.url(&format!("/direct/receipts/never-sent?agent_id={peer}")))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r["ok"], true, "body: {r}");
    assert_eq!(r["status"], "unknown", "body: {r}");
    assert_eq!(r["logical_id"], "never-sent", "body: {r}");
    let bad = ca(&d)
        .get(d.url(&format!("/direct/receipts/Never%20Sent?agent_id={peer}")))
        .send()
        .await
        .unwrap();
    assert_eq!(bad.status(), reqwest::StatusCode::BAD_REQUEST);
    let body: Value = bad.json().await.unwrap();
    assert_eq!(body["error"], "invalid_logical_id", "body: {body}");
}

#[tokio::test]
#[ignore]
async fn daemon_api_direct_events_sse() {
    let d = daemon().await;
    let r = ca(&d).get(d.url("/direct/events")).send().await.unwrap();
    assert!(r
        .headers()
        .get("content-type")
        .unwrap()
        .to_str()
        .unwrap()
        .contains("text/event-stream"));
}

#[tokio::test]
#[ignore]
async fn daemon_api_direct_send_blocked() {
    let d = daemon().await;
    let agent = fake_id();
    // Add as blocked
    ca(&d)
        .post(d.url("/contacts"))
        .json(&serde_json::json!({"agent_id": agent, "trust_level": "blocked"}))
        .send()
        .await
        .unwrap();
    let r = ca(&d)
        .post(d.url("/direct/send"))
        .json(&serde_json::json!({"agent_id": agent, "payload": b64(b"hi")}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    // Cleanup
    ca(&d)
        .delete(d.url(&format!("/contacts/{agent}")))
        .send()
        .await
        .unwrap();
}

// ===========================================================================
// Discovery (5)
// ===========================================================================

#[tokio::test]
#[ignore]
async fn daemon_api_discovered_agents() {
    let d = daemon().await;
    let r: Value = ca(&d)
        .get(d.url("/agents/discovered"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r["ok"], true);
    assert!(r["agents"].is_array());
}

#[tokio::test]
#[ignore]
async fn daemon_api_discovered_unfiltered() {
    let d = daemon().await;
    let r: Value = ca(&d)
        .get(d.url("/agents/discovered?unfiltered=true"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r["ok"], true);
}

#[tokio::test]
#[ignore]
async fn daemon_api_find_agent_unknown() {
    let d = daemon().await;
    // find_agent does 3-stage search (cache→shard→rendezvous) — needs longer timeout
    let long_client = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .default_headers({
            let mut headers = reqwest::header::HeaderMap::new();
            headers.insert(
                reqwest::header::AUTHORIZATION,
                reqwest::header::HeaderValue::from_str(&d.auth_header()).unwrap(),
            );
            headers
        })
        .build()
        .unwrap();
    let r: Value = long_client
        .post(d.url(&format!("/agents/find/{}", fake_id())))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r["ok"], true);
    assert_eq!(r["found"], false);
}

#[tokio::test]
#[ignore]
async fn daemon_api_reachability_unknown() {
    let d = daemon().await;
    let r = ca(&d)
        .get(d.url(&format!("/agents/reachability/{}", fake_id())))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
#[ignore]
async fn daemon_api_agents_by_user() {
    let d = daemon().await;
    let r = ca(&d)
        .get(d.url(&format!("/users/{}/agents", fake_id())))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
}

// ===========================================================================
// Contacts & Trust (10)
// ===========================================================================

#[tokio::test]
#[ignore]
async fn daemon_api_add_contact() {
    let d = daemon().await;
    let agent = fake_id();
    let r: Value = ca(&d)
        .post(d.url("/contacts"))
        .json(&serde_json::json!({"agent_id": agent, "trust_level": "known", "label": "test"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r["ok"], true);
    ca(&d)
        .delete(d.url(&format!("/contacts/{agent}")))
        .send()
        .await
        .unwrap();
}

/// Regression test for issue #19: POST /contacts with `alias` (the field
/// name a beta tester guessed) is rejected with a 400 instead of silently
/// dropping the unknown key. `deny_unknown_fields` on `AddContactRequest`
/// makes serde surface the right field name in its error.
#[tokio::test]
#[ignore]
async fn daemon_api_add_contact_rejects_unknown_field_alias() {
    let d = daemon().await;
    let agent = fake_id();
    let r = ca(&d)
        .post(d.url("/contacts"))
        .json(&serde_json::json!({
            "agent_id": agent,
            "alias": "should-be-label",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY);
}

/// Regression test for issue #19: POST /agent/card/import with an unknown
/// trust_level no longer silently coerces to "known". The daemon now
/// returns the same FromStr error as POST /contacts.
#[tokio::test]
#[ignore]
async fn daemon_api_import_card_invalid_trust_level_rejected() -> Result<()> {
    let d = daemon().await;
    let client = ca(&d);
    let card: Value = client
        .get(d.url("/agent/card"))
        .send()
        .await?
        .json()
        .await?;
    let card_link = card["link"]
        .as_str()
        .context("agent card response missing link")?;
    let card_agent_id = card["card"]["agent_id"]
        .as_str()
        .context("agent card response missing card.agent_id")?;

    let r = client
        .post(d.url("/agent/card/import"))
        .json(&serde_json::json!({
            "card": card_link,
            "trust_level": "completely-bogus",
        }))
        .send()
        .await?;
    ensure!(
        r.status() == StatusCode::BAD_REQUEST,
        "expected BAD_REQUEST, got {}",
        r.status()
    );
    let body: Value = r.json().await?;
    ensure!(
        body["ok"].as_bool() == Some(false),
        "unexpected import response: {body:?}"
    );
    let error = body["error"]
        .as_str()
        .context("import response missing error")?;
    ensure!(
        error.contains("invalid trust level: completely-bogus"),
        "unexpected error: {error}"
    );

    // The rejected import must leave the trust surface UNTOUCHED — the card's
    // agent must be ABSENT from `/contacts`. This is the strong invariant
    // issue #142 originally wanted; it was temporarily relaxed to a
    // provenance-based check in #143 because the daemon's background
    // announcement-processing loop registered any OBSERVED agent — including
    // itself on rebroadcast — at `TrustLevel::Unknown`, which raced this
    // assertion. #145 closed that root cause: the announce loop now
    // self-skips (see `refresh_announced_contact` in lib.rs), so the
    // daemon's own agent (`card_agent_id`, served from `/agent/card`) is
    // never registered as a contact. The strong absence assertion is
    // therefore valid again and is the correct invariant to pin.
    let contacts: Value = client.get(d.url("/contacts")).send().await?.json().await?;
    let contact_entries = contacts["contacts"]
        .as_array()
        .context("contacts response missing contacts array")?;
    let matching: Vec<&Value> = contact_entries
        .iter()
        .filter(|contact| contact["agent_id"].as_str() == Some(card_agent_id))
        .collect();
    ensure!(
        matching.is_empty(),
        "rejected import must leave no contact side-effect for the card agent \
         (announce-loop self-skip via #145 should prevent the daemon's own agent \
         from being registered): {contacts:?}"
    );
    Ok(())
}

#[tokio::test]
#[ignore]
async fn daemon_api_list_contacts() {
    let d = daemon().await;
    let r = ca(&d).get(d.url("/contacts")).send().await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
}

#[tokio::test]
#[ignore]
async fn daemon_api_quick_trust() {
    let d = daemon().await;
    let agent = fake_id();
    ca(&d)
        .post(d.url("/contacts"))
        .json(&serde_json::json!({"agent_id": agent, "trust_level": "unknown"}))
        .send()
        .await
        .unwrap();
    let r: Value = ca(&d)
        .post(d.url("/contacts/trust"))
        .json(&serde_json::json!({"agent_id": agent, "level": "trusted"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r["ok"], true);
    ca(&d)
        .delete(d.url(&format!("/contacts/{agent}")))
        .send()
        .await
        .unwrap();
}

#[tokio::test]
#[ignore]
async fn daemon_api_update_contact() {
    let d = daemon().await;
    let agent = fake_id();
    ca(&d)
        .post(d.url("/contacts"))
        .json(&serde_json::json!({"agent_id": agent, "trust_level": "unknown"}))
        .send()
        .await
        .unwrap();
    let r: Value = ca(&d)
        .patch(d.url(&format!("/contacts/{agent}")))
        .json(&serde_json::json!({"trust_level": "trusted", "identity_type": "pinned"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r["ok"], true);
    ca(&d)
        .delete(d.url(&format!("/contacts/{agent}")))
        .send()
        .await
        .unwrap();
}

#[tokio::test]
#[ignore]
async fn daemon_api_delete_contact() {
    let d = daemon().await;
    let agent = fake_id();
    ca(&d)
        .post(d.url("/contacts"))
        .json(&serde_json::json!({"agent_id": agent, "trust_level": "known"}))
        .send()
        .await
        .unwrap();
    let r = ca(&d)
        .delete(d.url(&format!("/contacts/{agent}")))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
}

#[tokio::test]
#[ignore]
async fn daemon_api_revoke_contact() {
    let d = daemon().await;
    let agent = fake_id();
    ca(&d)
        .post(d.url("/contacts"))
        .json(&serde_json::json!({"agent_id": agent, "trust_level": "known"}))
        .send()
        .await
        .unwrap();
    let r: Value = ca(&d)
        .post(d.url(&format!("/contacts/{agent}/revoke")))
        .json(&serde_json::json!({"reason": "compromised"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r["ok"], true);
}

#[tokio::test]
#[ignore]
async fn daemon_api_list_revocations() {
    let d = daemon().await;
    let r: Value = ca(&d)
        .get(d.url(&format!("/contacts/{}/revocations", fake_id())))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r["ok"], true);
    assert!(r["revocations"].is_array());
}

#[tokio::test]
#[ignore]
async fn daemon_api_add_machine() {
    let d = daemon().await;
    let agent = fake_id();
    ca(&d)
        .post(d.url("/contacts"))
        .json(&serde_json::json!({"agent_id": agent, "trust_level": "known"}))
        .send()
        .await
        .unwrap();
    let r = ca(&d)
        .post(d.url(&format!("/contacts/{agent}/machines")))
        .json(&serde_json::json!({"machine_id": fake_id()}))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "add_machine: {}", r.status());
    ca(&d)
        .delete(d.url(&format!("/contacts/{agent}")))
        .send()
        .await
        .unwrap();
}

#[tokio::test]
#[ignore]
async fn daemon_api_pin_unpin_machine() {
    let d = daemon().await;
    let agent = fake_id();
    let machine = fake_id();
    ca(&d)
        .post(d.url("/contacts"))
        .json(&serde_json::json!({"agent_id": agent, "trust_level": "known"}))
        .send()
        .await
        .unwrap();
    ca(&d)
        .post(d.url(&format!("/contacts/{agent}/machines")))
        .json(&serde_json::json!({"machine_id": machine}))
        .send()
        .await
        .unwrap();
    let r: Value = ca(&d)
        .post(d.url(&format!("/contacts/{agent}/machines/{machine}/pin")))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r["ok"], true);
    let r: Value = ca(&d)
        .delete(d.url(&format!("/contacts/{agent}/machines/{machine}/pin")))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r["ok"], true);
    ca(&d)
        .delete(d.url(&format!("/contacts/{agent}")))
        .send()
        .await
        .unwrap();
}

#[tokio::test]
#[ignore]
async fn daemon_api_evaluate_trust() {
    let d = daemon().await;
    let r: Value = ca(&d)
        .post(d.url("/trust/evaluate"))
        .json(&serde_json::json!({"agent_id": fake_id(), "machine_id": fake_id()}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r["ok"], true);
    assert!(r["decision"].is_string());
}

// ===========================================================================
// MLS Groups (8)
// ===========================================================================

#[tokio::test]
#[ignore]
async fn daemon_api_create_group() {
    let d = daemon().await;
    let r: Value = ca(&d)
        .post(d.url("/mls/groups"))
        .json(&serde_json::json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r["ok"], true);
    assert!(r["group_id"].is_string());
}

#[tokio::test]
#[ignore]
async fn daemon_api_list_groups() {
    let d = daemon().await;
    ca(&d)
        .post(d.url("/mls/groups"))
        .json(&serde_json::json!({}))
        .send()
        .await
        .unwrap();
    let r: Value = ca(&d)
        .get(d.url("/mls/groups"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r["ok"], true);
    assert!(r["groups"].is_array());
}

#[tokio::test]
#[ignore]
async fn daemon_api_get_group() {
    let d = daemon().await;
    let cr: Value = ca(&d)
        .post(d.url("/mls/groups"))
        .json(&serde_json::json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let gid = cr["group_id"].as_str().unwrap();
    let r: Value = ca(&d)
        .get(d.url(&format!("/mls/groups/{gid}")))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r["ok"], true);
    assert!(r["members"].is_array());
}

#[tokio::test]
#[ignore]
async fn daemon_api_add_member() {
    let d = daemon().await;
    let cr: Value = ca(&d)
        .post(d.url("/mls/groups"))
        .json(&serde_json::json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let gid = cr["group_id"].as_str().unwrap();
    let r: Value = ca(&d)
        .post(d.url(&format!("/mls/groups/{gid}/members")))
        .json(&serde_json::json!({"agent_id": fake_id()}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    // MLS add_member may fail if commit cannot be applied (expected for synthetic IDs)
    assert!(r["ok"].is_boolean(), "add_member response: {:?}", r);
}

#[tokio::test]
#[ignore]
async fn daemon_api_remove_member() {
    let d = daemon().await;
    let cr: Value = ca(&d)
        .post(d.url("/mls/groups"))
        .json(&serde_json::json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let gid = cr["group_id"].as_str().unwrap();
    let member = fake_id();
    ca(&d)
        .post(d.url(&format!("/mls/groups/{gid}/members")))
        .json(&serde_json::json!({"agent_id": member}))
        .send()
        .await
        .unwrap();
    let r: Value = ca(&d)
        .delete(d.url(&format!("/mls/groups/{gid}/members/{member}")))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    // MLS remove_member may fail similarly
    assert!(r["ok"].is_boolean(), "remove_member response: {:?}", r);
}

async fn assert_legacy_mls_retired(resp: reqwest::Response) {
    assert_eq!(resp.status(), reqwest::StatusCode::GONE);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["ok"], false);
    assert_eq!(body["error"], "legacy_mls_stub_retired");
}

#[tokio::test]
#[ignore]
async fn daemon_api_encrypt_decrypt() {
    let d = daemon().await;
    let cr: Value = ca(&d)
        .post(d.url("/mls/groups"))
        .json(&serde_json::json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let gid = cr["group_id"].as_str().unwrap();
    for (route, body) in [
        ("encrypt", serde_json::json!({"payload": b64(b"secret")})),
        (
            "decrypt",
            serde_json::json!({"ciphertext": b64(b"secret"), "epoch": 0}),
        ),
    ] {
        let resp = ca(&d)
            .post(d.url(&format!("/mls/groups/{gid}/{route}")))
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_legacy_mls_retired(resp).await;
    }
}

#[tokio::test]
#[ignore]
async fn daemon_api_mls_welcome() {
    let d = daemon().await;
    let cr: Value = ca(&d)
        .post(d.url("/mls/groups"))
        .json(&serde_json::json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let gid = cr["group_id"].as_str().unwrap();
    let invitee = fake_id();
    ca(&d)
        .post(d.url(&format!("/mls/groups/{gid}/members")))
        .json(&serde_json::json!({"agent_id": invitee}))
        .send()
        .await
        .unwrap();
    let resp = ca(&d)
        .post(d.url(&format!("/mls/groups/{gid}/welcome")))
        .json(&serde_json::json!({"agent_id": invitee}))
        .send()
        .await
        .unwrap();
    assert_legacy_mls_retired(resp).await;
}

#[tokio::test]
#[ignore]
async fn daemon_api_group_not_found() {
    let d = daemon().await;
    let r = ca(&d)
        .get(d.url("/mls/groups/nonexistent"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
}

// ===========================================================================
// Task Lists (5)
// ===========================================================================

async fn create_task_list_item(d: &DaemonFixture, title: &str) -> Result<(String, String)> {
    let client = ca(d);
    let topic = format!("task-lifecycle-{}", rand::random::<u32>());

    let create = client
        .post(d.url("/task-lists"))
        .json(&serde_json::json!({"name": "task lifecycle", "topic": topic}))
        .send()
        .await?;
    ensure!(
        create.status() == StatusCode::CREATED,
        "create task list status: {}",
        create.status()
    );

    let create_body: Value = create.json().await?;
    ensure!(
        create_body["ok"].as_bool() == Some(true),
        "create task list response: {create_body:?}"
    );
    let list_id = create_body["id"]
        .as_str()
        .with_context(|| format!("create task list response missing id: {create_body:?}"))?
        .to_string();
    ensure!(!list_id.is_empty(), "create task list id was empty");

    let add = client
        .post(d.url(&format!("/task-lists/{list_id}/tasks")))
        .json(&serde_json::json!({"title": title}))
        .send()
        .await?;
    ensure!(
        add.status() == StatusCode::CREATED,
        "add task status: {}",
        add.status()
    );

    let add_body: Value = add.json().await?;
    ensure!(
        add_body["ok"].as_bool() == Some(true),
        "add task response: {add_body:?}"
    );
    let task_id = add_body["task_id"]
        .as_str()
        .with_context(|| format!("add task response missing task_id: {add_body:?}"))?
        .to_string();
    ensure!(
        task_id.len() == 64,
        "add task response missing 64-char task_id: {add_body:?}"
    );

    Ok((list_id, task_id))
}

async fn list_task_list_items(d: &DaemonFixture, list_id: &str) -> Result<Value> {
    let response = ca(d)
        .get(d.url(&format!("/task-lists/{list_id}/tasks")))
        .send()
        .await?;
    ensure!(
        response.status() == StatusCode::OK,
        "list tasks status: {}",
        response.status()
    );

    let body: Value = response.json().await?;
    ensure!(
        body["ok"].as_bool() == Some(true),
        "list tasks response: {body:?}"
    );
    ensure!(body["tasks"].is_array(), "tasks response: {body:?}");
    Ok(body)
}

async fn update_task_item(
    d: &DaemonFixture,
    list_id: &str,
    task_id: &str,
    action: &str,
) -> Result<()> {
    let response = ca(d)
        .patch(d.url(&format!("/task-lists/{list_id}/tasks/{task_id}")))
        .json(&serde_json::json!({"action": action}))
        .send()
        .await?;
    ensure!(
        response.status() == StatusCode::OK,
        "update task status: {}",
        response.status()
    );

    let body: Value = response.json().await?;
    ensure!(
        body["ok"].as_bool() == Some(true),
        "update task response: {body:?}"
    );
    Ok(())
}

fn task_state<'a>(body: &'a Value, task_id: &str) -> Option<&'a str> {
    body["tasks"]
        .as_array()
        .and_then(|tasks| {
            tasks
                .iter()
                .find(|task| task["id"].as_str() == Some(task_id))
        })
        .and_then(|task| task["state"].as_str())
}

#[tokio::test]
#[ignore]
async fn daemon_api_create_task_list() -> Result<()> {
    let d = daemon().await;
    let r = ca(&d)
        .post(d.url("/task-lists"))
        .json(&serde_json::json!({
            "name": "test",
            "topic": format!("test-tasks-{}", rand::random::<u32>()),
        }))
        .send()
        .await?;
    ensure!(
        r.status() == StatusCode::CREATED,
        "create task list status: {}",
        r.status()
    );

    let r: Value = r.json().await?;
    ensure!(
        r["ok"].as_bool() == Some(true),
        "create task list response: {r:?}"
    );
    ensure!(r["id"].is_string(), "create task list response: {r:?}");
    Ok(())
}

#[tokio::test]
#[ignore]
async fn daemon_api_add_task() -> Result<()> {
    let d = daemon().await;
    create_task_list_item(&d, "Test task").await?;
    Ok(())
}

#[tokio::test]
#[ignore]
async fn daemon_api_list_tasks() -> Result<()> {
    let d = daemon().await;
    let (list_id, task_id) = create_task_list_item(&d, "List me").await?;

    let r = ca(&d).get(d.url("/task-lists")).send().await?;
    ensure!(
        r.status() == StatusCode::OK,
        "list task lists status: {}",
        r.status()
    );

    let listed = list_task_list_items(&d, &list_id).await?;
    ensure!(
        task_state(&listed, &task_id) == Some("empty"),
        "listed task response: {listed:?}"
    );
    Ok(())
}

#[tokio::test]
#[ignore]
async fn daemon_api_claim_task() -> Result<()> {
    let d = daemon().await;
    let (list_id, task_id) = create_task_list_item(&d, "Claim me").await?;

    update_task_item(&d, &list_id, &task_id, "claim").await?;

    let listed = list_task_list_items(&d, &list_id).await?;
    ensure!(
        task_state(&listed, &task_id).is_some_and(|state| state.starts_with("claimed:")),
        "claimed task response: {listed:?}"
    );
    Ok(())
}

#[tokio::test]
#[ignore]
async fn daemon_api_complete_task() -> Result<()> {
    let d = daemon().await;
    let (list_id, task_id) = create_task_list_item(&d, "Complete me").await?;

    update_task_item(&d, &list_id, &task_id, "claim").await?;
    update_task_item(&d, &list_id, &task_id, "complete").await?;

    let listed = list_task_list_items(&d, &list_id).await?;
    ensure!(
        task_state(&listed, &task_id).is_some_and(|state| state.starts_with("done:")),
        "completed task response: {listed:?}"
    );
    Ok(())
}

/// PATCH a task with an arbitrary body, returning (status, body) for
/// assertions on both success and conflict responses.
async fn patch_task_raw(
    d: &DaemonFixture,
    list_id: &str,
    task_id: &str,
    body: Value,
) -> Result<(StatusCode, Value)> {
    let response = ca(d)
        .patch(d.url(&format!("/task-lists/{list_id}/tasks/{task_id}")))
        .json(&body)
        .send()
        .await?;
    let status = response.status();
    let body: Value = response.json().await?;
    Ok((status, body))
}

fn task_entry<'a>(body: &'a Value, task_id: &str) -> Option<&'a Value> {
    body["tasks"].as_array().and_then(|tasks| {
        tasks
            .iter()
            .find(|task| task["id"].as_str() == Some(task_id))
    })
}

// WHY: claiming used to return bare {"ok":true} with the task's assignee
// null forever — ownership was only recoverable by parsing the Display
// string "claimed:<hex>", and success gave no version or consistency
// signal. This test pins the structured contract.
#[tokio::test]
#[ignore]
async fn daemon_api_claim_returns_version_and_structured_fields() -> Result<()> {
    let d = daemon().await;
    let (list_id, task_id) = create_task_list_item(&d, "Structured claim").await?;

    // Claim: response must carry the new list version and the explicit
    // local-commit marker (success = local commit + publish, NOT replication).
    let (status, body) = patch_task_raw(
        &d,
        &list_id,
        &task_id,
        serde_json::json!({"action":"claim"}),
    )
    .await?;
    ensure!(status == StatusCode::OK, "claim status: {status}");
    ensure!(body["ok"] == true, "claim response: {body:?}");
    ensure!(body["version"].is_u64(), "claim missing version: {body:?}");
    ensure!(
        body["committed"] == "local",
        "claim missing committed marker: {body:?}"
    );
    // Advisory contract: claim is local + non-exclusive. The resolution
    // block reports the local OR-Set snapshot; the caller is the sole
    // candidate so locally_winning is true, yet exclusivity is disclaimed.
    ensure!(
        body["exclusive"] == false,
        "claim must not claim exclusivity: {body:?}"
    );
    ensure!(
        body["execution"]["authorization"] == "advisory",
        "claim authorization is advisory: {body:?}"
    );
    ensure!(
        body["resolution"]["locally_winning"] == true
            && body["resolution"]["pending_convergence"] == true,
        "claim resolution is local/provisional: {body:?}"
    );
    ensure!(
        body["resolution"]["current_winner"]["agent_id"].is_string(),
        "claim reports the current deterministic winner: {body:?}"
    );

    // GET: structured ownership fields must be populated, legacy state kept.
    let listed = list_task_list_items(&d, &list_id).await?;
    ensure!(
        listed["version"].is_u64(),
        "list missing version: {listed:?}"
    );
    let entry = task_entry(&listed, &task_id).context("task present in listing")?;
    let claimed_by = entry["claimed_by"]
        .as_str()
        .context("claimed_by non-null")?;
    ensure!(
        claimed_by.len() == 64,
        "claimed_by is hex AgentId: {entry:?}"
    );
    ensure!(
        entry["claimed_at"]
            .as_u64()
            .is_some_and(|t| t > 1_000_000_000_000),
        "claimed_at is Unix ms: {entry:?}"
    );
    ensure!(
        entry["assignee"].as_str() == Some(claimed_by),
        "assignee register populated by claim: {entry:?}"
    );
    ensure!(
        entry["state"]
            .as_str()
            .is_some_and(|s| s.starts_with("claimed:")),
        "legacy state string unchanged: {entry:?}"
    );
    ensure!(
        entry["completed_by"].is_null() && entry["completed_at"].is_null(),
        "completion fields null before done: {entry:?}"
    );

    // Complete: completion fields become non-null, claim record survives.
    let (status, body) = patch_task_raw(
        &d,
        &list_id,
        &task_id,
        serde_json::json!({"action":"complete"}),
    )
    .await?;
    ensure!(status == StatusCode::OK, "complete status: {status}");
    ensure!(
        body["version"].is_u64() && body["committed"] == "local",
        "complete response: {body:?}"
    );
    let listed = list_task_list_items(&d, &list_id).await?;
    let entry = task_entry(&listed, &task_id).context("task present after done")?;
    ensure!(
        entry["completed_by"]
            .as_str()
            .is_some_and(|s| s.len() == 64),
        "completed_by non-null after done: {entry:?}"
    );
    ensure!(
        entry["completed_at"]
            .as_u64()
            .is_some_and(|t| t > 1_000_000_000_000),
        "completed_at is Unix ms: {entry:?}"
    );
    ensure!(
        entry["claimed_by"].as_str() == Some(claimed_by),
        "claim record survives completion: {entry:?}"
    );
    Ok(())
}

// WHY: `fence_token` is a LOCAL, restart-safe fencing precondition, not a
// distributed CAS. It is an OPAQUE `{epoch,revision}` token ("epoch:revision"
// on the wire): the epoch changes on daemon restart, so a token captured
// before a restart can never ABA-match a post-restart token even if the
// revision counter reaches the same value. A stale revision OR a stale epoch
// ⇒ 409 with no mutation. It still cannot stop two replicas at the same token
// from both committing — cross-replica exclusion is intentionally not provided
// (claims are advisory CRDT candidates).
#[tokio::test]
#[ignore]
async fn daemon_api_claim_fence_token() -> Result<()> {
    let d = daemon().await;
    let (list_id, task_id) = create_task_list_item(&d, "fence claim").await?;

    let listed = list_task_list_items(&d, &list_id).await?;
    let version = listed["version"].as_u64().context("list version present")?;
    let fence = listed["fence_token"]
        .as_str()
        .context("GET must return an opaque fence_token")?;

    // Build a stale fence token: same epoch, bumped revision (local snapshot
    // moved). The token is opaque to clients; we fabricate a stale one to
    // exercise the guard.
    let (epoch, rev) = fence.split_once(':').context("fence token shape")?;
    let stale_fence = format!("{}:{}", epoch, rev.parse::<u64>().unwrap() + 1000);

    // Stale fence_token ⇒ 409 with current_version + current fence_token,
    // task untouched, version unchanged.
    let (status, body) = patch_task_raw(
        &d,
        &list_id,
        &task_id,
        serde_json::json!({"action":"claim","fence_token": stale_fence}),
    )
    .await?;
    ensure!(
        status == StatusCode::CONFLICT,
        "stale-fence status: {status}"
    );
    ensure!(body["ok"] == false, "conflict response: {body:?}");
    // Honest wording: LOCAL staleness guard, not a distributed "version conflict".
    ensure!(
        body["error"] == "stale_local_version",
        "conflict error wording: {body:?}"
    );
    ensure!(
        body["cas"]["scope"] == "local_replica",
        "fence scope must be localized: {body:?}"
    );
    ensure!(
        body["current_version"].as_u64() == Some(version),
        "conflict must report current revision: {body:?}"
    );
    ensure!(
        body["fence_token"].is_string(),
        "conflict must echo the current fence token: {body:?}"
    );
    let listed = list_task_list_items(&d, &list_id).await?;
    let entry = task_entry(&listed, &task_id).context("task still listed")?;
    ensure!(
        entry["state"] == "empty" && entry["claimed_by"].is_null(),
        "409 must not mutate the task: {entry:?}"
    );
    ensure!(
        listed["version"].as_u64() == Some(version),
        "409 must not bump the version: {listed:?}"
    );

    // Fresh fence_token ⇒ 200 committed with a bumped version and a NEW token.
    let (status, body) = patch_task_raw(
        &d,
        &list_id,
        &task_id,
        serde_json::json!({"action":"claim","fence_token": fence}),
    )
    .await?;
    ensure!(status == StatusCode::OK, "fresh-fence status: {status}");
    ensure!(
        body["ok"] == true && body["committed"] == "local",
        "fresh-fence response: {body:?}"
    );
    ensure!(
        body["version"].as_u64().is_some_and(|v| v > version),
        "fresh fence bumps version: {body:?}"
    );
    ensure!(
        body["fence_token"].is_string() && body["fence_token"] != fence,
        "commit must return a new fence token: {body:?}"
    );
    // Advisory honesty: a fresh commit is local + advisory, NOT exclusive.
    // The sole claimer is locally winning at commit time, but the response
    // must still flag pending convergence and non-exclusivity.
    ensure!(
        body["resolution"]["pending_convergence"] == true,
        "commit must be marked pending convergence: {body:?}"
    );
    ensure!(
        body["exclusive"] == false,
        "commit must never claim exclusivity: {body:?}"
    );
    ensure!(
        body["execution"]["authorization"] == "advisory",
        "execution authorization is advisory: {body:?}"
    );
    ensure!(
        body["resolution"]["locally_winning"] == true,
        "sole claimer is locally winning at commit: {body:?}"
    );
    Ok(())
}
// WHY (P1 fence bypass): the route parsed a provided `fence_token` with
// `Option::and_then(FenceToken::from_wire)`, collapsing "present but
// malformed/overflow" into `None` — and `None` means an *unfenced* advisory
// commit. So a corrupt/legacy/garbage token silently downgraded to no fence
// and the claim committed 200, exactly the opposite of the token contract.
// A malformed or overflow token MUST be a hard client error (4xx) with NO
// mutation of task, version, or fence — distinct from an ABSENT token (still
// a valid unfenced advisory commit). This test pins that distinction.
#[tokio::test]
#[ignore]
async fn daemon_api_claim_malformed_fence_token_is_rejected_non_mutating() -> Result<()> {
    let d = daemon().await;
    let (list_id, task_id) = create_task_list_item(&d, "malformed fence").await?;

    let listed = list_task_list_items(&d, &list_id).await?;
    let version_before = listed["version"]
        .as_u64()
        .context("list version present before attack")?;

    // Every entry here is "present but invalid": a real client would never
    // send these, but an attacker (or a corrupt/legacy cache) might. None of
    // them may silently downgrade to an unfenced commit.
    let malformed_tokens: &[&str] = &[
        "",         // empty
        "no-colon", // missing separator
        ":5",       // missing epoch
        "1:",       // missing revision
        "1:2:3",    // too many parts
        "abc:2",    // non-numeric epoch
        "1:xyz",    // non-numeric revision
        " 1:2 ",    // surrounding whitespace is not valid
        // Overflow beyond u64 must be rejected, not wrapped/truncated.
        "999999999999999999999999999999:1",
        "1:999999999999999999999999999999",
    ];

    for bad in malformed_tokens {
        let (status, body) = patch_task_raw(
            &d,
            &list_id,
            &task_id,
            serde_json::json!({"action":"claim","fence_token": bad}),
        )
        .await?;

        // Contract: a present-but-malformed/overflow token is 400
        // BAD_REQUEST with error "malformed_fence_token", never a silent 2xx
        // commit. (Distinct from an ABSENT token, which is still a valid
        // unfenced advisory commit.)
        ensure!(
            status == StatusCode::BAD_REQUEST,
            "malformed fence_token {bad:?} must be 400, got {status}: {body:?}"
        );
        ensure!(
            body["error"] == "malformed_fence_token",
            "malformed fence_token {bad:?} must report malformed_fence_token: {body:?}"
        );
        ensure!(
            body["ok"] == false,
            "malformed fence_token must not report ok:true: {bad:?} -> {body:?}"
        );
    }

    // After a storm of malformed attempts the task MUST be untouched: still
    // empty, still unclaimed, and the list version unchanged (the rejection
    // path neither claimed nor bumped the revision/fence).
    let listed = list_task_list_items(&d, &list_id).await?;
    let entry = task_entry(&listed, &task_id).context("task still present")?;
    ensure!(
        entry["state"] == "empty",
        "malformed fence must not mutate task state: {entry:?}"
    );
    ensure!(
        entry["claimed_by"].is_null(),
        "malformed fence must not claim the task: {entry:?}"
    );
    ensure!(
        listed["version"].as_u64() == Some(version_before),
        "malformed fence rejection must not change the version: {:?} != {version_before}",
        listed["version"]
    );

    // Teeth check: a VALID fence token (captured fresh from the current list
    // state) still commits 200. This proves the gate rejects *malformed*
    // tokens specifically, not all tokens — an over-rejection bug would fail
    // here while passing every assertion above.
    let fresh_fence = listed["fence_token"]
        .as_str()
        .context("GET must return an opaque fence_token")?;
    let (status, body) = patch_task_raw(
        &d,
        &list_id,
        &task_id,
        serde_json::json!({"action":"claim","fence_token": fresh_fence}),
    )
    .await?;
    ensure!(
        status == StatusCode::OK,
        "valid fence_token must still commit: {status} {body:?}"
    );
    ensure!(body["ok"] == true, "valid commit reports ok: {body:?}");
    Ok(())
}

/// WHY (issue #643): a claim can address a task a read just saw while
/// convergence settles (a stale bootstrap full-serve pruned it before its
/// re-delivery merged), or a task deleted elsewhere / never present. That
/// must surface as a structured, retryable 404 — never a 500-class storage
/// failure the caller cannot distinguish from disk faults. Pre-fix, this
/// exact request returned 500 `claim_task failed: task not found`.
#[tokio::test]
#[ignore]
async fn daemon_api_claim_absent_task_returns_structured_retryable_404() -> Result<()> {
    let d = daemon().await;
    let (list_id, _task_id) = create_task_list_item(&d, "Absent target").await?;

    // A well-formed 64-hex task id that was never on this list.
    let absent = fake_id();
    let listed = list_task_list_items(&d, &list_id).await?;
    let version_before = listed["version"].as_u64();
    let fence_before = listed["fence_token"].as_str().map(str::to_string);

    let (status, body) =
        patch_task_raw(&d, &list_id, &absent, serde_json::json!({"action":"claim"})).await?;
    ensure!(
        status == StatusCode::NOT_FOUND,
        "absent task claim must be 404, got {status}: {body:?}"
    );
    ensure!(
        body["error"] == "task_not_found",
        "absent task claim must report task_not_found: {body:?}"
    );
    ensure!(
        body["retryable"] == true,
        "task_not_found must be marked retryable: {body:?}"
    );
    ensure!(
        body["ok"] == false,
        "task_not_found must not report ok:true: {body:?}"
    );

    // Non-mutating: the list version is unchanged and the echoed fence token
    // (when present) is the current one, so a retrying client re-reads
    // against up-to-date state.
    let listed_after = list_task_list_items(&d, &list_id).await?;
    ensure!(
        listed_after["version"].as_u64() == version_before,
        "absent task claim must not change the version: {listed_after:?}"
    );
    if let (Some(before), Some(echoed)) = (fence_before.as_deref(), body["fence_token"].as_str()) {
        ensure!(
            echoed == before,
            "echoed fence_token must equal the current token: {echoed:?} != {before:?}"
        );
    }
    Ok(())
}

// ===========================================================================
// Network (5)
// ===========================================================================

#[tokio::test]
#[ignore]
async fn daemon_api_bootstrap_cache() {
    let d = daemon().await;
    let r: Value = ca(&d)
        .get(d.url("/network/bootstrap-cache"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r["ok"], true);
}

#[tokio::test]
#[ignore]
async fn daemon_api_diagnostics_connectivity() {
    let d = daemon().await;
    let r: Value = ca(&d)
        .get(d.url("/diagnostics/connectivity"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r["ok"], true);
    // The snapshot always includes these keys even before any peer is known,
    // so operators can rely on them for scripted probes.
    assert!(r["port_mapping"].is_object());
    assert!(r["mdns"].is_object());
    assert!(r["connections"].is_object());
}

#[tokio::test]
#[ignore]
async fn daemon_api_diagnostics_transport() {
    // #368: transport connection accounting — endpoint stats, x0x peer
    // view, churn lifecycle counters, proto retention surfaces.
    let d = daemon().await;
    let r: Value = ca(&d)
        .get(d.url("/diagnostics/transport"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r["ok"], true);
    let t = &r["transport"];
    assert!(t["active_connections"].is_u64());
    assert!(t["x0x_visible_peers"].is_u64());
    assert!(t["quic_open_connections"].is_u64());
    assert!(t["connections_counted"].is_u64());
    assert!(t["orphan_connections_closed"].is_u64());
    assert!(t["peer_entries"].is_array());
    assert!(t["churn"].is_object());
    assert!(t["churn"]["generations_closed"].is_u64());
}

#[tokio::test]
#[ignore]
async fn daemon_api_diagnostics_relay() {
    // ADR-0035 metering: the relay page aggregates the advert census, the
    // selection-skew counters, and this node's inbound-dialer evidence.
    // WIRING SEAM: asserts the route JSON exposes the three selection_skew
    // counter keys exactly as SelectionSkewSnapshot serializes them (the
    // envelope-blindness lesson — both halves green proves nothing about
    // the seam).
    let d = daemon().await;
    let r: Value = ca(&d)
        .get(d.url("/diagnostics/relay"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r["ok"], true);
    let census = &r["census"];
    assert!(census["agents_live"].is_u64());
    assert!(census["relay_advertised"].is_u64());
    assert!(census["relay_on_bootstrap"].is_u64());
    assert!(census["coordinator_non_bootstrap"].is_u64());
    let skew = &r["selection_skew"];
    assert!(skew["chosen_bootstrap"].is_u64());
    assert!(skew["chosen_non_bootstrap"].is_u64());
    assert!(skew["none_available"].is_u64());
}

#[tokio::test]
#[ignore]
async fn daemon_api_diagnostics_ack() {
    let d = daemon().await;
    let r: Value = ca(&d)
        .get(d.url("/diagnostics/ack"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r["ok"], true);
    assert!(r["ack"].is_object());
    assert!(r["ack"]["generated_at_unix_ms"].is_number());
    assert!(r["ack"]["retention_minutes"].is_number());
    assert!(r["ack"]["peers"].is_array());
}

#[tokio::test]
#[ignore]
async fn daemon_api_diagnostics_dm() {
    let d = daemon().await;
    let r: Value = ca(&d)
        .get(d.url("/diagnostics/dm"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r["ok"], true);
    assert!(r["stats"].is_object());
    assert!(r["per_peer"].is_object());
    assert!(r["subscriber_count"].is_number());
    assert!(r["subscriber_capacity"].is_number());
    assert!(r["capability_store_entries"].is_number());
    let digest = &r["per_peer_digest"];
    assert_eq!(digest["schema"], 2);
    assert!(digest["rows"].as_array().unwrap().len() <= 512);
    assert!(digest["truncated"].is_boolean());
    assert_eq!(digest["store_state_capability"], "available");
    assert_eq!(digest["store_state_relay"], "available");
    assert!(digest["totals"]["capability"]["distinct_agents"].is_number());
    assert!(digest["totals"]["relay"]["distinct_agents"].is_number());
    assert!(digest.get("next_cursor").is_none());
    let agent = "00".repeat(32);
    let filtered: Value = ca(&d)
        .get(d.url(&format!("/diagnostics/dm?agent={agent}")))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        filtered["per_peer_digest"]["rows"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(filtered["per_peer_digest"]["rows"][0]["agent_id"], agent);
    assert_eq!(
        filtered["per_peer_digest"]["rows"][0]["capability_record_state"],
        "absent_unknown_history"
    );
    assert_eq!(
        filtered["per_peer_digest"]["rows"][0]["relay_record_state"],
        "absent_unknown_history"
    );
    assert!(filtered["stats"].is_object());
    assert!(filtered["per_peer"].is_object());
    for invalid in ["bad".to_string(), "z".repeat(64), "a".repeat(66)] {
        let response = ca(&d)
            .get(d.url(&format!("/diagnostics/dm?agent={invalid}")))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::BAD_REQUEST);
    }
}

#[tokio::test]
#[ignore]
async fn daemon_api_diagnostics_ws() {
    // #122 / WS1.1: the bounded WS outbound-queue diagnostics surface.
    let d = daemon().await;
    let r: Value = ca(&d)
        .get(d.url("/diagnostics/ws"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r["ok"], true);
    assert!(r["ws_outbound_capacity"].is_number());
    assert!(r["ws_outbound_dropped"].is_number());
    assert!(r["ws_slow_consumer_closes"].is_number());
}

#[tokio::test]
#[ignore]
async fn daemon_api_auth_session_exchange() {
    // #127 / WS1.6: durable bearer → short-lived session token.
    let d = daemon().await;
    let r: Value = ca(&d)
        .post(d.url("/auth/session"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(r["session_token"].is_string());
    let session = r["session_token"].as_str().unwrap();
    assert!(session.len() >= 32, "session token must be opaque");
    assert_eq!(r["expires_in"], 600);

    // The session token must be accepted on a browser-only query-token
    // endpoint (the durable token is NOT — tested separately in the unit
    // auth matrix). Prove it opens /events via ?token=<session>.
    let sse = ca(&d)
        .get(d.url(&format!("/events?token={session}")))
        .send()
        .await
        .unwrap();
    assert!(
        sse.status().is_success(),
        "session token opens SSE: {}",
        sse.status()
    );
}

#[tokio::test]
#[ignore]
async fn daemon_api_auth_session_refresh() {
    // #893: a live session token is swapped for a fresh one; the durable
    // token is refused and the replaced session stops working.
    let d = daemon().await;
    let refused = ca(&d)
        .post(d.url("/auth/session/refresh"))
        .send()
        .await
        .unwrap();
    assert_eq!(refused.status(), 403, "durable token must be refused");

    let r: Value = ca(&d)
        .post(d.url("/auth/session"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let old = r["session_token"].as_str().unwrap().to_string();
    let plain = reqwest::Client::new();
    let r: Value = plain
        .post(d.url("/auth/session/refresh"))
        .bearer_auth(&old)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let fresh = r["session_token"].as_str().unwrap();
    assert_ne!(fresh, old);
    assert_eq!(r["expires_in"], 600);

    let replaced = plain
        .post(d.url("/auth/session/refresh"))
        .bearer_auth(&old)
        .send()
        .await
        .unwrap();
    assert_eq!(replaced.status(), 401, "replaced session must stop working");
}

#[tokio::test]
#[ignore]
async fn daemon_api_auth_session_revoke() {
    // A session ends its own session; the durable token is refused.
    let d = daemon().await;
    let refused = ca(&d)
        .post(d.url("/auth/session/revoke"))
        .send()
        .await
        .unwrap();
    assert_eq!(refused.status(), 403, "durable token must be refused");

    let r: Value = ca(&d)
        .post(d.url("/auth/session"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r["idle_timeout_secs"], 3600);
    let session = r["session_token"].as_str().unwrap().to_string();
    let plain = reqwest::Client::new();
    let r: Value = plain
        .post(d.url("/auth/session/revoke"))
        .bearer_auth(&session)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r["revoked"], true);
    let after = plain
        .get(d.url("/agent"))
        .bearer_auth(&session)
        .send()
        .await
        .unwrap();
    assert_eq!(after.status(), 401, "a revoked session must stop working");
}

#[tokio::test]
#[ignore]
async fn daemon_api_auth_session_revoke_closes_its_streams() {
    // #2079: an open SSE stream and WebSocket of a session end when the
    // session signs out, also one opened with a junk bearer header beside
    // the session's `?token=` (#2112 review); a stream of another session
    // and one opened with the durable token stay open.
    let d = daemon().await;
    let mint = || async {
        let r: Value = ca(&d)
            .post(d.url("/auth/session"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        r["session_token"].as_str().unwrap().to_string()
    };
    let session = mint().await;
    let other = mint().await;
    let plain = reqwest::Client::new();
    let mut sse = plain
        .get(format!("{}?token={session}", d.url("/events")))
        .send()
        .await
        .unwrap();
    assert_eq!(sse.status(), StatusCode::OK);
    let mut other_sse = plain
        .get(format!("{}?token={other}", d.url("/events")))
        .send()
        .await
        .unwrap();
    assert_eq!(other_sse.status(), StatusCode::OK);
    let mut junk_header_sse = plain
        .get(format!("{}?token={session}", d.url("/events")))
        .bearer_auth("junk")
        .send()
        .await
        .unwrap();
    assert_eq!(junk_header_sse.status(), StatusCode::OK);
    let mut durable_sse = ca(&d).get(d.url("/events")).send().await.unwrap();
    assert_eq!(durable_sse.status(), StatusCode::OK);
    let ws_url = d.url("/ws").replacen("http://", "ws://", 1);
    let (mut ws, _) = tokio_tungstenite::connect_async(format!("{ws_url}?token={session}"))
        .await
        .expect("WS connect failed");
    let first = tokio::time::timeout(Duration::from_secs(5), ws.next())
        .await
        .expect("connected frame in time")
        .expect("a frame")
        .expect("a valid frame");
    assert!(
        first.is_text(),
        "the connected frame comes first: {first:?}"
    );

    let r: Value = plain
        .post(d.url("/auth/session/revoke"))
        .bearer_auth(&session)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r["revoked"], true);

    let sse_end = tokio::time::timeout(Duration::from_secs(10), async {
        while let Ok(Some(_)) = sse.chunk().await {}
    })
    .await;
    assert!(sse_end.is_ok(), "the session's SSE stream ends on sign-out");
    let junk_end = tokio::time::timeout(Duration::from_secs(10), async {
        while let Ok(Some(_)) = junk_header_sse.chunk().await {}
    })
    .await;
    assert!(
        junk_end.is_ok(),
        "a junk bearer header does not unbind the session's stream"
    );
    let close = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match ws.next().await {
                Some(Ok(tokio_tungstenite::tungstenite::Message::Close(frame))) => return frame,
                Some(Ok(_)) => continue,
                _ => return None,
            }
        }
    })
    .await
    .expect("the session's WebSocket closes on sign-out");
    let frame = close.expect("a close frame");
    assert_eq!(u16::from(frame.code), 1008, "policy close: {frame:?}");
    assert_eq!(&*frame.reason, "session ended");

    let other_open = tokio::time::timeout(Duration::from_secs(2), other_sse.chunk()).await;
    assert!(
        !matches!(other_open, Ok(Ok(None)) | Ok(Err(_))),
        "another session's stream stays open: {other_open:?}"
    );
    let durable_open = tokio::time::timeout(Duration::from_secs(2), durable_sse.chunk()).await;
    assert!(
        !matches!(durable_open, Ok(Ok(None)) | Ok(Err(_))),
        "a durable-token stream stays open: {durable_open:?}"
    );
}

#[tokio::test]
#[ignore]
async fn daemon_api_diagnostics_exec() {
    let d = daemon().await;
    let r: Value = ca(&d)
        .get(d.url("/diagnostics/exec"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r["ok"], true);
    assert!(r["enabled"].is_boolean());
    assert!(r["totals"].is_object());
    assert!(r["acl_summary"].is_object());
}

#[tokio::test]
#[ignore]
async fn daemon_api_diagnostics_connect() {
    let d = daemon().await;
    let r: Value = ca(&d)
        .get(d.url("/diagnostics/connect"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    // Connect is Disabled by default (no ACL file at the default path in test env).
    // The snapshot must always carry an acl_summary with enabled=false.
    assert!(r["acl_summary"].is_object());
    assert_eq!(r["acl_summary"]["enabled"], false);
    assert!(r["streams_allowed"].is_number());
    assert!(r["streams_denied"].is_number());
    assert!(r["denial_breakdown"].is_object());
    assert!(r["reconnect"].is_object());
    assert!(r["reconnect"]["bounded_redial"].is_object());
    assert!(r["reconnect"]["bounded_redial"]["attempts"].is_number());
    assert!(r["reconnect"]["bounded_redial"]["successes"].is_number());
    assert!(r["reconnect"]["bounded_redial"]["superseded"].is_number());
}

#[tokio::test]
#[ignore]
async fn daemon_api_exec_sessions() {
    let d = daemon().await;
    let r: Value = ca(&d)
        .get(d.url("/exec/sessions"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r["ok"], true);
    assert!(r["pending_clients"].is_array());
    assert!(r["active_servers"].is_array());
}

#[tokio::test]
#[ignore]
async fn daemon_api_exec_run_bad_agent_id() {
    let d = daemon().await;
    let r: Value = ca(&d)
        .post(d.url("/exec/run"))
        .json(&serde_json::json!({"agent_id":"bad", "argv":["echo", "1"]}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r["ok"], false);
    assert!(r["error"].is_string());
}

#[tokio::test]
#[ignore]
async fn daemon_api_exec_result_unknown_id_is_404() {
    let d = daemon().await;
    let resp = ca(&d)
        .get(d.url(&format!("/exec/run/{}", "00".repeat(16))))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 404);
}

#[tokio::test]
#[ignore]
async fn daemon_api_exec_cancel_bad_request_id() {
    let d = daemon().await;
    let r: Value = ca(&d)
        .post(d.url("/exec/cancel"))
        .json(&serde_json::json!({"request_id":"bad"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r["ok"], false);
    assert!(r["error"].is_string());
}

#[tokio::test]
#[ignore]
async fn daemon_api_upgrade_check() {
    let d = daemon().await;
    let r: Value = ca(&d)
        .get(d.url("/upgrade"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    // May fail due to GitHub rate limiting (403) — that's ok
    assert!(
        r["ok"] == true || r["error"].is_string(),
        "upgrade_check: {:?}",
        r
    );
}

#[tokio::test]
#[ignore]
async fn daemon_api_connect_unknown() {
    let d = daemon().await;
    let r = ca(&d)
        .post(d.url("/agents/connect"))
        .json(&serde_json::json!({"agent_id": fake_id()}))
        .send()
        .await
        .unwrap();
    let body: Value = r.json().await.unwrap();
    // Unknown agent returns ok with outcome "NotFound"
    assert_eq!(body["ok"], true);
    assert!(
        body["outcome"].as_str().unwrap().contains("NotFound") || body["outcome"] == "Unreachable"
    );
}

// ===========================================================================
// WebSocket (3)
// ===========================================================================

#[tokio::test]
#[ignore]
async fn daemon_api_ws_connect() {
    let d = daemon().await;
    let (mut ws, _) = tokio_tungstenite::connect_async(d.ws_url("/ws").await)
        .await
        .expect("WS connect failed");
    let msg = tokio::time::timeout(Duration::from_secs(5), ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let text = match msg {
        tokio_tungstenite::tungstenite::Message::Text(t) => t.to_string(),
        other => panic!("Expected text, got {other:?}"),
    };
    let frame: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(frame["type"], "connected");
    assert!(frame["session_id"].is_string());
    let _ = ws.close(None).await;
}

#[tokio::test]
#[ignore]
async fn daemon_api_ws_ping_pong() {
    let d = daemon().await;
    let (mut ws, _) = tokio_tungstenite::connect_async(d.ws_url("/ws").await)
        .await
        .unwrap();
    let _ = ws.next().await; // consume connected
    ws.send(tokio_tungstenite::tungstenite::Message::Text(
        r#"{"type":"ping"}"#.into(),
    ))
    .await
    .unwrap();
    let msg = tokio::time::timeout(Duration::from_secs(5), ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let text = match msg {
        tokio_tungstenite::tungstenite::Message::Text(t) => t.to_string(),
        other => panic!("Expected text, got {other:?}"),
    };
    let frame: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(frame["type"], "pong");
    let _ = ws.close(None).await;
}

#[tokio::test]
#[ignore]
async fn daemon_api_ws_sessions() {
    let d = daemon().await;
    let (_ws, _) = tokio_tungstenite::connect_async(d.ws_url("/ws").await)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let r: Value = ca(&d)
        .get(d.url("/ws/sessions"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r["ok"], true);
    assert!(r["sessions"].is_array());
}

// ===========================================================================
// Error handling (3)
// ===========================================================================

#[tokio::test]
#[ignore]
async fn daemon_api_invalid_hex() {
    let d = daemon().await;
    let r = ca(&d)
        .get(d.url("/agents/reachability/not-hex"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
#[ignore]
async fn daemon_api_body_too_large() {
    let d = daemon().await;
    let big = "A".repeat(2 * 1024 * 1024);
    let result = ca(&d)
        .post(d.url("/publish"))
        .header("content-type", "application/json")
        .body(format!(r#"{{"topic":"t","payload":"{big}"}}"#))
        .send()
        .await;

    match result {
        Ok(response) => {
            assert!(
                response.status() == StatusCode::PAYLOAD_TOO_LARGE
                    || response.status() == StatusCode::BAD_REQUEST,
                "unexpected status: {}",
                response.status()
            );
        }
        Err(err) => {
            let msg = err.to_string().to_lowercase();
            assert!(
                msg.contains("connection reset")
                    || msg.contains("body write")
                    || msg.contains("channel closed"),
                "unexpected transport error for oversized body: {err}"
            );
        }
    }
}

#[tokio::test]
#[ignore]
async fn daemon_api_invalid_json() {
    let d = daemon().await;
    let r = ca(&d)
        .post(d.url("/publish"))
        .header("content-type", "application/json")
        .body("not json")
        .send()
        .await
        .unwrap();
    assert!(
        r.status() == StatusCode::BAD_REQUEST || r.status() == StatusCode::UNPROCESSABLE_ENTITY
    );
}

// ===========================================================================
// Tailnet forwarding (#132 T6) — endpoints exist + respond correctly under
// the default (connect-disabled) daemon. The full forward round-trip is
// proven by tests/tailnet_streams_integration.rs + the VPS harness; these
// cover the REST contract the API parity gate requires.
// ===========================================================================

#[tokio::test]
#[ignore]
async fn daemon_api_forwards_add_disabled() {
    // Default daemon has no connect ACL → connect disabled → POST /forwards
    // must fail closed with 409, never silently accept.
    let d = daemon().await;
    let body = serde_json::json!({
        "local_addr": "127.0.0.1:18022",
        "peer_agent": "00".repeat(32),
        "target_host": "127.0.0.1",
        "target_port": 22,
    });
    let r = ca(&d)
        .post(d.url("/forwards"))
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(
        r.status(),
        StatusCode::CONFLICT,
        "forward add must 409 when connect is disabled"
    );
}

#[tokio::test]
#[ignore]
async fn daemon_api_forwards_list() {
    let d = daemon().await;
    let r: Value = ca(&d)
        .get(d.url("/forwards"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r["forwards"].as_array().map(|a| a.len()), Some(0));
}

#[tokio::test]
#[ignore]
async fn daemon_api_forwards_remove_disabled() {
    // Connect is disabled, so no forwarder is running. DELETE still
    // reaches the store. An address that was never saved is 404, not 409.
    // Removing a saved record is
    // `disabled_connect_restart_still_deletes_saved_forward`.
    let d = daemon().await;
    let r = ca(&d)
        .delete(d.url("/forwards/127.0.0.1:18022"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
#[ignore]
async fn daemon_api_streams() {
    let d = daemon().await;
    let r: Value = ca(&d)
        .get(d.url("/streams"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r["active_streams"], 0);
    assert_eq!(r["connect_failed"], 0);
    assert_eq!(r["socks_denied"], 0);
    assert_eq!(r["socks_auth_failures"], 0);
    assert!(r["connect"].is_object(), "connect-ACL snapshot present");
}

// ── Calls (ADR-0073 slice 1) ────────────────────────────────────────────

#[tokio::test]
#[ignore]
async fn daemon_api_calls_list() {
    // A fresh daemon has no calls and zeroed gate counters.
    let d = daemon().await;
    let r: Value = ca(&d)
        .get(d.url("/calls"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r["ok"], true);
    assert_eq!(r["calls"], serde_json::json!([]));
    assert_eq!(r["stats"]["invites_received"], 0);
    assert_eq!(r["stats"]["invites_refused"], 0);
}

#[tokio::test]
#[ignore]
async fn daemon_api_calls_create_unverified_callee_refused() {
    // WHY: the outbound gate must refuse a callee we have no verified,
    // trusted binding for — no invite leaves the daemon and no call is
    // recorded. A malformed agent id is a 400.
    let d = daemon().await;
    let bad = ca(&d)
        .post(d.url("/calls"))
        .json(&serde_json::json!({"agent_id": "bad"}))
        .send()
        .await
        .unwrap();
    assert_eq!(bad.status(), StatusCode::BAD_REQUEST);

    let r = ca(&d)
        .post(d.url("/calls"))
        .json(&serde_json::json!({"agent_id": "ab".repeat(32), "video": true}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    let body: Value = r.json().await.unwrap();
    assert_eq!(body["ok"], false);
    assert_eq!(body["reason"], "not_verified");

    let list: Value = ca(&d)
        .get(d.url("/calls"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(list["calls"], serde_json::json!([]));
}

#[tokio::test]
#[ignore]
async fn daemon_api_calls_unknown_id_is_404() {
    let d = daemon().await;
    let id = "cd".repeat(16);
    let r = ca(&d)
        .get(d.url(&format!("/calls/{id}")))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
    for action in ["accept", "reject", "hangup"] {
        let r = ca(&d)
            .post(d.url(&format!("/calls/{id}/{action}")))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::NOT_FOUND, "{action}");
        let body: Value = r.json().await.unwrap();
        assert_eq!(body["ok"], false, "{action}");
    }
}
