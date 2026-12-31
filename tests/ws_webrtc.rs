#![cfg(feature = "voice")]

#[path = "harness/src/cluster.rs"]
mod cluster;

use futures::{SinkExt, StreamExt};
use serde_json::{json, Value};
use std::time::Duration;
use tokio_tungstenite::{
    connect_async,
    tungstenite::{client::IntoClientRequest, Error, Message},
};

/// Mint a live rider token on `node` without using wall-clock `SystemTime::now()`.
async fn mint_rider_token(
    node: &mut cluster::AgentInstance,
    agent_id: &str,
) -> anyhow::Result<String> {
    // Create an owner key and restart `node` so `cert_journal_path` is
    // configured for `/owner/agents/issue` and `/owner/riders`.
    let uid_resp = node.post("/agent/user-id", json!({})).await;
    let uid_status = uid_resp.status();
    anyhow::ensure!(
        uid_status.is_success() || uid_status.as_u16() == 409,
        "POST /agent/user-id failed with {uid_status}"
    );
    node.restart().await;

    let kp = x0x::identity::AgentKeypair::generate()?;
    let public_hex = hex::encode(kp.public_key().as_bytes());
    let issue: Value = node
        .post(
            "/owner/agents/issue",
            json!({
                "agent_public_key": public_hex,
                "mode": "rider",
                "label": "ws-webrtc-test-rider",
            }),
        )
        .await
        .error_for_status()?
        .json()
        .await?;
    let sub_agent_id = issue["agent_id"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("missing agent_id in issue response: {issue}"))?;
    let issued_at = issue["certificate"]["issued_at"]
        .as_u64()
        .ok_or_else(|| anyhow::anyhow!("missing issued_at in issue response: {issue}"))?;
    let not_after = issued_at + 3_600;
    let groups = vec!["11".repeat(32)];
    let (payload_b64, signature) =
        x0x::groups::sign_rider_delegation(&kp, agent_id, &groups, not_after)?;

    let minted: Value = node
        .post(
            "/owner/riders",
            json!({
                "sub_agent_id": sub_agent_id,
                "groups": groups,
                "scopes": [],
                "label": "ws-webrtc-test-rider",
                "delegation": {
                    "payload_b64": payload_b64,
                    "signature": signature,
                },
            }),
        )
        .await
        .error_for_status()?
        .json()
        .await?;
    minted["token"]
        .as_str()
        .map(ToOwned::to_owned)
        .ok_or_else(|| anyhow::anyhow!("missing token in /owner/riders response: {minted}"))
}

#[tokio::test]
#[ignore = "starts two x0xd processes on isolated loopback"]
async fn webrtc_binary_roundtrip() -> anyhow::Result<()> {
    // Mint the rider token (which restarts alice to enable cert_journal_path)
    // before bob joins, so restarting alice does not sever the paired QUIC link
    // or leave bob with a stale pre-restart connection.
    let (mut alice, alice_bind) = cluster::solo().await;
    let aid = alice.agent_id().await;
    let rider_token = mint_rider_token(&mut alice, &aid).await?;
    let bob = cluster::join_peer(&alice, alice_bind).await;

    let (a, b) = (&alice, &bob);
    for (local, remote) in [(a, b), (b, a)] {
        let card: Value = remote
            .get("/agent/card?include_local_addresses=true")
            .await
            .json()
            .await?;
        local
            .post(
                "/agent/card/import",
                json!({"card":card["link"],"trust_level":"Trusted"}),
            )
            .await
            .error_for_status()?;
    }
    let request = |node: &cluster::AgentInstance, peer: &str, token: &str| {
        let mut req = format!("ws://{}/ws/webrtc?peer={peer}&type=data", node.api_addr)
            .into_client_request()
            .unwrap();
        req.headers_mut()
            .insert("Authorization", format!("Bearer {token}").parse().unwrap());
        req
    };
    let bid = b.agent_id().await;

    // Session bearer is refused (403).
    let denied = connect_async(request(a, &bid, &a.session_token().await))
        .await
        .unwrap_err();
    assert!(matches!(denied, Error::Http(r) if r.status() == 403));

    // Rider bearer is refused (403).
    let rider_denied = connect_async(request(a, &bid, &rider_token))
        .await
        .unwrap_err();
    assert!(matches!(rider_denied, Error::Http(r) if r.status() == 403));

    let (mut left, _) = connect_async(request(a, &bid, &a.api_token)).await?;
    let (mut right, _) = connect_async(request(b, &aid, &b.api_token)).await?;

    // Second attach gets 409 with reason: media_busy.
    let busy = connect_async(request(a, &bid, &a.api_token))
        .await
        .unwrap_err();
    match busy {
        Error::Http(resp) => {
            assert_eq!(resp.status(), 409);
            let body: Value = serde_json::from_slice(resp.body().as_deref().unwrap_or_default())?;
            assert_eq!(body["reason"], "media_busy", "409 body: {body}");
        }
        other => anyhow::bail!("expected 409 media_busy, got {other:?}"),
    }

    let frame = Message::Binary((0..=255u8).collect());
    left.send(frame.clone()).await?;
    let got = tokio::time::timeout(Duration::from_secs(15), right.next())
        .await?
        .unwrap()?;
    assert_eq!(got, frame);
    right.send(got).await?;
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(15), left.next())
            .await?
            .unwrap()?,
        frame
    );

    // Send three 1 MiB frames followed immediately by Close; all 3 must drain to right.
    let one_mib = 1024 * 1024;
    let large_frames: Vec<Vec<u8>> = (1u8..=3).map(|tag| vec![tag; one_mib]).collect();
    for payload in &large_frames {
        left.send(Message::Binary(payload.clone())).await?;
    }
    left.send(Message::Close(None)).await?;

    // Receive all three 1 MiB frames on right in order.
    for (idx, expected) in large_frames.iter().enumerate() {
        let received = tokio::time::timeout(Duration::from_secs(30), right.next())
            .await?
            .ok_or_else(|| anyhow::anyhow!("right closed before large frame {idx}"))??;
        match received {
            Message::Binary(bytes) => {
                assert_eq!(bytes.len(), expected.len(), "frame {idx} length mismatch");
                assert_eq!(bytes, *expected, "frame {idx} payload mismatch");
            }
            other => anyhow::bail!("expected binary frame {idx}, got {other:?}"),
        }
    }

    // Await the echoed Close reply on left; the lane is already free when it arrives.
    let close_msg = tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            match left.next().await {
                Some(Ok(msg @ Message::Close(_))) => return Ok::<_, anyhow::Error>(msg),
                Some(Ok(_)) => {}
                other => anyhow::bail!("expected Close reply on left, got {other:?}"),
            }
        }
    })
    .await??;
    assert!(matches!(close_msg, Message::Close(_)));

    // Immediate second attach with no retry and no sleep must succeed.
    let (mut left2, _) = connect_async(request(a, &bid, &a.api_token)).await?;
    let after_reattach = Message::Binary(b"reattached-ok".to_vec());
    left2.send(after_reattach.clone()).await?;
    let got2 = tokio::time::timeout(Duration::from_secs(15), right.next())
        .await?
        .unwrap()?;
    assert_eq!(got2, after_reattach);

    let _ = left2.close(None).await;
    let _ = right.close(None).await;
    Ok(())
}
