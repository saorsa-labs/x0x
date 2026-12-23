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

#[tokio::test]
#[ignore = "starts two x0xd processes on isolated loopback"]
async fn webrtc_binary_roundtrip() -> anyhow::Result<()> {
    let pair = cluster::pair().await;
    let (a, b) = (&pair.alice, &pair.bob);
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
    let aid = a.agent_id().await;
    let bid = b.agent_id().await;
    let denied = connect_async(request(a, &bid, &a.session_token().await))
        .await
        .unwrap_err();
    assert!(matches!(denied, Error::Http(r) if r.status()==403));
    let (mut left, _) = connect_async(request(a, &bid, &a.api_token)).await?;
    let (mut right, _) = connect_async(request(b, &aid, &b.api_token)).await?;
    let busy = connect_async(request(a, &bid, &a.api_token))
        .await
        .unwrap_err();
    assert!(matches!(busy, Error::Http(r) if r.status()==409));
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
    Ok(())
}
