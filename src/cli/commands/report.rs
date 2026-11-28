//! `x0x report` (#1354, #2157): create a redacted problem-report bundle
//! (optionally delivering a sent copy to an owner device or an opted-in
//! maintainer), and list or inspect problem reports received by this daemon.

use anyhow::Result;

use crate::cli::DaemonClient;

/// `x0x report [--deliver-to <agent_id>] [--deliver-to-maintainer]` —
/// `POST /report`, then print the daemon's answer.
pub async fn create(
    client: &DaemonClient,
    deliver_to: Option<&str>,
    deliver_to_maintainer: bool,
) -> Result<()> {
    client.ensure_running().await?;
    let response = match (deliver_to, deliver_to_maintainer) {
        (Some(agent_id), true) => {
            client
                .post(
                    "/report",
                    &serde_json::json!({
                        "deliver_to": agent_id,
                        "deliver_to_maintainer": true,
                    }),
                )
                .await?
        }
        (Some(agent_id), false) => {
            client
                .post("/report", &serde_json::json!({ "deliver_to": agent_id }))
                .await?
        }
        (None, true) => {
            client
                .post(
                    "/report",
                    &serde_json::json!({ "deliver_to_maintainer": true }),
                )
                .await?
        }
        (None, false) => client.post_empty("/report").await?,
    };
    crate::cli::print_value(client.format(), &response);
    Ok(())
}

/// `x0x report list` — `GET /reports`, listing received problem reports.
pub async fn list(client: &DaemonClient) -> Result<()> {
    client.ensure_running().await?;
    let response = client.get("/reports").await?;
    crate::cli::print_value(client.format(), &response);
    Ok(())
}

/// `x0x report get <id>` — `GET /reports/:id`, inspecting one received report.
pub async fn get(client: &DaemonClient, id: &str) -> Result<()> {
    client.ensure_running().await?;
    let response = client.get(&format!("/reports/{id}")).await?;
    crate::cli::print_value(client.format(), &response);
    Ok(())
}
