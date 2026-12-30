//! Built-in `x0x instances`, `autostart --remove`, `doctor` and
//! `identity rebuild-revocation-store` for an `x0x` without a usable `x0xd`.
//! Removed in the next release (docs/x0xd-service-contract.md).

use anyhow::Result;
use std::path::Path;

use crate::cli::OutputFormat;

pub(super) fn deprecation_note(command: &str, reason: &anyhow::Error) -> String {
    let reason = format!("{reason:#}").replace(['\r', '\n'], " ");
    format!(
        "warning: no usable x0xd found ({reason}); using the built-in x0x {command} fallback. This fallback will be removed in the next release."
    )
}

pub(super) async fn instances() -> Result<()> {
    crate::lifecycle::service::instances().await
}

pub(super) async fn autostart_remove() -> Result<()> {
    crate::lifecycle::service::autostart_remove().await
}

pub(super) async fn rebuild_revocation_store(
    instance: Option<&str>,
    carrier: &str,
    from: Option<&Path>,
    empty: bool,
    confirm_empty: bool,
) -> Result<()> {
    crate::lifecycle::admin::rebuild_revocation_store(instance, carrier, from, empty, confirm_empty)
        .await
}

pub(super) async fn doctor(
    name: Option<&str>,
    api: Option<&str>,
    format: OutputFormat,
    dump_request: bool,
    bundle: Option<Option<&Path>>,
) -> Result<()> {
    doctor_with_data_dir(None, name, api, format, dump_request, bundle).await
}

pub(super) async fn doctor_with_data_dir(
    data_dir_override: Option<&Path>,
    name: Option<&str>,
    api: Option<&str>,
    format: OutputFormat,
    dump_request: bool,
    bundle: Option<Option<&Path>>,
) -> Result<()> {
    crate::lifecycle::doctor_with_data_dir(
        data_dir_override,
        name,
        api,
        matches!(format, OutputFormat::Json),
        dump_request,
        bundle,
    )
    .await
}
