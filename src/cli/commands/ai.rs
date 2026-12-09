//! Local AI model management CLI commands (`x0x ai models ...`).

use std::io::{self, SeekFrom, Write};
use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use reqwest::header::{CONTENT_RANGE, RANGE};
use reqwest::StatusCode;
use serde::Serialize;
use tokio::io::{AsyncSeekExt, AsyncWriteExt};
use x0x_api::ai_catalogue::{CatalogueEntry, LockedModel, MemoryTier, ModelCatalogue};
use x0x_api::ai_store::{
    builtin_catalogue, ensure_private_dir, models_lock_path, part_path_for, read_models_lock,
    resolve_model_path, sync_directory, verify_model_file, write_models_lock,
};

use crate::cli::{build_http_client, print_value, OutputFormat};

/// Upstream Hugging Face base URL used by `x0x ai models pull`.
pub const HUGGINGFACE_BASE_URL: &str = "https://huggingface.co";

const PROGRESS_INTERVAL: Duration = Duration::from_millis(100);

/// One row emitted by `x0x ai models list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ModelListItem {
    /// Catalogue model identifier.
    pub id: String,
    /// Recommended memory tier.
    pub tier: MemoryTier,
    /// Exact artifact size in bytes.
    pub size_bytes: u64,
    /// SPDX licence identifier or licence name.
    pub licence: String,
    /// Whether this model is shareable by default (exact `Apache-2.0` or `MIT`).
    pub shareable: bool,
    /// Whether the model file is present on disk and recorded in `models.lock`.
    pub installed: bool,
    /// Whether the locked record matches the catalogue and on-disk file size.
    pub verified: bool,
    /// Human-readable status: `available`, `installed`, `missing`, or `mismatch`.
    pub state: String,
    /// Relative `.gguf` file path.
    pub file: String,
    /// Upstream `owner/name` repository.
    pub repo: String,
    /// Pinned 40-character hex revision.
    pub revision: String,
    /// Expected 64-character lowercase hex SHA-256 digest.
    pub sha256: String,
}

/// Result of a successful `x0x ai models pull`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PullOutcome {
    /// Catalogue model identifier.
    pub id: String,
    /// Path to the verified `.gguf` file on disk.
    pub path: String,
    /// Exact artifact size in bytes.
    pub size_bytes: u64,
    /// Verified lowercase hex SHA-256 digest.
    pub sha256: String,
    /// SPDX licence identifier or licence name.
    pub licence: String,
    /// Whether this model is shareable by default.
    pub shareable: bool,
    /// Whether an existing `.part` file was resumed with an HTTP Range request.
    pub resumed: bool,
    /// Whether the verified file was already installed and locked before this call.
    pub already_installed: bool,
}

/// Result of `x0x ai models rm`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RemoveOutcome {
    /// Removed model identifier.
    pub id: String,
    /// Relative `.gguf` file path.
    pub file: String,
    /// Whether the `.gguf` file existed on disk when removed.
    pub file_existed: bool,
}

/// Verification result for one locked model entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VerifyOutcome {
    /// Locked model identifier.
    pub id: String,
    /// Relative `.gguf` file path.
    pub file: String,
    /// Whether size and SHA-256 verification succeeded.
    pub ok: bool,
    /// Error description when `ok` is `false`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// `x0x ai models list [--json]` — list curated models and installed state from `models.lock`.
pub async fn models_list(models_dir: &Path, format: OutputFormat) -> Result<()> {
    let catalogue = builtin_catalogue().context("failed to load built-in model catalogue")?;
    let items = list_models(models_dir, &catalogue)?;
    match format {
        OutputFormat::Json => {
            let payload = serde_json::json!({
                "models_dir": models_dir.display().to_string(),
                "catalogue_schema": catalogue.schema,
                "models": items,
            });
            print_value(format, &payload);
        }
        OutputFormat::Text => {
            println!(
                "{:<26} {:<8} {:<10} {:<12} {:<10} STATE",
                "ID", "TIER", "SIZE", "LICENCE", "SHAREABLE"
            );
            for item in &items {
                println!(
                    "{:<26} {:<8} {:<10} {:<12} {:<10} {}",
                    item.id,
                    item.tier,
                    format_bytes(item.size_bytes),
                    item.licence,
                    if item.shareable { "yes" } else { "no" },
                    item.state,
                );
            }
        }
    }
    Ok(())
}

/// `x0x ai models pull <catalogue-id> [--allow-licence]` — download and verify a curated model.
pub async fn models_pull(
    models_dir: &Path,
    id: &str,
    allow_licence: bool,
    format: OutputFormat,
) -> Result<()> {
    let catalogue = builtin_catalogue().context("failed to load built-in model catalogue")?;
    let show_progress = !matches!(format, OutputFormat::Json);
    let outcome = pull_model_from(
        models_dir,
        &catalogue,
        id,
        allow_licence,
        HUGGINGFACE_BASE_URL,
        show_progress,
    )
    .await?;

    match format {
        OutputFormat::Json => {
            print_value(format, &serde_json::to_value(&outcome)?);
        }
        OutputFormat::Text => {
            if outcome.already_installed {
                println!(
                    "Model '{}' is already installed and verified at {}",
                    outcome.id, outcome.path
                );
            } else {
                println!(
                    "Installed '{}' ({}) at {}",
                    outcome.id,
                    format_bytes(outcome.size_bytes),
                    outcome.path
                );
            }
        }
    }
    Ok(())
}

/// `x0x ai models rm <id>` — remove an installed model file and its `models.lock` entry.
pub async fn models_rm(models_dir: &Path, id: &str, format: OutputFormat) -> Result<()> {
    let dir = models_dir.to_path_buf();
    let model_id = id.to_string();
    let outcome = tokio::task::spawn_blocking(move || remove_model(&dir, &model_id))
        .await
        .context("model removal task failed")??;

    match format {
        OutputFormat::Json => {
            print_value(format, &serde_json::to_value(&outcome)?);
        }
        OutputFormat::Text => {
            println!("Removed '{}' ({})", outcome.id, outcome.file);
        }
    }
    Ok(())
}

/// `x0x ai models verify [<id>]` — re-hash installed model files against `models.lock`.
pub async fn models_verify(
    models_dir: &Path,
    id: Option<&str>,
    format: OutputFormat,
) -> Result<()> {
    let results = verify_models(models_dir, id).await?;
    let failed = results.iter().filter(|r| !r.ok).count();

    match format {
        OutputFormat::Json => {
            let payload = serde_json::json!({
                "verified": failed == 0,
                "results": results,
            });
            print_value(format, &payload);
        }
        OutputFormat::Text => {
            if results.is_empty() {
                println!("No installed models in models.lock.");
            } else {
                for r in &results {
                    if r.ok {
                        println!("OK   {} ({})", r.id, r.file);
                    } else {
                        let detail = r.error.as_deref().unwrap_or("verification failed");
                        println!("FAIL {} ({}): {}", r.id, r.file, detail);
                    }
                }
            }
        }
    }

    if failed > 0 {
        anyhow::bail!("model verification failed for {failed} model(s)");
    }
    Ok(())
}

fn list_models(models_dir: &Path, catalogue: &ModelCatalogue) -> Result<Vec<ModelListItem>> {
    catalogue.validate()?;
    let lock = read_models_lock(&models_lock_path(models_dir))?;
    let mut items = Vec::with_capacity(catalogue.entries.len());

    for entry in &catalogue.entries {
        let (installed, verified, state) = match lock.entry(&entry.id) {
            None => (false, false, "available".to_string()),
            Some(locked) => {
                let model_path = resolve_model_path(models_dir, &locked.file)?;
                match std::fs::metadata(&model_path) {
                    Ok(meta) if meta.is_file() => {
                        let lock_matches_catalogue = locked.sha256 == entry.sha256
                            && locked.size_bytes == entry.size_bytes
                            && locked.file == entry.file
                            && locked.revision == entry.revision
                            && locked.repo == entry.repo;
                        if lock_matches_catalogue && meta.len() == locked.size_bytes {
                            (true, true, "installed".to_string())
                        } else {
                            (true, false, "mismatch".to_string())
                        }
                    }
                    Ok(_) => (true, false, "mismatch".to_string()),
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {
                        (false, false, "missing".to_string())
                    }
                    Err(source) => {
                        return Err(anyhow::anyhow!(
                            "failed to stat {}: {source}",
                            model_path.display()
                        ));
                    }
                }
            }
        };

        items.push(ModelListItem {
            id: entry.id.clone(),
            tier: entry.tier,
            size_bytes: entry.size_bytes,
            licence: entry.licence.clone(),
            shareable: entry.shareable_by_default(),
            installed,
            verified,
            state,
            file: entry.file.clone(),
            repo: entry.repo.clone(),
            revision: entry.revision.clone(),
            sha256: entry.sha256.clone(),
        });
    }

    Ok(items)
}

fn locked_from_entry(entry: &CatalogueEntry) -> LockedModel {
    LockedModel {
        id: entry.id.clone(),
        sha256: entry.sha256.clone(),
        size_bytes: entry.size_bytes,
        file: entry.file.clone(),
        licence: entry.licence.clone(),
        repo: entry.repo.clone(),
        revision: entry.revision.clone(),
    }
}

fn build_download_url(base_url: &str, entry: &CatalogueEntry) -> Result<reqwest::Url> {
    let mut url = reqwest::Url::parse(base_url)
        .with_context(|| format!("invalid download base URL: {base_url}"))?;
    {
        let mut segments = url
            .path_segments_mut()
            .map_err(|()| anyhow::anyhow!("download base URL cannot be a base: {base_url}"))?;
        segments.pop_if_empty();
        for seg in entry.repo.split('/') {
            segments.push(seg);
        }
        segments.push("resolve");
        segments.push(&entry.revision);
        for seg in entry.file.split('/') {
            segments.push(seg);
        }
    }
    Ok(url)
}

fn parse_content_range(value: &str) -> Option<(u64, u64, Option<u64>)> {
    let rest = value.trim().strip_prefix("bytes ")?;
    let (range_part, total_part) = rest.split_once('/')?;
    let (start_str, end_str) = range_part.split_once('-')?;
    let start: u64 = start_str.parse().ok()?;
    let end: u64 = end_str.parse().ok()?;
    if start > end {
        return None;
    }
    let total = if total_part == "*" {
        None
    } else {
        let t: u64 = total_part.parse().ok()?;
        if end >= t {
            return None;
        }
        Some(t)
    };
    Some((start, end, total))
}

async fn pull_model_from(
    models_dir: &Path,
    catalogue: &ModelCatalogue,
    id: &str,
    allow_licence: bool,
    base_url: &str,
    show_progress: bool,
) -> Result<PullOutcome> {
    catalogue.validate()?;
    let entry = catalogue
        .entries
        .iter()
        .find(|e| e.id == id)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "unknown model id '{id}'; run `x0x ai models list` to inspect available models"
            )
        })?;
    entry.validate()?;

    if !entry.shareable_by_default() && !allow_licence {
        anyhow::bail!(
            "model '{}' has licence '{}' (not Apache-2.0 or MIT); re-run with --allow-licence to proceed",
            entry.id,
            entry.licence
        );
    }

    ensure_private_dir(models_dir)?;
    let model_path = resolve_model_path(models_dir, &entry.file)?;
    if let Some(parent) = model_path.parent() {
        ensure_private_dir(parent)?;
    }
    let part_path = part_path_for(&model_path);
    let lock_path = models_lock_path(models_dir);
    let expected = locked_from_entry(entry);

    let lock = read_models_lock(&lock_path)?;
    if lock.entry(&entry.id) == Some(&expected) && model_path.exists() {
        let check_path = model_path.clone();
        let check_expected = expected.clone();
        let verified =
            tokio::task::spawn_blocking(move || verify_model_file(&check_path, &check_expected))
                .await
                .context("model verification task failed")?;
        if verified.is_ok() {
            return Ok(PullOutcome {
                id: entry.id.clone(),
                path: model_path.display().to_string(),
                size_bytes: entry.size_bytes,
                sha256: entry.sha256.clone(),
                licence: entry.licence.clone(),
                shareable: entry.shareable_by_default(),
                resumed: false,
                already_installed: true,
            });
        }
    }

    let existing_len = match tokio::fs::symlink_metadata(&part_path).await {
        Ok(meta) => {
            if !meta.is_file() {
                anyhow::bail!(
                    "refusing to write non-regular staging path {}",
                    part_path.display()
                );
            }
            meta.len()
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => 0,
        Err(source) => {
            return Err(anyhow::anyhow!(
                "failed to inspect staging file {}: {source}",
                part_path.display()
            ));
        }
    };

    if existing_len > entry.size_bytes {
        let _ = tokio::fs::remove_file(&part_path).await;
        anyhow::bail!(
            "staging file {} exceeds expected size ({existing_len} > {} bytes); deleted partial file",
            part_path.display(),
            entry.size_bytes
        );
    }

    let mut resumed = false;
    if existing_len < entry.size_bytes {
        resumed =
            download_to_part(base_url, entry, &part_path, existing_len, show_progress).await?;
    }

    let verify_path = part_path.clone();
    let verify_expected = expected.clone();
    let verify_result =
        tokio::task::spawn_blocking(move || verify_model_file(&verify_path, &verify_expected))
            .await
            .context("model verification task failed")?;
    if let Err(err) = verify_result {
        let _ = tokio::fs::remove_file(&part_path).await;
        return Err(err).context("downloaded model failed verification; deleted partial file");
    }

    tokio::fs::rename(&part_path, &model_path)
        .await
        .with_context(|| {
            format!(
                "failed to move verified model {} to {}",
                part_path.display(),
                model_path.display()
            )
        })?;

    if let Some(parent) = model_path.parent().map(Path::to_path_buf) {
        tokio::task::spawn_blocking(move || sync_directory(&parent))
            .await
            .context("directory sync task failed")?
            .context("failed to fsync model directory after rename")?;
    }

    let lock_path_clone = lock_path.clone();
    let expected_clone = expected.clone();
    tokio::task::spawn_blocking(move || -> Result<()> {
        let mut current = read_models_lock(&lock_path_clone)?;
        if let Some(slot) = current
            .models
            .iter_mut()
            .find(|m| m.id == expected_clone.id)
        {
            *slot = expected_clone;
        } else {
            current.models.push(expected_clone);
        }
        write_models_lock(&lock_path_clone, &current)?;
        Ok(())
    })
    .await
    .context("models.lock update task failed")??;

    Ok(PullOutcome {
        id: entry.id.clone(),
        path: model_path.display().to_string(),
        size_bytes: entry.size_bytes,
        sha256: entry.sha256.clone(),
        licence: entry.licence.clone(),
        shareable: entry.shareable_by_default(),
        resumed,
        already_installed: false,
    })
}

async fn download_to_part(
    base_url: &str,
    entry: &CatalogueEntry,
    part_path: &Path,
    existing_len: u64,
    show_progress: bool,
) -> Result<bool> {
    let url = build_download_url(base_url, entry)?;
    let client = build_http_client(
        base_url,
        reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(30))
            .user_agent("x0x-cli"),
    )
    .context("failed to build model download HTTP client")?;

    let mut request = client.get(url.clone());
    if existing_len > 0 {
        request = request.header(RANGE, format!("bytes={existing_len}-"));
    }

    let mut resp = request
        .send()
        .await
        .with_context(|| format!("failed to download {url}"))?;
    let status = resp.status();

    let (mut file, mut downloaded, resumed) = match status {
        StatusCode::PARTIAL_CONTENT if existing_len > 0 => {
            if let Some(raw_cr) = resp.headers().get(CONTENT_RANGE) {
                let parsed = raw_cr.to_str().ok().and_then(parse_content_range);
                let Some((start, end, total)) = parsed else {
                    let _ = tokio::fs::remove_file(part_path).await;
                    anyhow::bail!(
                        "invalid Content-Range header on 206 response; deleted partial file"
                    );
                };
                if start != existing_len
                    || end.saturating_add(1) != entry.size_bytes
                    || total.is_some_and(|t| t != entry.size_bytes)
                {
                    let _ = tokio::fs::remove_file(part_path).await;
                    anyhow::bail!(
                        "unexpected Content-Range ({start}-{end}/{total:?}) for expected {} bytes from offset {existing_len}; deleted partial file",
                        entry.size_bytes
                    );
                }
            }
            if let Some(cl) = resp.content_length() {
                if existing_len.checked_add(cl) != Some(entry.size_bytes) {
                    let _ = tokio::fs::remove_file(part_path).await;
                    anyhow::bail!(
                        "partial response length mismatch (offset {existing_len} + {cl} != {}); deleted partial file",
                        entry.size_bytes
                    );
                }
            }
            let mut file = tokio::fs::OpenOptions::new()
                .write(true)
                .open(part_path)
                .await
                .with_context(|| format!("failed to open {} for resume", part_path.display()))?;
            let end_pos = file.seek(SeekFrom::End(0)).await?;
            if end_pos != existing_len {
                drop(file);
                let _ = tokio::fs::remove_file(part_path).await;
                anyhow::bail!(
                    "staging file length changed concurrently ({end_pos} != {existing_len}); deleted partial file"
                );
            }
            (file, existing_len, true)
        }
        StatusCode::OK => {
            if let Some(cl) = resp.content_length() {
                if cl != entry.size_bytes {
                    let _ = tokio::fs::remove_file(part_path).await;
                    anyhow::bail!(
                        "server reported Content-Length {cl}, expected {} bytes; deleted partial file",
                        entry.size_bytes
                    );
                }
            }
            let file = open_part_truncated(part_path).await?;
            (file, 0, false)
        }
        StatusCode::RANGE_NOT_SATISFIABLE => {
            let _ = tokio::fs::remove_file(part_path).await;
            anyhow::bail!(
                "server returned HTTP 416 Range Not Satisfiable for offset {existing_len}; deleted partial file"
            );
        }
        other => {
            anyhow::bail!("model download from {url} failed with HTTP {other}");
        }
    };

    let mut last_progress = Instant::now();
    let mut printed_progress = false;
    while let Some(chunk) = resp
        .chunk()
        .await
        .with_context(|| format!("stream interrupted while downloading {}", entry.id))?
    {
        let next_total = downloaded.checked_add(chunk.len() as u64);
        if next_total.is_none_or(|n| n > entry.size_bytes) {
            drop(file);
            let _ = tokio::fs::remove_file(part_path).await;
            if printed_progress {
                eprintln!();
            }
            anyhow::bail!(
                "downloaded bytes exceed catalogue size ({} bytes); deleted partial file",
                entry.size_bytes
            );
        }
        file.write_all(&chunk)
            .await
            .with_context(|| format!("failed writing chunk to {}", part_path.display()))?;
        downloaded += chunk.len() as u64;

        if show_progress
            && (last_progress.elapsed() >= PROGRESS_INTERVAL || downloaded == entry.size_bytes)
        {
            emit_progress(&entry.id, downloaded, entry.size_bytes);
            printed_progress = true;
            last_progress = Instant::now();
        }
    }

    file.flush().await?;
    file.sync_all().await?;
    drop(file);

    if show_progress {
        if !printed_progress {
            emit_progress(&entry.id, downloaded, entry.size_bytes);
        }
        eprintln!();
    }

    if downloaded != entry.size_bytes {
        let _ = tokio::fs::remove_file(part_path).await;
        anyhow::bail!(
            "downloaded size mismatch for '{}': expected {} bytes, received {downloaded} bytes; deleted partial file",
            entry.id,
            entry.size_bytes
        );
    }

    Ok(resumed)
}

async fn open_part_truncated(part_path: &Path) -> Result<tokio::fs::File> {
    let mut opts = tokio::fs::OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    opts.mode(0o600);
    opts.open(part_path)
        .await
        .with_context(|| format!("failed to create staging file {}", part_path.display()))
}

fn remove_model(models_dir: &Path, id: &str) -> Result<RemoveOutcome> {
    let lock_path = models_lock_path(models_dir);
    let mut lock = read_models_lock(&lock_path)?;
    let Some(pos) = lock.models.iter().position(|m| m.id == id) else {
        anyhow::bail!("model '{id}' is not installed (not found in models.lock)");
    };
    let locked = lock.models[pos].clone();
    let model_path = resolve_model_path(models_dir, &locked.file)?;
    let part_path = part_path_for(&model_path);

    let file_existed = match std::fs::remove_file(&model_path) {
        Ok(()) => true,
        Err(err) if err.kind() == io::ErrorKind::NotFound => false,
        Err(source) => {
            return Err(anyhow::anyhow!(
                "failed to remove {}: {source}",
                model_path.display()
            ));
        }
    };

    if let Err(err) = std::fs::remove_file(&part_path) {
        if err.kind() != io::ErrorKind::NotFound {
            return Err(anyhow::anyhow!(
                "failed to remove staging file {}: {err}",
                part_path.display()
            ));
        }
    }

    cleanup_empty_subdirs(models_dir, model_path.parent());

    lock.models.remove(pos);
    write_models_lock(&lock_path, &lock)?;

    Ok(RemoveOutcome {
        id: locked.id,
        file: locked.file,
        file_existed,
    })
}

fn cleanup_empty_subdirs(models_dir: &Path, start: Option<&Path>) {
    let mut current = start;
    while let Some(dir) = current {
        if dir == models_dir || !dir.starts_with(models_dir) {
            break;
        }
        if std::fs::remove_dir(dir).is_err() {
            break;
        }
        current = dir.parent();
    }
}

async fn verify_models(models_dir: &Path, id: Option<&str>) -> Result<Vec<VerifyOutcome>> {
    let lock_path = models_lock_path(models_dir);
    let lock = read_models_lock(&lock_path)?;

    let targets: Vec<LockedModel> = match id {
        Some(target_id) => {
            let Some(locked) = lock.entry(target_id) else {
                anyhow::bail!("model '{target_id}' is not installed (not found in models.lock)");
            };
            vec![locked.clone()]
        }
        None => lock.models.clone(),
    };

    let mut results = Vec::with_capacity(targets.len());
    for locked in targets {
        let model_path = resolve_model_path(models_dir, &locked.file)?;
        let expected = locked.clone();
        let outcome =
            tokio::task::spawn_blocking(move || verify_model_file(&model_path, &expected))
                .await
                .context("model verification task failed")?;
        match outcome {
            Ok(()) => results.push(VerifyOutcome {
                id: locked.id,
                file: locked.file,
                ok: true,
                error: None,
            }),
            Err(err) => results.push(VerifyOutcome {
                id: locked.id,
                file: locked.file,
                ok: false,
                error: Some(err.to_string()),
            }),
        }
    }
    Ok(results)
}

fn emit_progress(id: &str, downloaded: u64, total: u64) {
    let pct = if total == 0 {
        100.0
    } else {
        (downloaded as f64 / total as f64) * 100.0
    };
    eprint!(
        "\rpulling {id}: {}/{} ({pct:.1}%)",
        format_bytes(downloaded),
        format_bytes(total)
    );
    let _ = io::stderr().flush();
}

fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.1} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use sha2::{Digest, Sha256};
    use tempfile::TempDir;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use x0x_api::ai_catalogue::MODEL_CATALOGUE_SCHEMA;

    use super::*;

    #[derive(Clone, Copy)]
    enum ServerMode {
        /// Normal HTTP server supporting 206 Partial Content for Range requests.
        RangeAware,
        /// Server that ignores Range headers and always answers 200 OK with full payload.
        IgnoreRange,
        /// Server that flips a byte in the response payload (tampered artifact).
        TamperedByte,
        /// Server that streams extra bytes beyond expected size_bytes.
        OversizedStream,
        /// Server that responds 206 with a mismatched Content-Range start offset.
        BadContentRange,
    }

    struct MockServer {
        base_url: String,
        recorded_ranges: Arc<Mutex<Vec<Option<String>>>>,
        recorded_paths: Arc<Mutex<Vec<String>>>,
        handle: tokio::task::JoinHandle<()>,
    }

    impl Drop for MockServer {
        fn drop(&mut self) {
            self.handle.abort();
        }
    }

    async fn start_mock_server(payload: Vec<u8>, mode: ServerMode) -> MockServer {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let recorded_ranges = Arc::new(Mutex::new(Vec::new()));
        let recorded_paths = Arc::new(Mutex::new(Vec::new()));
        let ranges_ref = Arc::clone(&recorded_ranges);
        let paths_ref = Arc::clone(&recorded_paths);

        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let data = payload.clone();
                let ranges = Arc::clone(&ranges_ref);
                let paths = Arc::clone(&paths_ref);

                tokio::spawn(async move {
                    let mut req_buf = vec![0u8; 8192];
                    let n = match stream.read(&mut req_buf).await {
                        Ok(n) if n > 0 => n,
                        _ => return,
                    };
                    let req_text = String::from_utf8_lossy(&req_buf[..n]);
                    let mut lines = req_text.lines();
                    let first = lines.next().unwrap_or_default();
                    let path = first
                        .split_whitespace()
                        .nth(1)
                        .unwrap_or_default()
                        .to_string();
                    paths.lock().unwrap().push(path);

                    let range_hdr = lines.find_map(|line| {
                        let (k, v) = line.split_once(':')?;
                        k.eq_ignore_ascii_case("range")
                            .then(|| v.trim().to_string())
                    });
                    ranges.lock().unwrap().push(range_hdr.clone());

                    let response = match mode {
                        ServerMode::RangeAware => {
                            if let Some(range) = range_hdr.and_then(|r| {
                                r.strip_prefix("bytes=")
                                    .and_then(|s| s.strip_suffix('-'))
                                    .and_then(|s| s.parse::<usize>().ok())
                            }) {
                                if range < data.len() {
                                    let slice = &data[range..];
                                    let end = data.len() - 1;
                                    let head = format!(
                                        "HTTP/1.1 206 Partial Content\r\n\
                                         Content-Length: {}\r\n\
                                         Content-Range: bytes {range}-{end}/{}\r\n\
                                         Connection: close\r\n\r\n",
                                        slice.len(),
                                        data.len()
                                    );
                                    let mut out = head.into_bytes();
                                    out.extend_from_slice(slice);
                                    out
                                } else {
                                    b"HTTP/1.1 416 Range Not Satisfiable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()
                                }
                            } else {
                                let head = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                    data.len()
                                );
                                let mut out = head.into_bytes();
                                out.extend_from_slice(&data);
                                out
                            }
                        }
                        ServerMode::IgnoreRange => {
                            let head = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                data.len()
                            );
                            let mut out = head.into_bytes();
                            out.extend_from_slice(&data);
                            out
                        }
                        ServerMode::TamperedByte => {
                            let mut bad = data.clone();
                            if let Some(last) = bad.last_mut() {
                                *last ^= 0xff;
                            }
                            let head = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                bad.len()
                            );
                            let mut out = head.into_bytes();
                            out.extend_from_slice(&bad);
                            out
                        }
                        ServerMode::OversizedStream => {
                            let mut extra = data.clone();
                            extra.extend_from_slice(b"extra-bytes");
                            let head = "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".to_string();
                            let mut out = head.into_bytes();
                            out.extend_from_slice(&extra);
                            out
                        }
                        ServerMode::BadContentRange => {
                            let head = format!(
                                "HTTP/1.1 206 Partial Content\r\n\
                                 Content-Length: {}\r\n\
                                 Content-Range: bytes 0-{}/{}\r\n\
                                 Connection: close\r\n\r\n",
                                data.len(),
                                data.len() - 1,
                                data.len()
                            );
                            let mut out = head.into_bytes();
                            out.extend_from_slice(&data);
                            out
                        }
                    };

                    let _ = stream.write_all(&response).await;
                    let _ = stream.shutdown().await;
                });
            }
        });

        MockServer {
            base_url: format!("http://{addr}"),
            recorded_ranges,
            recorded_paths,
            handle,
        }
    }

    fn fake_catalogue(payload: &[u8], file: &str, licence: &str) -> ModelCatalogue {
        let sha256 = hex::encode(Sha256::digest(payload));
        ModelCatalogue {
            schema: MODEL_CATALOGUE_SCHEMA,
            issued_at: 1_796_774_400,
            entries: vec![CatalogueEntry {
                id: "tiny-fake-model".to_string(),
                tier: MemoryTier::Helper,
                repo: "saorsa-test/Tiny-Fake-GGUF".to_string(),
                revision: "3885219b6810b007914f3a7950a8d1b469d598a5".to_string(),
                file: file.to_string(),
                size_bytes: payload.len() as u64,
                sha256,
                licence: licence.to_string(),
                base_model: "saorsa-test/Tiny-Fake".to_string(),
            }],
        }
    }

    fn sample_payload() -> Vec<u8> {
        (0..150_000).map(|i| ((i * 31 + 7) % 251) as u8).collect()
    }

    #[test]
    fn parse_content_range_valid_and_invalid() {
        assert_eq!(
            parse_content_range("bytes 100-199/200"),
            Some((100, 199, Some(200)))
        );
        assert_eq!(parse_content_range("bytes 0-9/*"), Some((0, 9, None)));
        assert_eq!(parse_content_range("items 0-9/10"), None);
        assert_eq!(parse_content_range("bytes 10-5/20"), None);
        assert_eq!(parse_content_range("bytes 0-10/10"), None);
    }

    #[tokio::test]
    async fn pull_succeeds_records_lock_sets_0700_dirs_and_lists_installed() {
        let dir = TempDir::new().unwrap();
        let models_dir = dir.path().join("models");
        let payload = sample_payload();
        let cat = fake_catalogue(&payload, "nested/tiny.gguf", "Apache-2.0");
        let server = start_mock_server(payload.clone(), ServerMode::RangeAware).await;

        let before = list_models(&models_dir, &cat).unwrap();
        assert_eq!(before.len(), 1);
        assert!(!before[0].installed);
        assert!(!before[0].verified);
        assert_eq!(before[0].state, "available");

        let outcome = pull_model_from(
            &models_dir,
            &cat,
            "tiny-fake-model",
            false,
            &server.base_url,
            false,
        )
        .await
        .unwrap();
        assert!(!outcome.resumed);
        assert!(!outcome.already_installed);

        let paths = server.recorded_paths.lock().unwrap().clone();
        assert_eq!(
            paths,
            vec!["/saorsa-test/Tiny-Fake-GGUF/resolve/3885219b6810b007914f3a7950a8d1b469d598a5/nested/tiny.gguf"]
        );

        let model_path = models_dir.join("nested/tiny.gguf");
        assert_eq!(std::fs::read(&model_path).unwrap(), payload);
        assert!(!part_path_for(&model_path).exists());

        let lock = read_models_lock(&models_lock_path(&models_dir)).unwrap();
        assert_eq!(lock.models.len(), 1);
        assert_eq!(
            lock.entry("tiny-fake-model").unwrap().sha256,
            outcome.sha256
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let root_mode = std::fs::metadata(&models_dir).unwrap().permissions().mode() & 0o777;
            let sub_mode = std::fs::metadata(models_dir.join("nested"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(root_mode, 0o700);
            assert_eq!(sub_mode, 0o700);
        }

        let after = list_models(&models_dir, &cat).unwrap();
        assert!(after[0].installed);
        assert!(after[0].verified);
        assert_eq!(after[0].state, "installed");

        // Second pull is idempotent and does not hit the server again.
        let second = pull_model_from(
            &models_dir,
            &cat,
            "tiny-fake-model",
            false,
            &server.base_url,
            false,
        )
        .await
        .unwrap();
        assert!(second.already_installed);
        assert_eq!(server.recorded_paths.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn pull_tampered_bytes_fails_closed_with_no_file_or_lock_entry() {
        let dir = TempDir::new().unwrap();
        let models_dir = dir.path().join("models");
        let payload = sample_payload();
        let cat = fake_catalogue(&payload, "tiny.gguf", "Apache-2.0");
        let server = start_mock_server(payload, ServerMode::TamperedByte).await;

        let err = pull_model_from(
            &models_dir,
            &cat,
            "tiny-fake-model",
            false,
            &server.base_url,
            false,
        )
        .await
        .unwrap_err();
        assert!(
            format!("{err:#}").contains("SHA-256 mismatch"),
            "unexpected error: {err:#}"
        );

        let model_path = models_dir.join("tiny.gguf");
        assert!(!model_path.exists());
        assert!(!part_path_for(&model_path).exists());
        let lock = read_models_lock(&models_lock_path(&models_dir)).unwrap();
        assert!(lock.models.is_empty());
    }

    #[tokio::test]
    async fn pull_oversized_stream_aborts_and_deletes_part() {
        let dir = TempDir::new().unwrap();
        let models_dir = dir.path().join("models");
        let payload = sample_payload();
        let cat = fake_catalogue(&payload, "tiny.gguf", "Apache-2.0");
        let server = start_mock_server(payload, ServerMode::OversizedStream).await;

        let err = pull_model_from(
            &models_dir,
            &cat,
            "tiny-fake-model",
            false,
            &server.base_url,
            false,
        )
        .await
        .unwrap_err();
        assert!(
            format!("{err:#}").contains("exceed catalogue size"),
            "unexpected error: {err:#}"
        );
        let model_path = models_dir.join("tiny.gguf");
        assert!(!model_path.exists());
        assert!(!part_path_for(&model_path).exists());
    }

    #[tokio::test]
    async fn pull_resumes_existing_part_with_range_header() {
        let dir = TempDir::new().unwrap();
        let models_dir = dir.path().join("models");
        ensure_private_dir(&models_dir).unwrap();
        let payload = sample_payload();
        let cat = fake_catalogue(&payload, "tiny.gguf", "Apache-2.0");
        let model_path = models_dir.join("tiny.gguf");
        let part_path = part_path_for(&model_path);

        let split_at = 42_000;
        std::fs::write(&part_path, &payload[..split_at]).unwrap();

        let server = start_mock_server(payload.clone(), ServerMode::RangeAware).await;
        let outcome = pull_model_from(
            &models_dir,
            &cat,
            "tiny-fake-model",
            false,
            &server.base_url,
            false,
        )
        .await
        .unwrap();
        assert!(outcome.resumed);
        assert_eq!(
            server.recorded_ranges.lock().unwrap().as_slice(),
            &[Some(format!("bytes={split_at}-"))]
        );
        assert_eq!(std::fs::read(&model_path).unwrap(), payload);
        assert!(!part_path.exists());
    }

    #[tokio::test]
    async fn pull_restarts_cleanly_when_server_ignores_range() {
        let dir = TempDir::new().unwrap();
        let models_dir = dir.path().join("models");
        ensure_private_dir(&models_dir).unwrap();
        let payload = sample_payload();
        let cat = fake_catalogue(&payload, "tiny.gguf", "Apache-2.0");
        let model_path = models_dir.join("tiny.gguf");
        let part_path = part_path_for(&model_path);

        // Pre-populate stale partial bytes; 200 OK must truncate and restart cleanly from 0.
        std::fs::write(&part_path, &payload[..25_000]).unwrap();

        let server = start_mock_server(payload.clone(), ServerMode::IgnoreRange).await;
        let outcome = pull_model_from(
            &models_dir,
            &cat,
            "tiny-fake-model",
            false,
            &server.base_url,
            false,
        )
        .await
        .unwrap();
        assert!(!outcome.resumed);
        assert_eq!(
            server.recorded_ranges.lock().unwrap().as_slice(),
            &[Some("bytes=25000-".to_string())]
        );
        assert_eq!(std::fs::read(&model_path).unwrap(), payload);
        assert!(!part_path.exists());
    }

    #[tokio::test]
    async fn pull_rejects_mismatched_content_range_on_206() {
        let dir = TempDir::new().unwrap();
        let models_dir = dir.path().join("models");
        ensure_private_dir(&models_dir).unwrap();
        let payload = sample_payload();
        let cat = fake_catalogue(&payload, "tiny.gguf", "Apache-2.0");
        let part_path = part_path_for(&models_dir.join("tiny.gguf"));
        std::fs::write(&part_path, &payload[..10_000]).unwrap();

        let server = start_mock_server(payload, ServerMode::BadContentRange).await;
        let err = pull_model_from(
            &models_dir,
            &cat,
            "tiny-fake-model",
            false,
            &server.base_url,
            false,
        )
        .await
        .unwrap_err();
        assert!(
            format!("{err:#}").contains("Content-Range"),
            "unexpected error: {err:#}"
        );
        assert!(!part_path.exists());
    }

    #[tokio::test]
    async fn pull_enforces_allow_licence_for_non_apache_mit() {
        let dir = TempDir::new().unwrap();
        let models_dir = dir.path().join("models");
        let payload = sample_payload();
        let cat = fake_catalogue(&payload, "gemma.gguf", "Gemma");
        let server = start_mock_server(payload.clone(), ServerMode::RangeAware).await;

        let refused = pull_model_from(
            &models_dir,
            &cat,
            "tiny-fake-model",
            false,
            &server.base_url,
            false,
        )
        .await
        .unwrap_err();
        assert!(
            format!("{refused:#}").contains("--allow-licence"),
            "unexpected error: {refused:#}"
        );
        assert!(server.recorded_paths.lock().unwrap().is_empty());
        assert!(!models_dir.join("gemma.gguf").exists());

        let accepted = pull_model_from(
            &models_dir,
            &cat,
            "tiny-fake-model",
            true,
            &server.base_url,
            false,
        )
        .await
        .unwrap();
        assert!(!accepted.shareable);
        assert_eq!(accepted.licence, "Gemma");
        assert_eq!(
            std::fs::read(models_dir.join("gemma.gguf")).unwrap(),
            payload
        );
    }

    #[tokio::test]
    async fn rm_removes_file_and_lock_entry() {
        let dir = TempDir::new().unwrap();
        let models_dir = dir.path().join("models");
        let payload = sample_payload();
        let cat = fake_catalogue(&payload, "sub/tiny.gguf", "MIT");
        let server = start_mock_server(payload, ServerMode::RangeAware).await;

        pull_model_from(
            &models_dir,
            &cat,
            "tiny-fake-model",
            false,
            &server.base_url,
            false,
        )
        .await
        .unwrap();

        let model_path = models_dir.join("sub/tiny.gguf");
        assert!(model_path.exists());

        let removed = remove_model(&models_dir, "tiny-fake-model").unwrap();
        assert!(removed.file_existed);
        assert_eq!(removed.id, "tiny-fake-model");
        assert!(!model_path.exists());
        assert!(!models_dir.join("sub").exists());

        let lock = read_models_lock(&models_lock_path(&models_dir)).unwrap();
        assert!(lock.models.is_empty());

        assert!(remove_model(&models_dir, "tiny-fake-model").is_err());
    }

    #[tokio::test]
    async fn verify_passes_clean_file_and_detects_modified_file() {
        let dir = TempDir::new().unwrap();
        let models_dir = dir.path().join("models");
        let payload = sample_payload();
        let cat = fake_catalogue(&payload, "tiny.gguf", "Apache-2.0");
        let server = start_mock_server(payload.clone(), ServerMode::RangeAware).await;

        pull_model_from(
            &models_dir,
            &cat,
            "tiny-fake-model",
            false,
            &server.base_url,
            false,
        )
        .await
        .unwrap();

        let ok_all = verify_models(&models_dir, None).await.unwrap();
        assert_eq!(ok_all.len(), 1);
        assert!(ok_all[0].ok);

        let ok_one = verify_models(&models_dir, Some("tiny-fake-model"))
            .await
            .unwrap();
        assert_eq!(ok_one.len(), 1);
        assert!(ok_one[0].ok);

        let mut modified = payload;
        modified[1234] ^= 0x42;
        std::fs::write(models_dir.join("tiny.gguf"), &modified).unwrap();

        let bad = verify_models(&models_dir, None).await.unwrap();
        assert_eq!(bad.len(), 1);
        assert!(!bad[0].ok);
        assert!(bad[0]
            .error
            .as_deref()
            .unwrap_or_default()
            .contains("SHA-256 mismatch"));

        assert!(models_verify(&models_dir, None, OutputFormat::Json)
            .await
            .is_err());
    }

    #[tokio::test]
    async fn pull_corrupted_preexisting_part_fails_closed_and_deletes_part() {
        let dir = TempDir::new().unwrap();
        let models_dir = dir.path().join("models");
        ensure_private_dir(&models_dir).unwrap();
        let payload = sample_payload();
        let cat = fake_catalogue(&payload, "tiny.gguf", "Apache-2.0");
        let model_path = models_dir.join("tiny.gguf");
        let part_path = part_path_for(&model_path);

        let mut bad_prefix = payload[..30_000].to_vec();
        bad_prefix[100] ^= 0xff;
        std::fs::write(&part_path, &bad_prefix).unwrap();

        let server = start_mock_server(payload, ServerMode::RangeAware).await;
        let err = pull_model_from(
            &models_dir,
            &cat,
            "tiny-fake-model",
            false,
            &server.base_url,
            false,
        )
        .await
        .unwrap_err();
        assert!(
            format!("{err:#}").contains("SHA-256 mismatch"),
            "unexpected error: {err:#}"
        );
        assert!(!model_path.exists());
        assert!(!part_path.exists());
        assert!(read_models_lock(&models_lock_path(&models_dir))
            .unwrap()
            .models
            .is_empty());
    }

    #[tokio::test]
    async fn pull_oversized_preexisting_part_fails_closed_and_deletes_part() {
        let dir = TempDir::new().unwrap();
        let models_dir = dir.path().join("models");
        ensure_private_dir(&models_dir).unwrap();
        let payload = sample_payload();
        let cat = fake_catalogue(&payload, "tiny.gguf", "Apache-2.0");
        let model_path = models_dir.join("tiny.gguf");
        let part_path = part_path_for(&model_path);

        let mut too_big = payload.clone();
        too_big.push(0x99);
        std::fs::write(&part_path, &too_big).unwrap();

        let server = start_mock_server(payload, ServerMode::RangeAware).await;
        let err = pull_model_from(
            &models_dir,
            &cat,
            "tiny-fake-model",
            false,
            &server.base_url,
            false,
        )
        .await
        .unwrap_err();
        assert!(
            format!("{err:#}").contains("exceeds expected size"),
            "unexpected error: {err:#}"
        );
        assert!(!part_path.exists());
        assert!(server.recorded_paths.lock().unwrap().is_empty());
    }
}
