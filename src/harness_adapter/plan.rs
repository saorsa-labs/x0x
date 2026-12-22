//! Pure launch planning for harness wakes (`plan_launch` -> `LaunchPlan`).

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};

use thiserror::Error;

use super::builtin::ForeignTextOnlySpec;
use super::env::{self, EnvPlan};
use super::reply::ReplySource;
use super::ResolvedProfile;

/// Maximum prompt payload size across any transport (128 KiB).
pub(crate) const MAX_PROMPT_BYTES_TOTAL: usize = 128 * 1024;

/// Maximum prompt payload size passed in a single argv element (120 KiB, below Linux 128 KiB limit).
pub(crate) const MAX_PROMPT_BYTES_ARGV: usize = 120 * 1024;

/// File name used inside the per-wake scratch directory for file-based prompt input.
pub(crate) const SCRATCH_PROMPT_FILE: &str = "prompt.txt";

/// File name used inside the per-wake scratch directory for file-based reply capture.
pub(crate) const SCRATCH_REPLY_FILE: &str = "reply.txt";

/// How a resolved profile delivers the prompt to the child CLI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PromptInput {
    /// Pass `<flag> <prompt>` as the final two argv elements.
    Argv {
        /// CLI flag preceding the prompt argument.
        flag: String,
    },
    /// Write prompt bytes to piped stdin, optionally appending a trailing argv token.
    Stdin {
        /// Optional trailing argv token indicating stdin input.
        trailing: Option<String>,
    },
    /// Write prompt bytes to `<scratch>/prompt.txt` and pass `<flag> <path>`.
    File {
        /// CLI flag preceding the prompt file path.
        flag: String,
    },
}

/// Isolation mode for a single wake launch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WakeIsolation<'a> {
    /// Same-owner wake running in the enrolled or default workdir `cwd`.
    SameOwner {
        /// Working directory for the child process.
        cwd: &'a Path,
    },
    /// Cross-owner text-only wake running with tools off, cleared env, and an empty `temp_cwd`.
    CrossOwnerTextOnly {
        /// Verified text-only CLI spec.
        spec: ForeignTextOnlySpec,
        /// Empty per-wake 0700 temporary directory.
        temp_cwd: &'a Path,
    },
}

/// Pure inputs required to build a [`LaunchPlan`].
#[derive(Debug, Clone, Copy)]
pub(crate) struct WakeInputs<'a> {
    /// Resolved absolute path to the child executable.
    pub resolved_bin: &'a Path,
    /// Prompt text to deliver to the child CLI.
    pub prompt: &'a str,
    /// Constructed child `PATH` value, if available.
    pub child_path: Option<&'a OsStr>,
    /// Same-owner or cross-owner isolation mode.
    pub isolation: WakeIsolation<'a>,
    /// Per-wake 0700 scratch directory when `PromptInput::File` or `ReplySource::File` is used.
    pub scratch_dir: Option<&'a Path>,
}

/// Errors returned by [`plan_launch`].
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub(crate) enum PlanError {
    /// Prompt contains NUL or starts with `-`/`@` on an `Argv` transport.
    #[error("invalid prompt: {0}")]
    InvalidPrompt(String),
    /// Prompt exceeds the transport size cap.
    #[error("prompt too large ({actual} bytes > {limit} byte limit)")]
    PromptTooLarge {
        /// Actual byte length of the prompt.
        actual: usize,
        /// Applicable transport cap in bytes.
        limit: usize,
    },
    /// An allowlisted or auth env variable collided with the never-pass scrub list.
    #[error("refusing to pass denied environment variable {0:?}")]
    DeniedEnv(String),
    /// Profile uses a file transport for prompt or reply, but no `scratch_dir` was supplied.
    #[error("scratch directory required for file-based prompt or reply")]
    MissingScratchDir,
    /// Supplied `scratch_dir` overlapped `cwd` or `temp_cwd`.
    #[error("invalid scratch directory: {0}")]
    InvalidScratchDir(String),
    /// Cross-owner launch requested with a spec not carried by the resolved profile.
    #[error("profile does not support the requested cross-owner text-only spec")]
    UnsupportedCrossOwner,
    /// A static config file path in a built-in spec was unsafe or invalid.
    #[error("invalid config path: {0}")]
    InvalidConfigPath(String),
}

impl PlanError {
    /// Audit outcome string recorded when launch planning refuses a wake.
    pub fn audit_outcome(&self) -> &'static str {
        match self {
            Self::InvalidPrompt(_) | Self::PromptTooLarge { .. } => "refused_invalid_prompt",
            Self::DeniedEnv(_) => "refused_denied_env",
            Self::MissingScratchDir | Self::InvalidScratchDir(_) => "refused_invalid_scratch",
            Self::UnsupportedCrossOwner | Self::InvalidConfigPath(_) => "refused_unsupported_cli",
        }
    }
}

/// Complete, pure description of how the supervisor should spawn and capture a child CLI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LaunchPlan {
    /// Executable path passed to `Command::new`.
    pub program: PathBuf,
    /// Exact argv list (not including `argv[0]`).
    pub args: Vec<OsString>,
    /// Working directory set via `Command::current_dir`.
    pub cwd: PathBuf,
    /// Environment plan applied to the child `Command`.
    pub env: EnvPlan,
    /// Bytes to write to piped stdin before closing EOF, if any.
    pub stdin: Option<Vec<u8>>,
    /// Path and bytes of `<scratch>/prompt.txt`, if `PromptInput::File` is used.
    pub prompt_file: Option<(PathBuf, Vec<u8>)>,
    /// How to extract the reply after the child exits 0.
    pub reply_source: ReplySource,
    /// Path of `<scratch>/reply.txt`, if `ReplySource::File` is used.
    pub reply_file: Option<PathBuf>,
    /// Optional `<temp_cwd>/.cfg` directory to create (0700) when isolated config is used.
    pub config_dir: Option<PathBuf>,
    /// Per-wake isolated `HOME` / `XDG_CONFIG_HOME` directories to create (0700) inside `temp_cwd`.
    pub isolated_home_dirs: Vec<PathBuf>,
    /// Minimal config/policy files created (0600) beneath `config_dir`.
    pub config_files: Vec<(PathBuf, Vec<u8>)>,
}

impl LaunchPlan {
    /// Applies argv, cwd, env, and stdin mode to a `tokio::process::Command`.
    pub(crate) fn apply(&self, cmd: &mut tokio::process::Command) {
        cmd.args(&self.args);
        cmd.current_dir(&self.cwd);

        match &self.env {
            EnvPlan::Inherit { set, remove } => {
                for key in remove {
                    cmd.env_remove(key);
                }
                for (k, v) in set {
                    cmd.env(k, v);
                }
            }
            EnvPlan::Cleared { set } => {
                cmd.env_clear();
                for (k, v) in set {
                    cmd.env(k, v);
                }
            }
        }

        if self.stdin.is_some() {
            cmd.stdin(std::process::Stdio::piped());
        } else {
            cmd.stdin(std::process::Stdio::null());
        }
    }

    /// Returns the stdin payload bytes if this plan uses `PromptInput::Stdin`.
    pub(crate) fn stdin_bytes(&self) -> Option<&[u8]> {
        self.stdin.as_deref()
    }

    /// Returns whether this plan requires a per-wake scratch directory.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn needs_scratch(&self) -> bool {
        self.prompt_file.is_some() || self.reply_file.is_some()
    }

    /// Creates isolated home/XDG/config directories (mode `0o700` on Unix) and minimal config
    /// files (mode `0o600`, `create_new(true)`) inside `temp_cwd`, refusing symlinks.
    pub(crate) fn prepare_config_dir(&self) -> std::io::Result<Option<&Path>> {
        use std::io::Write;

        let make_private_dir = |dir: &Path| -> std::io::Result<()> {
            let mut builder = std::fs::DirBuilder::new();
            builder.recursive(false);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder.create(dir)
        };

        for dir in &self.isolated_home_dirs {
            make_private_dir(dir)?;
        }

        let Some(cfg_root) = self.config_dir.as_deref() else {
            if !self.config_files.is_empty() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "config_files specified without config_dir",
                ));
            }
            return Ok(None);
        };
        make_private_dir(cfg_root)?;

        for (path, bytes) in &self.config_files {
            let rel = path.strip_prefix(cfg_root).map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!(
                        "config file {} escapes config_dir {}",
                        path.display(),
                        cfg_root.display()
                    ),
                )
            })?;
            if let Some(parent_rel) = rel.parent() {
                let mut cur = cfg_root.to_path_buf();
                for comp in parent_rel.components() {
                    cur.push(comp);
                    match make_private_dir(&cur) {
                        Ok(()) => {}
                        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                            let meta = std::fs::symlink_metadata(&cur)?;
                            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                                return Err(std::io::Error::new(
                                    std::io::ErrorKind::AlreadyExists,
                                    format!(
                                        "config parent {} is not a real directory",
                                        cur.display()
                                    ),
                                ));
                            }
                        }
                        Err(e) => return Err(e),
                    }
                }
            }
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut file = opts.open(path)?;
            file.write_all(bytes)?;
            file.flush()?;
        }

        Ok(Some(cfg_root))
    }

    /// Creates `<scratch>/prompt.txt` with `create_new(true)` and mode `0o600` on Unix if
    /// `prompt_file` is `Some`.
    pub(crate) fn write_prompt_file(&self) -> std::io::Result<Option<&Path>> {
        use std::io::Write;

        let Some((path, bytes)) = self.prompt_file.as_ref() else {
            return Ok(None);
        };
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(path)?;
        file.write_all(bytes)?;
        file.flush()?;
        Ok(Some(path.as_path()))
    }
}

/// Pure function turning a [`ResolvedProfile`] and [`WakeInputs`] into a [`LaunchPlan`].
///
/// Performs no filesystem or process I/O. `env` is queried only for cross-owner allowlisted
/// environment variables.
pub(crate) fn plan_launch(
    profile: &ResolvedProfile,
    inputs: &WakeInputs<'_>,
    env_lookup: &dyn Fn(&str) -> Option<OsString>,
) -> Result<LaunchPlan, PlanError> {
    if inputs.prompt.contains('\0') {
        return Err(PlanError::InvalidPrompt(
            "prompt contains NUL byte".to_string(),
        ));
    }

    let prompt_bytes = inputs.prompt.len();
    if prompt_bytes > MAX_PROMPT_BYTES_TOTAL {
        return Err(PlanError::PromptTooLarge {
            actual: prompt_bytes,
            limit: MAX_PROMPT_BYTES_TOTAL,
        });
    }

    if matches!(profile.prompt, PromptInput::Argv { .. }) {
        if prompt_bytes > MAX_PROMPT_BYTES_ARGV {
            return Err(PlanError::PromptTooLarge {
                actual: prompt_bytes,
                limit: MAX_PROMPT_BYTES_ARGV,
            });
        }
        if inputs.prompt.starts_with('-') || inputs.prompt.starts_with('@') {
            return Err(PlanError::InvalidPrompt(
                "argv prompt must not start with '-' or '@'".to_string(),
            ));
        }
    }

    let (cwd, env_plan, mode_args, config_dir, isolated_home_dirs, config_files) =
        match inputs.isolation {
            WakeIsolation::SameOwner { cwd } => (
                cwd.to_path_buf(),
                env::same_owner_env(inputs.child_path, &profile.session_marker_env),
                profile.same_owner_args.clone(),
                None,
                Vec::new(),
                Vec::new(),
            ),
            WakeIsolation::CrossOwnerTextOnly { spec, temp_cwd } => {
                if profile.foreign_text_only != Some(spec) {
                    return Err(PlanError::UnsupportedCrossOwner);
                }
                let isolated_home_dirs = if spec.isolate_home {
                    vec![temp_cwd.join(".home"), temp_cwd.join(".xdg")]
                } else {
                    Vec::new()
                };
                let needs_cfg = spec.config_dir_env.is_some()
                    || !spec.config_files.is_empty()
                    || !spec.config_path_flags.is_empty()
                    || !spec.config_file_env.is_empty();
                let cfg_root = needs_cfg.then(|| temp_cwd.join(".cfg"));
                let mut config_files = Vec::with_capacity(spec.config_files.len());
                if let Some(ref root) = cfg_root {
                    for file in spec.config_files {
                        let rel = env::validate_safe_rel_path(file.rel_path)?;
                        config_files.push((root.join(rel), file.contents.as_bytes().to_vec()));
                    }
                }
                let mut mode_args: Vec<String> = spec
                    .tools_off_flags
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect();
                if let Some(ref root) = cfg_root {
                    for flag_entry in spec.config_path_flags {
                        let rel = env::validate_safe_rel_path(flag_entry.rel_path)?;
                        mode_args.push(flag_entry.flag.to_string());
                        mode_args.push(root.join(rel).to_string_lossy().into_owned());
                    }
                }
                (
                    temp_cwd.to_path_buf(),
                    env::cross_owner_env(spec, inputs.child_path, temp_cwd, env_lookup)?,
                    mode_args,
                    cfg_root,
                    isolated_home_dirs,
                    config_files,
                )
            }
        };

    let scratch_dir = if profile.needs_scratch() {
        let scratch = inputs.scratch_dir.ok_or(PlanError::MissingScratchDir)?;
        if scratch.starts_with(&cwd) || cwd.starts_with(scratch) {
            return Err(PlanError::InvalidScratchDir(
                "scratch directory must not equal or nest with working directory".to_string(),
            ));
        }
        Some(scratch)
    } else {
        None
    };

    let mut args: Vec<OsString> = Vec::new();
    for arg in &profile.pre_args {
        args.push(OsString::from(arg));
    }
    for arg in &mode_args {
        args.push(OsString::from(arg));
    }

    let reply_file = match &profile.reply {
        ReplySource::File { flag } => {
            let scratch = scratch_dir.ok_or(PlanError::MissingScratchDir)?;
            let path = scratch.join(SCRATCH_REPLY_FILE);
            args.push(OsString::from(flag));
            args.push(path.as_os_str().to_os_string());
            Some(path)
        }
        ReplySource::Stdout | ReplySource::StdoutJson { .. } => None,
    };

    let mut stdin = None;
    let mut prompt_file = None;
    match &profile.prompt {
        PromptInput::Argv { flag } => {
            args.push(OsString::from(flag));
            args.push(OsString::from(inputs.prompt));
        }
        PromptInput::Stdin { trailing } => {
            if let Some(token) = trailing {
                args.push(OsString::from(token));
            }
            stdin = Some(inputs.prompt.as_bytes().to_vec());
        }
        PromptInput::File { flag } => {
            let scratch = scratch_dir.ok_or(PlanError::MissingScratchDir)?;
            let path = scratch.join(SCRATCH_PROMPT_FILE);
            args.push(OsString::from(flag));
            args.push(path.as_os_str().to_os_string());
            prompt_file = Some((path, inputs.prompt.as_bytes().to_vec()));
        }
    }

    Ok(LaunchPlan {
        program: inputs.resolved_bin.to_path_buf(),
        args,
        cwd,
        env: env_plan,
        stdin,
        prompt_file,
        reply_source: profile.reply.clone(),
        reply_file,
        config_dir,
        isolated_home_dirs,
        config_files,
    })
}
