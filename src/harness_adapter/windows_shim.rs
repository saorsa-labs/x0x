//! Resolves Windows `.cmd`/`.bat` shims to their underlying native executable so
//! argv-based wakes bypass `cmd.exe`.

use std::ffi::{OsStr, OsString};
use std::io::Read;
use std::path::{Component, Path, PathBuf};

use super::env::EnvPlan;
use super::plan::LaunchPlan;

/// Upper bound on shim file size read during resolution (16 KiB).
const MAX_BATCH_SHIM_BYTES: usize = 16 * 1024;

/// Native executable launch resolved from a Windows `.cmd`/`.bat` shim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ResolvedWindowsShim {
    /// Native executable to spawn directly (for example `node.exe` or `Cursor.exe`).
    pub program: PathBuf,
    /// Static arguments prepended before [`LaunchPlan::args`].
    pub prefix_args: Vec<OsString>,
    /// Environment variables required by the shim (only applied on [`EnvPlan::Inherit`]).
    pub env_set: Vec<(OsString, OsString)>,
    /// Environment variables cleared by the shim (only applied on [`EnvPlan::Inherit`]).
    pub env_remove: Vec<OsString>,
}

/// Returns whether `program` has a Windows batch shim extension (`.cmd` or `.bat`).
pub(crate) fn is_windows_batch_shim(program: &Path) -> bool {
    program
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("cmd") || ext.eq_ignore_ascii_case("bat"))
}

fn is_unc_bytes(bytes: &[u8]) -> bool {
    matches!(bytes, [b'\\' | b'/', b'\\' | b'/', ..])
}

fn is_unc_prefix(s: &str) -> bool {
    is_unc_bytes(s.as_bytes())
}

/// Finds `node.exe` on `path_env`, ignoring `.cmd`/`.bat` shims.
pub(crate) fn find_node_exe_in_path(path_env: Option<&OsStr>) -> Option<PathBuf> {
    let raw = path_env?;
    for dir in std::env::split_paths(raw) {
        if dir.as_os_str().is_empty()
            || !dir.is_absolute()
            || is_unc_bytes(dir.as_os_str().as_encoded_bytes())
        {
            continue;
        }
        let candidate = dir.join("node.exe");
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

/// Resolves a Windows `.cmd`/`.bat` shim in `plan` into a direct native executable launch.
///
/// Returns `None` for non-shim executables or when the shim cannot be safely resolved,
/// letting the caller spawn `plan.program` unchanged.
pub(crate) fn resolve_windows_batch_shim_for_plan(
    plan: &LaunchPlan,
) -> Option<ResolvedWindowsShim> {
    if !is_windows_batch_shim(&plan.program) {
        return None;
    }
    let (path_env, allow_env_mutations) = match &plan.env {
        EnvPlan::Inherit { set, remove } => {
            let explicit = set
                .iter()
                .rev()
                .find(|(k, _)| k.to_str().is_some_and(|s| s.eq_ignore_ascii_case("PATH")))
                .map(|(_, v)| v.clone());
            let removed = remove.iter().any(|k| k.eq_ignore_ascii_case("PATH"));
            let path = explicit.or_else(|| {
                if removed {
                    None
                } else {
                    std::env::var_os("PATH")
                }
            });
            (path, true)
        }
        EnvPlan::Cleared { set } => {
            let path = set
                .iter()
                .rev()
                .find(|(k, _)| k.to_str().is_some_and(|s| s.eq_ignore_ascii_case("PATH")))
                .map(|(_, v)| v.clone());
            (path, false)
        }
    };
    resolve_windows_batch_shim(&plan.program, path_env.as_deref(), allow_env_mutations)
}

/// Parses `shim_path` (a `.cmd`/`.bat` file) and resolves its target native `.exe` and prefix args.
pub(crate) fn resolve_windows_batch_shim(
    shim_path: &Path,
    path_env: Option<&OsStr>,
    allow_env_mutations: bool,
) -> Option<ResolvedWindowsShim> {
    if !is_windows_batch_shim(shim_path) {
        return None;
    }
    let shim_dir = shim_path.parent().filter(|p| !p.as_os_str().is_empty())?;
    let content = read_bounded_utf8(shim_path)?;
    let parsed = parse_batch_shim(&content, shim_dir)?;
    if !allow_env_mutations && (!parsed.env_set.is_empty() || !parsed.env_remove.is_empty()) {
        return None;
    }

    let program = match parsed.command.program {
        ShimProgram::NodeAuto => {
            let sibling = shim_dir.join("node.exe");
            if sibling.is_file() {
                sibling
            } else {
                find_node_exe_in_path(path_env)?
            }
        }
        ShimProgram::ExplicitExe(path) => {
            if !path.is_file() || is_windows_batch_shim(&path) {
                return None;
            }
            path
        }
    };

    if let Some(script_idx) = parsed.command.script_arg_index {
        let script = parsed.command.prefix_args.get(script_idx)?;
        if !Path::new(script).is_file() {
            return None;
        }
    }

    Some(ResolvedWindowsShim {
        program,
        prefix_args: parsed.command.prefix_args,
        env_set: parsed.env_set,
        env_remove: parsed.env_remove,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ShimProgram {
    NodeAuto,
    ExplicitExe(PathBuf),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedShimCommand {
    program: ShimProgram,
    prefix_args: Vec<OsString>,
    script_arg_index: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedShim {
    command: ParsedShimCommand,
    env_set: Vec<(OsString, OsString)>,
    env_remove: Vec<OsString>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct BatchToken {
    value: String,
    was_quoted: bool,
}

fn read_bounded_utf8(path: &Path) -> Option<String> {
    let file = std::fs::File::open(path).ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut buf = Vec::new();
    file.take((MAX_BATCH_SHIM_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .ok()?;
    if buf.len() > MAX_BATCH_SHIM_BYTES {
        return None;
    }
    String::from_utf8(buf).ok()
}

fn has_disallowed_control_or_bare_cr(content: &str) -> bool {
    // cmd.exe splits batch lines on Ctrl-Z (0x1A) and strips bare CR (0x0D)
    // before tokenization, unlike Rust's str::lines() and is_ascii_whitespace().
    if content
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\t' | '\r' | '\n'))
    {
        return true;
    }
    let bytes = content.as_bytes();
    bytes
        .iter()
        .enumerate()
        .any(|(i, &b)| b == b'\r' && bytes.get(i + 1) != Some(&b'\n'))
}

fn parse_batch_shim(content: &str, shim_dir: &Path) -> Option<ParsedShim> {
    let content = content.strip_prefix('\u{feff}').unwrap_or(content);
    if has_disallowed_control_or_bare_cr(content) {
        return None;
    }
    let mut saw_dp0_set = false;
    let mut saw_prog_is_node = false;
    let mut env_set: Vec<(OsString, OsString)> = Vec::new();
    let mut env_remove: Vec<OsString> = Vec::new();
    let mut commands: Vec<ParsedShimCommand> = Vec::new();

    for raw_line in content.lines() {
        let unindented = raw_line.trim_ascii_start();
        let statement = unindented
            .strip_prefix('@')
            .unwrap_or(unindented)
            .trim_ascii_start();
        let line = statement.trim_ascii_end();
        if line.is_empty() {
            continue;
        }
        if is_batch_rem(line) || line.starts_with(':') {
            // cmd.exe runs `evil` in `REM & evil`, and expands `%` before it
            // recognises comments, so an expansion can introduce an operator.
            if has_batch_meta(line) || line.contains(['(', ')', '%']) {
                return None;
            }
            continue;
        }
        if strip_ascii_keyword(line, "if").is_some() {
            if is_node_exist_if(line, saw_dp0_set) {
                continue;
            }
            return None;
        }
        if is_ignored_batch_control(line) {
            continue;
        }
        // cmd.exe keeps spaces around the name and value (`SET a =1` sets `a `),
        // but ignores text after a closing quote; only whitespace is accepted there.
        if let Some(rest) = strip_ascii_keyword(statement, "set") {
            let assign = rest
                .strip_prefix('"')
                .and_then(|s| s.trim_ascii_end().strip_suffix('"'))
                .unwrap_or(rest);
            let (name, value) = assign.split_once('=')?;
            if assign
                .chars()
                .any(|c| matches!(c, '&' | '|' | '>' | '<' | '^' | '"' | '(' | ')'))
            {
                return None;
            }
            if name.eq_ignore_ascii_case("dp0") {
                if value.eq_ignore_ascii_case("%~dp0") {
                    saw_dp0_set = true;
                    continue;
                }
                return None;
            }
            if name.eq_ignore_ascii_case("_prog") {
                if is_node_prog_value(value, saw_dp0_set) {
                    saw_prog_is_node = true;
                    continue;
                }
                return None;
            }
            if name.eq_ignore_ascii_case("pathext")
                && value.eq_ignore_ascii_case("%PATHEXT:;.JS;=;%")
            {
                continue;
            }
            if name.eq_ignore_ascii_case("electron_run_as_node") && value == "1" {
                let key = OsString::from("ELECTRON_RUN_AS_NODE");
                if !env_set.iter().any(|(k, _)| k == &key) {
                    env_set.push((key, OsString::from("1")));
                }
                continue;
            }
            if name.eq_ignore_ascii_case("vscode_dev") && value.is_empty() {
                let key = OsString::from("VSCODE_DEV");
                if !env_remove.iter().any(|k| k == &key) {
                    env_remove.push(key);
                }
                continue;
            }
            return None;
        }

        let exec_line = strip_cmd_shim_exec_prefix(line).unwrap_or(line);
        let tokens = tokenize_batch_command(exec_line)?;
        let cmd = parse_exec_command(tokens, shim_dir, saw_dp0_set, saw_prog_is_node)?;
        commands.push(cmd);
    }

    let command = match commands.len() {
        1 => commands.into_iter().next()?,
        2 => {
            let mut iter = commands.into_iter();
            let first = iter.next()?;
            let second = iter.next()?;
            if first.prefix_args != second.prefix_args
                || first.script_arg_index != second.script_arg_index
                || first.script_arg_index.is_none()
            {
                return None;
            }
            let sibling_node = shim_dir.join("node.exe");
            let is_legacy_pair = matches!(
                (&first.program, &second.program),
                (ShimProgram::ExplicitExe(p), ShimProgram::NodeAuto)
                    | (ShimProgram::NodeAuto, ShimProgram::ExplicitExe(p))
                    if p == &sibling_node
            );
            if !is_legacy_pair {
                return None;
            }
            ParsedShimCommand {
                program: ShimProgram::NodeAuto,
                prefix_args: first.prefix_args,
                script_arg_index: first.script_arg_index,
            }
        }
        _ => return None,
    };

    Some(ParsedShim {
        command,
        env_set,
        env_remove,
    })
}

fn parse_exec_command(
    mut tokens: Vec<BatchToken>,
    shim_dir: &Path,
    saw_dp0_set: bool,
    saw_prog_is_node: bool,
) -> Option<ParsedShimCommand> {
    if tokens.len() < 2 {
        return None;
    }
    let last = tokens.pop()?;
    if last.was_quoted || last.value != "%*" {
        return None;
    }
    let [cmd_token, rest_tokens @ ..] = tokens.as_slice() else {
        return None;
    };
    let cmd_token = &cmd_token.value;

    if cmd_token.eq_ignore_ascii_case("%_prog%") {
        if !saw_prog_is_node {
            return None;
        }
        let prefix_args = expand_args(rest_tokens, shim_dir, saw_dp0_set)?;
        if prefix_args.is_empty() {
            return None;
        }
        let script_idx = prefix_args.len() - 1;
        return Some(ParsedShimCommand {
            program: ShimProgram::NodeAuto,
            prefix_args,
            script_arg_index: Some(script_idx),
        });
    }

    if cmd_token.eq_ignore_ascii_case("node") || cmd_token.eq_ignore_ascii_case("node.exe") {
        let prefix_args = expand_args(rest_tokens, shim_dir, saw_dp0_set)?;
        if prefix_args.is_empty() {
            return None;
        }
        let script_idx = prefix_args.len() - 1;
        return Some(ParsedShimCommand {
            program: ShimProgram::NodeAuto,
            prefix_args,
            script_arg_index: Some(script_idx),
        });
    }

    let exe_path = expand_exe_token(cmd_token, shim_dir, saw_dp0_set)?;
    let prefix_args = expand_args(rest_tokens, shim_dir, saw_dp0_set)?;
    let script_arg_index = if is_node_exe_path(&exe_path) {
        if prefix_args.is_empty() {
            return None;
        }
        Some(prefix_args.len() - 1)
    } else {
        None
    };

    Some(ParsedShimCommand {
        program: ShimProgram::ExplicitExe(exe_path),
        prefix_args,
        script_arg_index,
    })
}

fn expand_exe_token(token: &str, shim_dir: &Path, saw_dp0_set: bool) -> Option<PathBuf> {
    let path = if let Some(rel) = strip_dp0_prefix(token, saw_dp0_set) {
        if rel.contains('%') {
            return None;
        }
        join_normalized_rel(shim_dir, rel)?
    } else {
        if token.contains('%') || is_unc_prefix(token) {
            return None;
        }
        let p = PathBuf::from(token);
        if !p.is_absolute() {
            return None;
        }
        p
    };
    let is_exe = path
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"));
    if !is_exe {
        return None;
    }
    if path
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.eq_ignore_ascii_case("cmd.exe"))
    {
        return None;
    }
    Some(path)
}

fn expand_args(tokens: &[BatchToken], shim_dir: &Path, saw_dp0_set: bool) -> Option<Vec<OsString>> {
    let mut out = Vec::with_capacity(tokens.len());
    for tok in tokens {
        if let Some(rel) = strip_dp0_prefix(&tok.value, saw_dp0_set) {
            if rel.contains('%') {
                return None;
            }
            out.push(join_normalized_rel(shim_dir, rel)?.into_os_string());
        } else {
            if tok.value.contains('%') {
                return None;
            }
            out.push(OsString::from(&tok.value));
        }
    }
    Some(out)
}

fn strip_dp0_prefix(s: &str, saw_dp0_set: bool) -> Option<&str> {
    if s.get(..5)
        .is_some_and(|head| head.eq_ignore_ascii_case("%~dp0"))
    {
        return s.get(5..);
    }
    if !saw_dp0_set {
        return None;
    }
    let dp0 = "%dp0%";
    if s.get(..dp0.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(dp0))
    {
        return s.get(dp0.len()..);
    }
    let trimmed_prefix = "%dp0:~0,-1%";
    if s.get(..trimmed_prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(trimmed_prefix))
    {
        let rest = s.get(trimmed_prefix.len()..)?;
        if rest.is_empty() || rest.starts_with(['\\', '/']) {
            return Some(rest);
        }
        return None;
    }
    None
}

fn join_normalized_rel(base: &Path, rel: &str) -> Option<PathBuf> {
    let mut out = base.to_path_buf();
    let mut depth: isize = 0;
    for segment in rel.split(['\\', '/']) {
        match segment {
            "" | "." => {}
            ".." => {
                if depth <= -1 {
                    return None;
                }
                if matches!(out.components().next_back(), Some(Component::Normal(_))) {
                    out.pop();
                    depth -= 1;
                } else {
                    return None;
                }
            }
            other => {
                // Reject Windows drive prefixes and alternate data streams (`C:`, `foo:bar`).
                if other.contains(':') {
                    return None;
                }
                let p = Path::new(other);
                if p.components().any(|c| !matches!(c, Component::Normal(_))) {
                    return None;
                }
                out.push(other);
                depth += 1;
            }
        }
    }
    Some(out)
}

fn is_dp0_node_exe(value: &str, saw_dp0_set: bool) -> bool {
    strip_dp0_prefix(value, saw_dp0_set).is_some_and(|rel| {
        rel.trim_start_matches(['\\', '/'])
            .eq_ignore_ascii_case("node.exe")
    })
}

fn is_node_prog_value(value: &str, saw_dp0_set: bool) -> bool {
    value.eq_ignore_ascii_case("node")
        || value.eq_ignore_ascii_case("node.exe")
        || is_dp0_node_exe(value, saw_dp0_set)
}

fn is_node_exe_path(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.eq_ignore_ascii_case("node.exe"))
}

fn is_batch_rem(line: &str) -> bool {
    line.get(..3)
        .is_some_and(|head| head.eq_ignore_ascii_case("rem"))
        && line
            .as_bytes()
            .get(3)
            .is_none_or(|b| b.is_ascii_whitespace())
}

fn strip_ascii_keyword<'a>(line: &'a str, keyword: &str) -> Option<&'a str> {
    let head = line.get(..keyword.len())?;
    if !head.eq_ignore_ascii_case(keyword) {
        return None;
    }
    let tail = line.get(keyword.len()..)?;
    if !tail.starts_with(|c: char| c.is_ascii_whitespace()) {
        return None;
    }
    Some(tail.trim_ascii_start())
}

fn is_node_exist_if(line: &str, saw_dp0_set: bool) -> bool {
    let Some(rest) = strip_ascii_keyword(line, "if") else {
        return false;
    };
    let Some(rest) = strip_ascii_keyword(rest, "exist") else {
        return false;
    };
    let Some(cond) = rest.strip_suffix('(').map(str::trim_ascii) else {
        return false;
    };
    let unquoted = cond
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(cond);
    is_dp0_node_exe(unquoted, saw_dp0_set)
}

fn has_batch_meta(s: &str) -> bool {
    s.chars().any(|c| matches!(c, '&' | '|' | '>' | '<' | '^'))
}

fn is_ignored_batch_control(line: &str) -> bool {
    if has_batch_meta(line) {
        return false;
    }
    let mut parts = line.split_ascii_whitespace();
    let Some(first) = parts.next() else {
        return true;
    };
    let second = parts.next();
    let third = parts.next();
    if parts.next().is_some() {
        return false;
    }

    if first.eq_ignore_ascii_case("setlocal") || first.eq_ignore_ascii_case("endlocal") {
        return second.is_none();
    }
    if first == ")" {
        return second.is_none()
            || (second.is_some_and(|s| s.eq_ignore_ascii_case("else")) && third == Some("("))
            || (second.is_some_and(|s| s.eq_ignore_ascii_case("else(")) && third.is_none());
    }
    if first.eq_ignore_ascii_case("else") {
        return second == Some("(") && third.is_none();
    }
    if first.eq_ignore_ascii_case("else(") || first.eq_ignore_ascii_case(")else(") {
        return second.is_none();
    }
    if first.eq_ignore_ascii_case("echo") {
        return second
            .is_some_and(|s| s.eq_ignore_ascii_case("off") || s.eq_ignore_ascii_case("on"))
            && third.is_none();
    }
    // cmd.exe expands `%` before parsing, so a GOTO or CALL target containing it
    // can introduce an operator.
    if first.eq_ignore_ascii_case("goto") {
        return second
            .is_some_and(|target| !target.chars().any(|c| matches!(c, '(' | ')' | '"' | '%')))
            && third.is_none();
    }
    if first.eq_ignore_ascii_case("call") {
        return second.is_some_and(|target| {
            target.starts_with(':') && !target.chars().any(|c| matches!(c, '(' | ')' | '"' | '%'))
        }) && third.is_none();
    }
    if first.eq_ignore_ascii_case("exit") {
        let valid_code = third.is_none_or(|code| {
            code.eq_ignore_ascii_case("%errorlevel%")
                || (!code.is_empty() && code.bytes().all(|b| b.is_ascii_digit()))
        });
        return second.is_some_and(|s| s.eq_ignore_ascii_case("/b")) && valid_code;
    }
    false
}

/// Strips the standard npm `cmd-shim` tail prefix
/// (`endLocal & goto #_undefined_# 2>NUL || title %COMSPEC% & `).
fn strip_cmd_shim_exec_prefix(line: &str) -> Option<&str> {
    const TOKENS: [&str; 9] = [
        "endlocal",
        "&",
        "goto",
        "#_undefined_#",
        "2>nul",
        "||",
        "title",
        "%comspec%",
        "&",
    ];
    let mut rest = line;
    for tok in TOKENS {
        let trimmed = rest.trim_start_matches(|c: char| c.is_ascii_whitespace());
        let head = trimmed.get(..tok.len())?;
        if !head.eq_ignore_ascii_case(tok) {
            return None;
        }
        let after = trimmed.get(tok.len()..)?;
        // Require whitespace or operator boundary after word tokens.
        if tok.chars().all(|c| c.is_ascii_alphanumeric())
            && after
                .chars()
                .next()
                .is_some_and(|c| !c.is_ascii_whitespace() && !matches!(c, '&' | '|'))
        {
            return None;
        }
        rest = after;
    }
    let tail = rest.trim_start_matches(|c: char| c.is_ascii_whitespace());
    (!tail.is_empty()).then_some(tail)
}

fn tokenize_batch_command(line: &str) -> Option<Vec<BatchToken>> {
    let mut tokens = Vec::new();
    let mut chars = line.chars().peekable();
    while let Some(&ch) = chars.peek() {
        if ch.is_ascii_whitespace() {
            chars.next();
            continue;
        }
        let mut value = String::new();
        let mut in_quotes = false;
        let mut was_quoted = false;
        for ch in chars.by_ref() {
            if ch == '"' {
                in_quotes = !in_quotes;
                if in_quotes {
                    was_quoted = true;
                }
                continue;
            }
            if !in_quotes && ch.is_ascii_whitespace() {
                break;
            }
            if !in_quotes && matches!(ch, '&' | '|' | '>' | '<' | '^' | '(' | ')') {
                return None;
            }
            value.push(ch);
        }
        if in_quotes {
            return None;
        }
        tokens.push(BatchToken { value, was_quoted });
    }
    Some(tokens)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn touch(path: &Path) {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(path, "").unwrap();
    }

    #[test]
    fn resolves_modern_npm_cmd_shim_using_path_and_sibling_node() {
        let dir = tempfile::tempdir().unwrap();
        let npm_dir = dir.path().join("npm");
        let node_dir = dir.path().join("nodejs");
        let shim = npm_dir.join("claude.cmd");
        let script = npm_dir.join("node_modules/@anthropic-ai/claude-code/cli.js");
        let path_node = node_dir.join("node.exe");
        touch(&script);
        touch(&path_node);

        std::fs::write(
            &shim,
            "@ECHO off\r\n\
             GOTO start\r\n\
             :find_dp0\r\n\
             SET dp0=%~dp0\r\n\
             EXIT /b\r\n\
             :start\r\n\
             SETLOCAL\r\n\
             CALL :find_dp0\r\n\
             \r\n\
             IF EXIST \"%dp0%\\node.exe\" (\r\n\
               SET \"_prog=%dp0%\\node.exe\"\r\n\
             ) ELSE (\r\n\
               SET \"_prog=node\"\r\n\
               SET PATHEXT=%PATHEXT:;.JS;=;%\r\n\
             )\r\n\
             \r\n\
             endLocal & goto #_undefined_# 2>NUL || title %COMSPEC% & \"%_prog%\" --no-deprecation \"%dp0%\\node_modules\\@anthropic-ai\\claude-code\\cli.js\" %*\r\n",
        )
        .unwrap();

        let path_env = std::env::join_paths([&node_dir]).unwrap();
        let resolved = resolve_windows_batch_shim(&shim, Some(&path_env), false).unwrap();
        assert_eq!(resolved.program, path_node);
        assert_eq!(
            resolved.prefix_args,
            vec![
                OsString::from("--no-deprecation"),
                script.clone().into_os_string()
            ]
        );
        assert!(resolved.env_set.is_empty());
        assert!(resolved.env_remove.is_empty());

        let sibling_node = npm_dir.join("node.exe");
        touch(&sibling_node);
        let resolved_sibling = resolve_windows_batch_shim(&shim, Some(&path_env), false).unwrap();
        assert_eq!(resolved_sibling.program, sibling_node);
        assert_eq!(
            resolved_sibling.prefix_args,
            vec![OsString::from("--no-deprecation"), script.into_os_string()]
        );
    }

    #[test]
    fn resolves_legacy_npm_cmd_shim_and_dp0_variants() {
        let dir = tempfile::tempdir().unwrap();
        let npm_dir = dir.path().join("npm");
        let node_dir = dir.path().join("nodejs");
        let shim = npm_dir.join("gemini.bat");
        let script = npm_dir.join("node_modules/@google/gemini-cli/dist/index.js");
        let path_node = node_dir.join("node.exe");
        touch(&script);
        touch(&path_node);

        std::fs::write(
            &shim,
            "@IF EXIST \"%~dp0\\node.exe\" (\r\n\
               \"%~dp0\\node.exe\"  \"%~dp0\\node_modules\\@google\\gemini-cli\\dist\\index.js\" %*\r\n\
             ) ELSE (\r\n\
               @SETLOCAL\r\n\
               @SET PATHEXT=%PATHEXT:;.JS;=;%\r\n\
               node  \"%~dp0\\node_modules\\@google\\gemini-cli\\dist\\index.js\" %*\r\n\
             )\r\n",
        )
        .unwrap();

        let path_env = std::env::join_paths([&node_dir]).unwrap();
        let resolved = resolve_windows_batch_shim(&shim, Some(&path_env), false).unwrap();
        assert_eq!(resolved.program, path_node);
        assert_eq!(resolved.prefix_args, vec![script.clone().into_os_string()]);

        let spaced_script = dir.path().join("pkg dir/cli.mjs");
        touch(&spaced_script);
        let simple_shim = npm_dir.join("pi.cmd");
        std::fs::write(
            &simple_shim,
            "@echo off\r\nnode \"%~dp0..\\pkg dir\\cli.mjs\" %*\r\n",
        )
        .unwrap();
        let resolved_simple =
            resolve_windows_batch_shim(&simple_shim, Some(&path_env), false).unwrap();
        assert_eq!(resolved_simple.program, path_node);
        assert_eq!(
            resolved_simple.prefix_args,
            vec![spaced_script.into_os_string()]
        );

        let slice_shim = npm_dir.join("omp.cmd");
        std::fs::write(
            &slice_shim,
            "@echo off\r\nSET dp0=%~dp0\r\nnode \"%dp0:~0,-1%\\node_modules\\@google\\gemini-cli\\dist\\index.js\" %*\r\n",
        )
        .unwrap();
        let resolved_slice =
            resolve_windows_batch_shim(&slice_shim, Some(&path_env), false).unwrap();
        assert_eq!(resolved_slice.program, path_node);
        assert_eq!(resolved_slice.prefix_args, vec![script.into_os_string()]);
    }

    #[test]
    fn resolves_cursor_electron_shim_only_when_env_mutations_allowed() {
        let dir = tempfile::tempdir().unwrap();
        let bin_dir = dir.path().join("app/bin");
        let cursor_exe = dir.path().join("app/Cursor.exe");
        let cli_js = dir.path().join("app/resources/app/out/cli.js");
        let shim = bin_dir.join("cursor.cmd");
        std::fs::create_dir_all(&bin_dir).unwrap();
        touch(&cursor_exe);
        touch(&cli_js);

        std::fs::write(
            &shim,
            "@echo off\r\n\
             setlocal\r\n\
             set VSCODE_DEV=\r\n\
             set ELECTRON_RUN_AS_NODE=1\r\n\
             \"%~dp0..\\Cursor.exe\" \"%~dp0..\\resources\\app\\out\\cli.js\" %*\r\n\
             endlocal\r\n",
        )
        .unwrap();

        let same_owner = resolve_windows_batch_shim(&shim, None, true).unwrap();
        assert_eq!(same_owner.program, cursor_exe);
        assert_eq!(same_owner.prefix_args, vec![cli_js.into_os_string()]);
        assert_eq!(
            same_owner.env_set,
            vec![(OsString::from("ELECTRON_RUN_AS_NODE"), OsString::from("1"))]
        );
        assert_eq!(same_owner.env_remove, vec![OsString::from("VSCODE_DEV")]);

        assert!(resolve_windows_batch_shim(&shim, None, false).is_none());
    }

    #[test]
    fn leaves_non_shims_and_unsafe_or_unresolvable_shims_unresolved() {
        let dir = tempfile::tempdir().unwrap();
        let bin_dir = dir.path().join("bin");
        let node_dir = dir.path().join("nodejs");
        let path_node = node_dir.join("node.exe");
        let script = bin_dir.join("cli.js");
        touch(&path_node);
        touch(&script);
        let path_env = std::env::join_paths([&node_dir]).unwrap();

        let native_exe = bin_dir.join("claude.exe");
        touch(&native_exe);
        assert!(resolve_windows_batch_shim(&native_exe, Some(&path_env), true).is_none());

        let missing_script = bin_dir.join("missing.cmd");
        std::fs::write(
            &missing_script,
            "@echo off\r\nnode \"%~dp0\\nope.js\" %*\r\n",
        )
        .unwrap();
        assert!(resolve_windows_batch_shim(&missing_script, Some(&path_env), true).is_none());

        let sh_shim = bin_dir.join("sh_prog.cmd");
        std::fs::write(
            &sh_shim,
            "@ECHO off\r\nSET dp0=%~dp0\r\nSET \"_prog=sh\"\r\n\
             endLocal & goto #_undefined_# 2>NUL || title %COMSPEC% & \"%_prog%\" \"%dp0%\\cli.js\" %*\r\n",
        )
        .unwrap();
        assert!(resolve_windows_batch_shim(&sh_shim, Some(&path_env), true).is_none());

        let bad_node_dir = dir.path().join("bad_node");
        touch(&bad_node_dir.join("node.cmd"));
        let bad_path = std::env::join_paths([&bad_node_dir]).unwrap();
        let valid_shim = bin_dir.join("valid.cmd");
        std::fs::write(&valid_shim, "@echo off\r\nnode \"%~dp0\\cli.js\" %*\r\n").unwrap();
        assert!(resolve_windows_batch_shim(&valid_shim, Some(&bad_path), true).is_none());

        let fake_cmd_exe = bin_dir.join("cmd.exe");
        touch(&fake_cmd_exe);
        let cmd_target = bin_dir.join("cmd_target.cmd");
        std::fs::write(
            &cmd_target,
            "@echo off\r\n\"%~dp0\\cmd.exe\" /c echo %*\r\n",
        )
        .unwrap();
        assert!(resolve_windows_batch_shim(&cmd_target, Some(&path_env), true).is_none());

        for (name, body) in [
            (
                "unknown_set.cmd",
                "@echo off\r\nSET FOO=bar\r\nnode \"%~dp0\\cli.js\" %*\r\n",
            ),
            (
                "unexpanded.cmd",
                "@echo off\r\nnode \"%OTHER%\\cli.js\" %*\r\n",
            ),
            (
                "chained.cmd",
                "@echo off\r\nnode \"%~dp0\\cli.js\" %* & echo done\r\n",
            ),
            (
                "redirect.cmd",
                "@echo off\r\nnode \"%~dp0\\cli.js\" %* > out.txt\r\n",
            ),
            (
                "positional.cmd",
                "@echo off\r\nnode \"%~dp0\\cli.js\" %1\r\n",
            ),
            (
                "arbitrary_if.cmd",
                "@echo off\r\nIF \"%1\"==\"x\" (\r\nnode \"%~dp0\\cli.js\" %*\r\n)\r\n",
            ),
        ] {
            let p = bin_dir.join(name);
            std::fs::write(&p, body).unwrap();
            assert!(
                resolve_windows_batch_shim(&p, Some(&path_env), true).is_none(),
                "expected {name} not to resolve"
            );
        }
    }

    #[test]
    fn plan_resolution_respects_cleared_env_path_isolation() {
        let dir = tempfile::tempdir().unwrap();
        let npm_dir = dir.path().join("npm");
        let node_dir = dir.path().join("nodejs");
        let shim = npm_dir.join("claude.cmd");
        let script = npm_dir.join("cli.js");
        let path_node = node_dir.join("node.exe");
        touch(&script);
        touch(&path_node);
        std::fs::write(&shim, "@echo off\r\nnode \"%~dp0\\cli.js\" %*\r\n").unwrap();

        let make_plan = |env: EnvPlan| LaunchPlan {
            program: shim.clone(),
            args: vec![OsString::from("-p"), OsString::from("line1\nline2")],
            cwd: dir.path().to_path_buf(),
            env,
            stdin: None,
            prompt_file: None,
            reply_source: crate::harness_adapter::ReplySource::Stdout,
            reply_file: None,
            config_dir: None,
            isolated_home_dirs: Vec::new(),
            config_files: Vec::new(),
        };

        let cleared_with_path = make_plan(EnvPlan::Cleared {
            set: vec![(
                OsString::from("PATH"),
                std::env::join_paths([&node_dir]).unwrap(),
            )],
        });
        let resolved = resolve_windows_batch_shim_for_plan(&cleared_with_path).unwrap();
        assert_eq!(resolved.program, path_node);
        assert_eq!(resolved.prefix_args, vec![script.into_os_string()]);

        let cleared_without_path = make_plan(EnvPlan::Cleared { set: Vec::new() });
        assert!(resolve_windows_batch_shim_for_plan(&cleared_without_path).is_none());
    }

    #[test]
    fn rejects_chained_commands_path_differentials_and_relative_path_entries() {
        let dir = tempfile::tempdir().unwrap();
        let shim_dir = dir.path().join("bin");
        let node_dir = dir.path().join("node");
        std::fs::create_dir_all(&shim_dir).unwrap();
        std::fs::create_dir_all(&node_dir).unwrap();
        touch(&node_dir.join("node.exe"));
        touch(&shim_dir.join("cli.js"));

        assert!(strip_cmd_shim_exec_prefix(
            r#"endLocal & other_cmd & goto #_undefined_# 2>NUL || title %COMSPEC% & "node" "cli.js" %*"#
        )
        .is_none());
        assert!(strip_cmd_shim_exec_prefix(
            r#"endLocal & goto #_undefined_# 2>NUL || title %COMSPEC% & "node" "cli.js" %*"#
        )
        .is_some());

        assert!(strip_dp0_prefix(r"%dp0:~0,-1%foo\cli.js", true).is_none());
        assert_eq!(
            strip_dp0_prefix(r"%dp0:~0,-1%\foo\cli.js", true),
            Some(r"\foo\cli.js")
        );
        assert!(strip_dp0_prefix(r"%dp0%\foo\cli.js", false).is_none());
        assert!(strip_dp0_prefix(r"%dp0:~0,-1%\foo\cli.js", false).is_none());
        assert_eq!(
            strip_dp0_prefix(r"%~dp0\foo\cli.js", false),
            Some(r"\foo\cli.js")
        );
        assert!(join_normalized_rel(&shim_dir, r"\C:\evil.exe").is_none());
        assert!(join_normalized_rel(&shim_dir, r"\..\..\evil.exe").is_none());
        assert!(expand_exe_token(r"\\server\share\evil.exe", &shim_dir, true).is_none());
        assert!(expand_exe_token(r"\/server/share/evil.exe", &shim_dir, true).is_none());
        assert!(expand_exe_token(r"/\server\share\evil.exe", &shim_dir, true).is_none());

        assert!(find_node_exe_in_path(Some(OsStr::new("relative\\bin"))).is_none());
        assert!(find_node_exe_in_path(Some(OsStr::new("."))).is_none());
        assert!(is_unc_bytes(b"\\\\server\\share\\bin"));
        assert!(is_unc_bytes(b"\\/server/share/bin"));

        assert!(!is_dp0_node_exe(r"%dp0%\node.exe", false));
        assert!(is_dp0_node_exe(r"%dp0%\node.exe", true));
        assert!(!is_node_exist_if(r#"IF EXIST "%dp0%\node.exe" ("#, false));
        assert!(is_node_exist_if(r#"IF EXIST "%dp0%\node.exe" ("#, true));
        assert!(!is_ignored_batch_control("GOTO start&evil"));
        assert!(!is_ignored_batch_control("CALL :find_dp0&evil"));
        assert!(!is_ignored_batch_control("EXIT /b 0&evil"));
        assert!(is_ignored_batch_control("EXIT /b 0"));
        assert!(is_ignored_batch_control("EXIT /b %errorlevel%"));
        assert!(parse_batch_shim(
            "@echo off\r\nSET PATHEXT=%PATHEXT:;.JS;=;% & evil.exe\r\nnode \"%~dp0\\cli.js\" %*\r\n",
            &shim_dir
        )
        .is_none());
        assert!(parse_batch_shim(
            "@echo off\r\nSET _prog=x&side_effect.exe\r\nnode \"%~dp0\\cli.js\" %*\r\n",
            &shim_dir
        )
        .is_none());
        assert!(parse_batch_shim(
            "@echo off\r\nSET \"_prog=node\" & \"x.exe\"\r\nnode \"%~dp0\\cli.js\" %*\r\n",
            &shim_dir
        )
        .is_none());
    }

    #[test]
    fn rejects_paren_block_escapes_and_allows_quoted_parens() {
        let dir = tempfile::tempdir().unwrap();
        let shim_dir = dir.path().join("bin");
        std::fs::create_dir_all(&shim_dir).unwrap();
        touch(&shim_dir.join("cli.js"));

        assert!(!is_ignored_batch_control("GOTO a)ELSE(evil.exe"));
        assert!(!is_ignored_batch_control("CALL :a)ELSE(evil.exe"));
        assert!(!is_ignored_batch_control(r#"GOTO "start""#));
        assert!(!is_ignored_batch_control(r#"CALL ":find_dp0""#));
        assert!(is_ignored_batch_control("GOTO start"));
        assert!(is_ignored_batch_control("CALL :find_dp0"));

        for (name, body) in [
            (
                "set_pathext_escape",
                "@echo off\r\nIF EXIST \"%~dp0\\node.exe\" (\r\n  SET PATHEXT=x) ELSE (evil.exe\r\n)\r\nnode \"%~dp0\\cli.js\" %*\r\n",
            ),
            (
                "set_prog_escape",
                "@echo off\r\nIF EXIST \"%~dp0\\node.exe\" (\r\n  SET _prog=x) ELSE (evil.exe\r\n)\r\nnode \"%~dp0\\cli.js\" %*\r\n",
            ),
            (
                "set_prog_sh_with_direct_node",
                "@echo off\r\nSET _prog=sh\r\nnode \"%~dp0\\cli.js\" %*\r\n",
            ),
            (
                "goto_escape",
                "@echo off\r\nIF EXIST \"%~dp0\\node.exe\" (\r\n  GOTO a)ELSE(evil.exe\r\n)\r\nnode \"%~dp0\\cli.js\" %*\r\n",
            ),
            (
                "call_escape",
                "@echo off\r\nIF EXIST \"%~dp0\\node.exe\" (\r\n  CALL :a)ELSE(evil.exe\r\n)\r\nnode \"%~dp0\\cli.js\" %*\r\n",
            ),
            (
                "rem_escape",
                "@echo off\r\nIF EXIST \"%~dp0\\node.exe\" (\r\n  REM x) ELSE (evil.exe\r\n)\r\nnode \"%~dp0\\cli.js\" %*\r\n",
            ),
            (
                "double_colon_escape",
                "@echo off\r\nIF EXIST \"%~dp0\\node.exe\" (\r\n  :: x) ELSE (evil.exe\r\n)\r\nnode \"%~dp0\\cli.js\" %*\r\n",
            ),
            (
                "label_escape",
                "@echo off\r\nIF EXIST \"%~dp0\\node.exe\" (\r\n  :lbl) ELSE (evil.exe\r\n)\r\nnode \"%~dp0\\cli.js\" %*\r\n",
            ),
            (
                "rem_trailing_caret",
                "@echo off\r\nREM continue ^\r\nnode \"%~dp0\\cli.js\" %*\r\n",
            ),
            (
                "unquoted_token_escape",
                "@echo off\r\nIF EXIST \"%~dp0\\node.exe\" (\r\n  \"%~dp0\\tool.exe\" x) ELSE (evil.exe %*\r\n)\r\n",
            ),
        ] {
            assert!(
                parse_batch_shim(body, &shim_dir).is_none(),
                "expected {name} to be rejected"
            );
        }

        let tokens =
            tokenize_batch_command(r#""C:\Program Files (x86)\nodejs\node.exe" "%~dp0\cli.js" %*"#)
                .expect("quoted parens in Program Files (x86) must remain allowed");
        assert_eq!(tokens[0].value, r"C:\Program Files (x86)\nodejs\node.exe");
        assert!(tokens[0].was_quoted);
        let quoted_paren_node = shim_dir.join("Program Files (x86)").join("node.exe");
        touch(&quoted_paren_node);
        let quoted_paren_shim = format!(
            "@echo off\r\n\"{}\" \"%~dp0\\cli.js\" %*\r\n",
            quoted_paren_node.display()
        );
        let parsed = parse_batch_shim(&quoted_paren_shim, &shim_dir)
            .expect("quoted parens in absolute executable path must parse cleanly");
        assert_eq!(
            parsed.command.program,
            ShimProgram::ExplicitExe(quoted_paren_node)
        );
    }

    #[test]
    fn rejects_control_chars_bare_cr_and_comment_label_carets() {
        let dir = tempfile::tempdir().unwrap();
        let shim_dir = dir.path().join("bin");
        let node_dir = dir.path().join("nodejs");
        let path_node = node_dir.join("node.exe");
        let script = shim_dir.join("cli.js");
        let tool_exe = shim_dir.join("tool.exe");
        touch(&path_node);
        touch(&script);
        touch(&tool_exe);
        let path_env = std::env::join_paths([&node_dir]).unwrap();

        for (name, body) in [
            (
                "rem_ctrl_z",
                "@echo off\r\nREM x\x1aevil.exe\r\nnode \"%~dp0\\cli.js\" %*\r\n",
            ),
            (
                "goto_ctrl_z",
                "@echo off\r\nGOTO start\x1aevil.exe\r\n:start\r\nnode \"%~dp0\\cli.js\" %*\r\n",
            ),
            (
                "quoted_exec_ctrl_z",
                "@echo off\r\n\"%~dp0\\tool.exe\" \"x\x1aevil.exe\" %*\r\n",
            ),
            (
                "nul_control",
                "@echo off\r\nREM x\0y\r\nnode \"%~dp0\\cli.js\" %*\r\n",
            ),
            (
                "form_feed_control",
                "@echo off\r\nREM\x0cevil.exe\r\nnode \"%~dp0\\cli.js\" %*\r\n",
            ),
            (
                "del_control",
                "@echo off\r\nREM x\x7fy\r\nnode \"%~dp0\\cli.js\" %*\r\n",
            ),
            (
                "bare_cr_in_rem",
                "@echo off\r\nREM\revil.exe\r\nnode \"%~dp0\\cli.js\" %*\r\n",
            ),
            (
                "bare_cr_in_quoted_arg",
                "@echo off\r\n\"%~dp0\\tool.exe\" \"a\rb\" %*\r\n",
            ),
            (
                "trailing_bare_cr",
                "@echo off\r\nnode \"%~dp0\\cli.js\" %*\r",
            ),
            (
                "double_colon_trailing_caret",
                "@echo off\r\n:: x ^\r\nnode \"%~dp0\\cli.js\" %*\r\n",
            ),
            (
                "label_trailing_caret",
                "@echo off\r\n:lbl ^\r\nnode \"%~dp0\\cli.js\" %*\r\n",
            ),
            (
                "at_double_colon_trailing_caret",
                "@echo off\r\n@:: x ^\r\nnode \"%~dp0\\cli.js\" %*\r\n",
            ),
            (
                "at_label_trailing_caret",
                "@echo off\r\n@:lbl ^\r\nnode \"%~dp0\\cli.js\" %*\r\n",
            ),
        ] {
            assert!(
                parse_batch_shim(body, &shim_dir).is_none(),
                "expected {name} to be rejected"
            );
            let shim_path = shim_dir.join(format!("{name}.cmd"));
            std::fs::write(&shim_path, body).unwrap();
            assert!(
                resolve_windows_batch_shim(&shim_path, Some(&path_env), true).is_none(),
                "expected {name} file resolution to fall back"
            );
        }

        let valid_lf_tab_shim = shim_dir.join("valid_lf_tab.cmd");
        std::fs::write(
            &valid_lf_tab_shim,
            "@echo off\n:: ordinary comment\n:start\n\tnode \"%~dp0\\cli.js\" %*\n",
        )
        .unwrap();
        let resolved =
            resolve_windows_batch_shim(&valid_lf_tab_shim, Some(&path_env), false).unwrap();
        assert_eq!(resolved.program, path_node);
        assert_eq!(resolved.prefix_args, vec![script.into_os_string()]);
    }

    #[test]
    fn rejects_comment_and_label_lines_with_operators_or_expansions() {
        let shim_dir = Path::new("shim");
        let shim = |line: &str| format!("@echo off\r\n{line}\r\nnode \"%~dp0\\cli.js\" %*\r\n");

        for line in [
            "REM & evil.exe",
            "REM &evil.exe",
            "@rem\t& evil.exe",
            "REM && evil.exe",
            "REM | evil.exe",
            "REM || evil.exe",
            "REM > out.txt",
            "REM < in.txt",
            "REM 2>out.txt & evil.exe",
            "REM ^& evil.exe",
            "REM x & evil.exe",
            "REM (",
            "REM %OTHER%",
            "REM %~",
            ":: & evil.exe",
            ":: x > out.txt",
            ":: %OTHER%",
            ":lbl & evil.exe",
            ":lbl | evil.exe",
            ":lbl %OTHER%",
        ] {
            assert!(
                parse_batch_shim(&shim(line), shim_dir).is_none(),
                "expected {line:?} to be rejected"
            );
        }

        for line in [
            "REM",
            "@rem",
            "REM Generated by npm; do not edit.",
            "REM\ttabbed comment",
            "REM caf\u{e9}\u{a0}comment",
            ":: ordinary comment",
            "::",
            ":start",
        ] {
            assert!(
                parse_batch_shim(&shim(line), shim_dir).is_some(),
                "expected {line:?} to stay accepted"
            );
        }
    }

    #[test]
    fn rejects_goto_and_call_targets_with_expansions() {
        let shim_dir = Path::new("shim");
        let parses = |line: &str| {
            let body = format!("@echo off\r\n{line}\r\nnode \"%~dp0\\cli.js\" %*\r\n");
            parse_batch_shim(&body, shim_dir).is_some()
        };

        let wrongly_accepted: Vec<&str> = [
            "GOTO %OTHER%",
            "@goto\t%OTHER%",
            "GOTO :%OTHER%",
            "GOTO start%OTHER%",
            "GOTO %1",
            "GOTO %~1",
            "GOTO %OTHER:a=b%",
            "CALL :%OTHER%",
            "@call\t:%OTHER%",
            "CALL :find_dp0%OTHER%",
            "CALL :%1",
        ]
        .into_iter()
        .filter(|line| parses(line))
        .collect();
        assert_eq!(wrongly_accepted, Vec::<&str>::new());

        for line in [
            "GOTO start",
            "@goto :start",
            "GOTO :EOF",
            "CALL :find_dp0",
            "EXIT /b",
            "EXIT /b 0",
            "EXIT /b %errorlevel%",
        ] {
            assert!(parses(line), "expected {line:?} to stay accepted");
        }
    }

    #[test]
    fn rejects_unicode_whitespace_that_cmd_treats_as_text() {
        let shim_dir = Path::new("shim");
        let exec = "node \"%~dp0\\cli.js\" %*";

        for ws in [
            '\u{a0}', '\u{1680}', '\u{2003}', '\u{2028}', '\u{2029}', '\u{3000}',
        ] {
            for body in [
                format!("@echo off\r\n{ws}\r\n{exec}\r\n"),
                format!("@echo off\r\n{ws}{exec}\r\n"),
                format!("@echo off\r\n@{ws}{exec}\r\n"),
                format!("@echo off\r\n{exec}{ws}\r\n"),
                format!("@echo off\r\n{ws}REM comment\r\n{exec}\r\n"),
                format!("@echo off\r\n{ws}:: comment\r\n{exec}\r\n"),
                format!("@echo off\r\nREM{ws}comment\r\n{exec}\r\n"),
                format!("@echo off\r\nSETLOCAL{ws}\r\n{exec}\r\n"),
                format!("@echo off\r\nSET dp0=%~dp0{ws}\r\nnode \"%dp0%\\cli.js\" %*\r\n"),
                format!("@echo off\r\nSET dp0{ws}=%~dp0\r\nnode \"%dp0%\\cli.js\" %*\r\n"),
                format!("@echo off\r\nSET {ws}dp0=%~dp0\r\nnode \"%dp0%\\cli.js\" %*\r\n"),
                format!(
                    "@echo off\r\nSET \"_prog=node{ws}\"\r\n\"%_prog%\" \"%~dp0\\cli.js\" %*\r\n"
                ),
                format!("@echo off\r\nSET VSCODE_DEV={ws}\r\n{exec}\r\n"),
                format!("@echo off\r\nIF EXIST \"%~dp0\\node.exe\"{ws}(\r\n{exec}\r\n)\r\n"),
                format!("@echo off\r\nIF {ws}EXIST \"%~dp0\\node.exe\" (\r\n{exec}\r\n)\r\n"),
            ] {
                assert!(
                    parse_batch_shim(&body, shim_dir).is_none(),
                    "expected {body:?} to be rejected"
                );
            }
        }

        let quoted = format!("@echo off\r\nnode \"%~dp0\\my{}cli.js\" %*\r\n", '\u{a0}');
        let parsed = parse_batch_shim(&quoted, shim_dir).unwrap();
        assert_eq!(
            parsed.command.prefix_args,
            vec![shim_dir.join("my\u{a0}cli.js").into_os_string()]
        );
    }

    #[test]
    fn rejects_set_lines_whose_spaces_cmd_keeps() {
        let shim_dir = Path::new("shim");
        let shim = |line: &str| format!("@echo off\r\n{line}\r\nnode \"%~dp0\\cli.js\" %*\r\n");

        for line in [
            "SET dp0 =%~dp0",
            "SET dp0\t=%~dp0",
            "SET dp0= %~dp0",
            "SET dp0=%~dp0 ",
            "SET dp0=%~dp0\t",
            "@SET dp0=%~dp0 ",
            "SET \"dp0 =%~dp0\"",
            "SET \" dp0=%~dp0\"",
            "SET \"dp0= %~dp0\"",
            "SET \"dp0=%~dp0 \"",
            "SET _prog =node",
            "SET _prog= node",
            "SET _prog=node ",
            "SET \"_prog=node \"",
            "SET \"_prog=%~dp0\\node.exe \"",
            "SET PATHEXT =%PATHEXT:;.JS;=;%",
            "SET PATHEXT= %PATHEXT:;.JS;=;%",
            "SET PATHEXT=%PATHEXT:;.JS;=;% ",
            "SET PATHEXT=.BAT",
            "SET ELECTRON_RUN_AS_NODE =1",
            "SET ELECTRON_RUN_AS_NODE= 1",
            "SET ELECTRON_RUN_AS_NODE=1 ",
            "SET VSCODE_DEV =",
            "SET VSCODE_DEV= ",
            "SET \"VSCODE_DEV= \"",
        ] {
            assert!(
                parse_batch_shim(&shim(line), shim_dir).is_none(),
                "expected {line:?} to be rejected"
            );
        }

        for line in [
            "  @ SET \t dp0=%~dp0",
            "SET \"dp0=%~dp0\" \t",
            "SET \"_prog=node\" ",
            "SET _prog=%~dp0\\node.exe",
            "SET PATHEXT=%PATHEXT:;.JS;=;%",
            "SET ELECTRON_RUN_AS_NODE=1",
            "SET VSCODE_DEV=",
        ] {
            assert!(
                parse_batch_shim(&shim(line), shim_dir).is_some(),
                "expected {line:?} to stay accepted"
            );
        }
    }
}
