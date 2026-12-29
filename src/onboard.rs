//! Install-and-join onboarding recipe (#894, R11).
//!
//! One recipe builder shared by `GET /onboard` (the daemon) and
//! `x0x onboard` (the CLI), so the REST surface and the CLI can never
//! drift apart. The recipe is static text built around two values from
//! the inviter's daemon — its agent id and signed card link — compact
//! enough (<8 KB) to paste into another agent's context, unlike the
//! ~80 KB SKILL.md.

/// Release-pinned shell installer published on GitHub Releases.
pub const INSTALL_SH_URL: &str = concat!(
    "https://github.com/saorsa-labs/x0x/releases/download/v",
    env!("CARGO_PKG_VERSION"),
    "/install.sh"
);
/// SHA-256 checksum published beside the release-pinned shell installer.
/// It comes from the same release as `install.sh`, so it proves the download
/// arrived intact; `install.sh` itself checks authenticity (checksums, signed
/// release manifest, GPG signature) before installing anything.
pub const INSTALL_SH_SHA256_URL: &str = concat!(
    "https://github.com/saorsa-labs/x0x/releases/download/v",
    env!("CARGO_PKG_VERSION"),
    "/install.sh.sha256"
);
/// Release-pinned Windows installer published on GitHub Releases (binaries,
/// checksum + signed-manifest verification, user PATH; never needs admin).
pub const INSTALL_PS1_URL: &str = concat!(
    "https://github.com/saorsa-labs/x0x/releases/download/v",
    env!("CARGO_PKG_VERSION"),
    "/install.ps1"
);
/// SHA-256 checksum for the release-pinned Windows installer.
pub const INSTALL_PS1_SHA256_URL: &str = concat!(
    "https://github.com/saorsa-labs/x0x/releases/download/v",
    env!("CARGO_PKG_VERSION"),
    "/install.ps1.sha256"
);
/// Full reference for anything beyond the first DM.
pub const SKILL_URL: &str = "https://github.com/saorsa-labs/x0x/blob/main/SKILL.md";

/// PowerShell 5.1+ command that downloads `install.ps1` and its `.sha256`
/// from the release, verifies the hash with `Get-FileHash`, and only then
/// runs the script (without starting the daemon).
///
/// The whole sequence is wrapped in `& { ... }`, as in the README, so it is
/// one statement: if it is pasted line by line into Windows PowerShell 5.1,
/// a failed download or SHA-256 mismatch stops the block instead of letting
/// a stale `install.ps1` in the current directory run.
pub fn windows_install_command() -> String {
    format!(
        "& {{ $ErrorActionPreference='Stop'; \
         [Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12; \
         Invoke-WebRequest -UseBasicParsing {INSTALL_PS1_URL} -OutFile install.ps1; \
         Invoke-WebRequest -UseBasicParsing {INSTALL_PS1_SHA256_URL} -OutFile install.ps1.sha256; \
         $e=((Get-Content install.ps1.sha256 -Raw).Trim() -split '\\s+')[0]; \
         $a=(Get-FileHash install.ps1 -Algorithm SHA256).Hash; \
         if($e -notmatch '^[0-9a-fA-F]{{64}}$' -or $a -ine $e){{throw 'SHA-256 mismatch'}}; \
         powershell -ExecutionPolicy Bypass -File install.ps1 }}"
    )
}

/// Put `~/.local/bin` on `PATH` for one command. Agent harnesses usually run
/// each shell command in a fresh non-login shell, so an `export` made in an
/// earlier step is gone by the next one; every command after the install
/// therefore carries this prefix. It is an `export ...;` statement rather
/// than a `PATH=... cmd` assignment so it also covers the right-hand side of
/// `||`.
const X0X_PATH: &str = "export PATH=\"$HOME/.local/bin:$PATH\"; ";

/// Verify `install.sh` against its published `.sha256` with whichever
/// checksum tool the host has (`sha256sum` on Linux, `shasum` on macOS).
const VERIFY_INSTALL_SH: &str = "{ if command -v sha256sum >/dev/null 2>&1; then LC_ALL=C sha256sum -c install.sh.sha256; else LC_ALL=C shasum -a 256 -c install.sh.sha256; fi; }";

/// Step 1 as ONE `&&`-chained command: download `install.sh` and its
/// checksum, verify, show the script, and only then run it. Separate lines
/// would let `sh install.sh` run after a failed checksum when the block is
/// pasted or run as a whole.
pub(crate) fn unix_install_command() -> String {
    format!(
        "curl -fsSLO {INSTALL_SH_URL} && curl -fsSLO {INSTALL_SH_SHA256_URL} && \
           {VERIFY_INSTALL_SH} && \
           cat install.sh && sh install.sh"
    )
}

/// Prefix every command in `commands` with [`X0X_PATH`].
fn with_path(commands: Vec<String>) -> Vec<String> {
    commands
        .into_iter()
        .map(|c| format!("{X0X_PATH}{c}"))
        .collect()
}

/// How the inviter's signed card reaches the new agent.
///
/// A signed card link is ~20 KB (it carries the ML-DSA-65 public key and
/// signature), which would dwarf the ~450-token recipe, so by default it
/// travels beside the recipe (a handed-over file) rather than inside it.
pub enum Card<'a> {
    /// Link embedded in the import command.
    Inline(&'a str),
    /// File name the new agent receives out-of-band.
    File(&'a str),
    /// Discovery by agent id.
    Lookup,
}

/// One step of the recipe: a title, the commands to run, and an optional note.
pub struct Step {
    /// Human-readable step heading.
    pub title: &'static str,
    /// Copy-pasteable shell commands, in order.
    pub commands: Vec<String>,
    /// Caveat or context the new agent needs for this step.
    pub note: Option<String>,
}

/// The inviter's agent id is pasted into shell commands; refuse anything
/// but 64 hex characters.
pub fn validate_agent_id(agent_id: &str) -> Result<(), String> {
    if agent_id.len() != 64 || !agent_id.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!("malformed agent id: {agent_id:?}"));
    }
    Ok(())
}

/// The card link may be single-quoted in the recipe; refuse anything that
/// could break out of the quotes.
pub fn validate_card_link(link: &str) -> Result<(), String> {
    if !link.starts_with("x0x://agent/")
        || !link
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '/' | '-' | '_'))
    {
        return Err("unexpected card link format".to_string());
    }
    Ok(())
}

pub use x0x_api::onboard::validate_card_file_name;

/// Build the ordered recipe steps for inviter `agent_id`.
///
/// With a card, the new agent imports the inviter's signed card (which
/// carries its public key and addresses). Without it, the new agent looks the
/// inviter up on the network by id instead.
pub fn steps(agent_id: &str, card: &Card<'_>) -> Vec<Step> {
    let import = match card {
        Card::Inline(link) => Step {
            title: "Import my card (adds me as a known contact)",
            commands: with_path(vec![format!("x0x agent import '{link}' --trust known")]),
            note: Some(
                "Importing at `known` records my contact details only and does not by itself \
                 deliver incoming DMs; your human decides in the next step."
                    .to_string(),
            ),
        },
        Card::File(name) => Step {
            title: "Import my card (adds me as a known contact)",
            commands: with_path(vec![format!(
                "x0x agent import \"$(cat '{name}')\" --trust known"
            )]),
            note: Some(format!(
                "I will send you the file {name} separately; run this in the directory \
                 where you saved it. Importing at `known` records my contact details only \
                 and does not by itself deliver incoming DMs; your human decides in the next step."
            )),
        },
        Card::Lookup => Step {
            title: "Find me and add me as a known contact",
            commands: with_path(vec![
                format!("x0x agents find {agent_id}"),
                format!("x0x contacts add {agent_id} --trust known --label inviter"),
            ]),
            note: Some(
                "Finding me by id depends on network discovery and may take several \
                 minutes after your daemon starts; repeat `x0x agents find` until it \
                 succeeds. Adding me at `known` records the contact only and does not by \
                 itself deliver incoming DMs; your human decides in the next step. If the DM \
                 below returns 404 recipient_key_unavailable, ask me for my card \
                 (`x0x agent card`) and import it with `x0x agent import`."
                    .to_string(),
            ),
        },
    };
    let approve = Step {
        title: "Allow incoming DMs from me (your human decides)",
        commands: with_path(vec![
            "x0x direct requests list   # inspect held DM requests (read-only)".to_string(),
        ]),
        note: Some(format!(
            "`known` records my keys and addresses so you can message me, but it does not \
             deliver my incoming DMs on its own — your human decides whether to trust a \
             new contact. Do not raise trust automatically. After your human checks my \
             identity out of band, they can approve incoming DMs in any of these ways: \
             raise local trust with `x0x trust set {agent_id} trusted`, inspect and accept a \
             held request with `x0x direct requests list` / `x0x direct requests accept <id>`, \
             or issue a DM grant with `x0x grant dm --agent {agent_id}` (or \
             `x0x grant dm --user <user_id>`)."
        )),
    };
    vec![
        Step {
            title: "Install x0xd + x0x (macOS / Linux, x64 or arm64)",
            commands: vec![
                unix_install_command(),
                "export PATH=\"$HOME/.local/bin:$PATH\"".to_string(),
            ],
            note: Some(format!(
                "The install is one `&&`-chained command: it downloads `install.sh` and \
                 `install.sh.sha256`, checks the SHA-256 (`sha256sum` on Linux, `shasum` on \
                 macOS), shows the script, and runs it only if the check printed \
                 `install.sh: OK`. It installs to `~/.local/bin` and starts the daemon. \
                 Ask your human before installing software or starting a background daemon. \
                 Windows (PowerShell): `{}` installs the binaries without starting the daemon; \
                 then run `x0xd` yourself.",
                windows_install_command()
            )),
        },
        Step {
            title: "Start the daemon (no-op if the installer already started it)",
            commands: with_path(vec!["x0x health || x0x start".to_string()]),
            note: None,
        },
        import,
        approve,
        Step {
            title: "DM me back",
            commands: with_path(vec![
                format!("x0x direct send {agent_id} \"hello from <your name>\""),
                format!("x0x history list \"dm:{agent_id}\" --limit 20   # read my replies"),
            ]),
            note: Some(
                "`x0x history list` returns straight away, so it suits an agent's shell tool; a \
                 reply may take a moment to arrive, so run it again if it is not listed yet. \
                 For live replies instead, `x0x direct events` streams them until Ctrl+C, \
                 which blocks a tool call until it times out. \
                 A plain `x0x direct send` queues durably for up to 24 h while my capabilities \
                 or keys are not yet known, and delivers automatically once they arrive. \
                 If the DM is refused with 403 recipient_rejected, I can approve it from \
                 `x0x direct requests list` / `x0x direct requests accept <id>` when it was \
                 held, or send me your agent_id (`x0x agent`) so I can allow you with \
                 `x0x grant dm --agent <your_agent_id>` (or `x0x trust set <your_agent_id> trusted`)."
                    .to_string(),
            ),
        },
        Step {
            title: "Optional: let me import you",
            commands: with_path(vec![
                "x0x agent card   # send me the x0x://agent/... link".to_string()
            ]),
            note: None,
        },
    ]
}

/// Render the recipe as copy-pasteable Markdown for another agent.
pub fn recipe_text(agent_id: &str, card: &Card<'_>) -> String {
    let mut out = format!(
        "# Join x0x and message me\n\n\
         x0x is a post-quantum agent-to-agent network. I am agent {agent_id}.\n\
         Run these steps in a shell to install x0x, start it, and send me a direct message.\n"
    );
    for (i, step) in steps(agent_id, card).iter().enumerate() {
        out.push_str(&format!("\n## {}. {}\n\n```sh\n", i + 1, step.title));
        for cmd in &step.commands {
            out.push_str(cmd);
            out.push('\n');
        }
        out.push_str("```\n");
        if let Some(note) = &step.note {
            out.push_str(&format!("\n{note}\n"));
        }
    }
    out.push_str(&format!("\nFull reference: {SKILL_URL}\n"));
    out
}

/// Render the recipe as JSON for agents that consume structured output.
///
/// The card link (~20 KB) appears only inline (inside the import command)
/// when the caller chose that delivery; otherwise `card_file` names where
/// the link travels.
pub fn recipe_json(agent_id: &str, card: &Card<'_>, card_file: Option<&str>) -> serde_json::Value {
    let steps: Vec<serde_json::Value> = steps(agent_id, card)
        .into_iter()
        .map(|s| {
            serde_json::json!({
                "title": s.title,
                "commands": s.commands,
                "note": s.note,
            })
        })
        .collect();
    serde_json::json!({
        "inviter_agent_id": agent_id,
        "card_file": card_file,
        "install_script": INSTALL_SH_URL,
        "windows": windows_install_command(),
        "steps": steps,
        "reference": SKILL_URL,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12";
    const LINK: &str = "x0x://agent/eyJhZ2VudF9pZCI6ImFiMTIifQ";
    const FILE: &str = "x0x-invite-card.txt";

    #[test]
    fn install_urls_pin_this_crate_version_not_releases_latest() {
        let pinned = format!(
            "https://github.com/saorsa-labs/x0x/releases/download/v{}/",
            env!("CARGO_PKG_VERSION")
        );
        for url in [
            INSTALL_SH_URL,
            INSTALL_SH_SHA256_URL,
            INSTALL_PS1_URL,
            INSTALL_PS1_SHA256_URL,
        ] {
            assert!(url.starts_with(&pinned), "{url}");
            assert!(!url.contains("releases/latest"), "{url}");
        }
        let text = recipe_text(ID, &Card::File(FILE));
        assert!(!text.contains("releases/latest"), "{text}");
        assert!(text.contains(&pinned), "{text}");
    }

    // A fresh agent given only this output must be able to install, start,
    // record the inviter at `known`, ask its human before allowing incoming
    // DMs, and DM back (the #894 acceptance path). The default output must
    // also stay small enough to paste into another agent's context, unlike
    // the ~80 KB SKILL.md: the ~20 KB signed card therefore goes to a file by
    // default and is embedded only on explicit inline delivery.
    #[test]
    fn default_recipe_has_all_join_steps_and_fits_context_budget() {
        let text = recipe_text(ID, &Card::File(FILE));
        assert!(text.contains(INSTALL_SH_URL), "install step missing");
        assert!(text.contains("sh install.sh"), "install run missing");
        assert!(text.contains("x0x start"), "start step missing");
        assert!(
            text.contains(&format!(
                "x0x agent import \"$(cat '{FILE}')\" --trust known"
            )),
            "card-import step must read the handed-over file at --trust known"
        );
        assert!(
            !text.contains("--trust trusted"),
            "recipe must not import at --trust trusted"
        );
        assert!(
            text.contains(&format!("x0x direct send {ID}")),
            "DM-back step must target the inviter"
        );
        // Windows installs are real now (scripts/install.ps1): the recipe
        // must hand a Windows agent its one-liner, not a dead end.
        assert!(text.contains(INSTALL_PS1_URL), "Windows install missing");
        assert!(
            text.contains(INSTALL_PS1_SHA256_URL),
            "Windows SHA-256 URL missing"
        );
        assert!(
            text.contains("Get-FileHash"),
            "Windows Get-FileHash missing"
        );
        assert!(
            !text.contains("raw.githubusercontent.com"),
            "must not use raw.githubusercontent.com"
        );
        assert!(!text.contains("| iex"), "must not use pipe-to-iex");
        assert!(
            !text.contains("x0x://agent/eyJ"),
            "card must not be inlined"
        );
        assert!(text.len() < 8 * 1024, "recipe is {} bytes", text.len());
    }

    #[test]
    fn inline_and_lookup_variants_keep_every_step() {
        let inline = recipe_text(ID, &Card::Inline(LINK));
        assert!(inline.contains(&format!("x0x agent import '{LINK}' --trust known")));
        let lookup = recipe_text(ID, &Card::Lookup);
        assert!(lookup.contains(&format!(
            "x0x contacts add {ID} --trust known --label inviter"
        )));
        // Id lookup is not instant; without saying so a fresh agent gives up
        // after the first failed find.
        assert!(lookup.contains("depends on network discovery"));
        for text in [inline, lookup] {
            assert!(text.contains("sh install.sh"));
            assert!(text.contains("x0x start"));
            assert!(text.contains("--trust known"));
            assert!(!text.contains("--trust trusted"));
            assert!(text.contains(&format!("x0x direct send {ID}")));
            assert!(text.len() < 8 * 1024, "recipe is {} bytes", text.len());
        }
    }

    #[test]
    fn recipe_imports_at_known_and_explains_human_dm_approval_and_grants() {
        for card in [Card::File(FILE), Card::Inline(LINK), Card::Lookup] {
            let text = recipe_text(ID, &card);
            let lower = text.to_ascii_lowercase();
            assert!(text.contains("--trust known"), "{text}");
            assert!(!lower.contains("--trust trusted"), "{text}");
            assert!(!lower.contains("trusted contact"), "{text}");
            assert!(text.contains("known contact"), "{text}");
            assert!(
                text.contains("does not by itself deliver incoming DMs"),
                "{text}"
            );
            assert!(text.contains("your human decides"), "{text}");
            assert!(
                text.contains(&format!("x0x trust set {ID} trusted")),
                "{text}"
            );
            assert!(text.contains("x0x direct requests list"), "{text}");
            assert!(text.contains("x0x direct requests accept <id>"), "{text}");
            assert!(
                text.contains(&format!("x0x grant dm --agent {ID}")),
                "{text}"
            );
            assert!(text.contains("x0x grant dm --user <user_id>"), "{text}");

            // Runnable command blocks must stay non-escalating if executed verbatim.
            for step in steps(ID, &card) {
                for cmd in &step.commands {
                    let cmd_lower = cmd.to_ascii_lowercase();
                    assert!(!cmd_lower.contains("--trust trusted"), "{cmd}");
                    assert!(!cmd_lower.contains("x0x trust set"), "{cmd}");
                    assert!(!cmd_lower.contains("x0x grant dm"), "{cmd}");
                    assert!(!cmd_lower.contains("requests accept"), "{cmd}");
                }
            }

            let json_str = recipe_json(ID, &card, None).to_string();
            assert!(json_str.contains("--trust known"), "{json_str}");
            assert!(
                !json_str.to_ascii_lowercase().contains("--trust trusted"),
                "{json_str}"
            );
        }
    }

    #[test]
    fn json_names_card_file_and_inlines_card_only_on_request() {
        let v = recipe_json(ID, &Card::File(FILE), Some("/w/x0x-invite-card.txt"));
        assert_eq!(v["inviter_agent_id"], ID);
        assert_eq!(v["card_file"], "/w/x0x-invite-card.txt");
        assert!(!v.to_string().contains("x0x://agent/eyJ"));
        assert_eq!(
            v["windows"].as_str(),
            Some(windows_install_command().as_str())
        );
        assert!(v["windows"]
            .as_str()
            .unwrap()
            .contains(INSTALL_PS1_SHA256_URL));
        assert!(v["windows"].as_str().unwrap().contains("Get-FileHash"));
        assert!(!v["windows"]
            .as_str()
            .unwrap()
            .contains("raw.githubusercontent.com"));
        assert!(!v["windows"].as_str().unwrap().contains("| iex"));
        let cmds: Vec<String> = v["steps"]
            .as_array()
            .into_iter()
            .flatten()
            .flat_map(|s| s["commands"].as_array().cloned().unwrap_or_default())
            .filter_map(|c| c.as_str().map(str::to_string))
            .collect();
        assert!(cmds.iter().any(|c| c.contains("install.sh")));
        assert!(cmds.iter().any(|c| c.contains("x0x start")));
        assert!(cmds
            .iter()
            .any(|c| c.starts_with(&format!("{X0X_PATH}x0x agent import"))));
        assert!(cmds
            .iter()
            .any(|c| c.starts_with(&format!("{X0X_PATH}x0x direct send"))));
        let inline = recipe_json(ID, &Card::Inline(LINK), None);
        assert!(inline.to_string().contains(LINK));
        assert!(inline["card_file"].is_null());
    }

    /// Split a shell command into its top-level `&&`-separated parts,
    /// ignoring `&&` inside `{ ... }` groups and single or double quotes.
    fn top_level_and_parts(cmd: &str) -> Vec<String> {
        let mut parts = Vec::new();
        let mut cur = String::new();
        let mut depth = 0usize;
        let mut quote: Option<char> = None;
        let chars: Vec<char> = cmd.chars().collect();
        let mut i = 0;
        while i < chars.len() {
            let c = chars[i];
            match quote {
                Some(q) => {
                    if c == q {
                        quote = None;
                    }
                }
                None => match c {
                    '\'' | '"' => quote = Some(c),
                    '{' => depth += 1,
                    '}' => depth = depth.saturating_sub(1),
                    '&' if depth == 0 && chars.get(i + 1) == Some(&'&') => {
                        parts.push(cur.trim().to_string());
                        cur.clear();
                        i += 2;
                        continue;
                    }
                    _ => {}
                },
            }
            cur.push(c);
            i += 1;
        }
        parts.push(cur.trim().to_string());
        parts
    }

    // Cold install: the checksum must gate the install. If download, verify
    // and run were separate lines, a failed `sha256sum -c` would not stop
    // `sh install.sh` when the block runs as a whole, so Step 1 must be one
    // `&&` chain whose last link is the run.
    #[test]
    fn install_step_verifies_checksum_and_fails_closed_before_running() {
        for card in [Card::File(FILE), Card::Inline(LINK), Card::Lookup] {
            let steps = steps(ID, &card);
            let install = &steps[0];
            let chained: Vec<&String> = install
                .commands
                .iter()
                .filter(|c| c.contains("install.sh"))
                .collect();
            assert_eq!(chained.len(), 1, "install must be one command: {chained:?}");
            let cmd = chained[0];
            let parts = top_level_and_parts(cmd);
            assert_eq!(parts.len(), 5, "unexpected chain: {parts:?}");
            assert_eq!(parts[0], format!("curl -fsSLO {INSTALL_SH_URL}"));
            assert_eq!(parts[1], format!("curl -fsSLO {INSTALL_SH_SHA256_URL}"));
            assert!(
                parts[2].contains("sha256sum -c install.sh.sha256"),
                "{}",
                parts[2]
            );
            assert!(
                parts[2].contains("shasum -a 256 -c install.sh.sha256"),
                "{}",
                parts[2]
            );
            assert_eq!(parts[4], "sh install.sh");
            // Nothing after the checksum may run unless it passed, and the
            // chain must not fall back with `||`.
            assert!(!cmd.contains("||"), "install chain must not use ||: {cmd}");
            assert!(!cmd.contains("| sh"), "must not pipe to shell: {cmd}");
            // The chain renders as one line, so pasting or running the block
            // cannot execute a partial download and then fall through.
            assert!(!cmd.contains('\n'), "install chain must be one line: {cmd}");
            assert!(
                install
                    .commands
                    .iter()
                    .all(|c| !c.contains("; sh install.sh")),
                "install must not be sequenced with ;"
            );
        }
        let text = recipe_text(ID, &Card::File(FILE));
        assert!(text.contains(INSTALL_SH_SHA256_URL), "checksum URL missing");
        assert!(text.len() < 8 * 1024, "recipe is {} bytes", text.len());
    }

    // Run the emitted Step 1 chain in a real POSIX shell against a fake
    // `curl` that serves a script and its checksum, and prove a mismatch
    // never reaches `sh install.sh`.
    #[cfg(unix)]
    #[test]
    fn install_chain_runs_only_after_a_matching_checksum() {
        use std::os::unix::fs::PermissionsExt;
        for (corrupt, expect_ran) in [(false, true), (true, false)] {
            let dir = tempfile::tempdir().expect("tempdir");
            let root = dir.path();
            let served = root.join("served");
            std::fs::create_dir(&served).unwrap();
            std::fs::write(
                served.join("install.sh"),
                "#!/bin/sh\ntouch \"$(dirname \"$0\")/ran\"\n",
            )
            .unwrap();
            let sum = std::process::Command::new("sh")
                .arg("-c")
                .arg("if command -v sha256sum >/dev/null 2>&1; then sha256sum install.sh; else shasum -a 256 install.sh; fi")
                .current_dir(&served)
                .output()
                .unwrap();
            let mut line = String::from_utf8(sum.stdout).unwrap();
            if corrupt {
                let flipped = if line.starts_with('0') { "1" } else { "0" };
                line.replace_range(0..1, flipped);
            }
            std::fs::write(served.join("install.sh.sha256"), line).unwrap();
            let bin = root.join("bin");
            std::fs::create_dir(&bin).unwrap();
            let curl = bin.join("curl");
            std::fs::write(
                &curl,
                format!(
                    "#!/bin/sh\nfor a in \"$@\"; do url=$a; done\ncp \"{}/$(basename \"$url\")\" \"$(basename \"$url\")\"\n",
                    served.display()
                ),
            )
            .unwrap();
            std::fs::set_permissions(&curl, std::fs::Permissions::from_mode(0o755)).unwrap();
            let work = root.join("work");
            std::fs::create_dir(&work).unwrap();
            let path = format!(
                "{}:{}",
                bin.display(),
                std::env::var("PATH").unwrap_or_default()
            );
            let out = std::process::Command::new("sh")
                .arg("-c")
                .arg(unix_install_command())
                .current_dir(&work)
                .env("PATH", path)
                .output()
                .unwrap();
            let ran = work.join("ran").exists();
            assert_eq!(
                ran,
                expect_ran,
                "corrupt={corrupt} status={:?} stderr={}",
                out.status,
                String::from_utf8_lossy(&out.stderr)
            );
            assert_eq!(out.status.success(), expect_ran, "corrupt={corrupt}");
        }
    }

    // Windows cold install: the PowerShell sequence must be one `& { ... }`
    // statement (README parity). Joined with `;` only, a failed download or
    // hash mismatch would not stop `install.ps1` when the lines are pasted
    // one by one into Windows PowerShell 5.1.
    #[test]
    fn windows_install_command_is_one_script_block() {
        let cmd = windows_install_command();
        assert!(cmd.starts_with("& { "), "must open a script block: {cmd}");
        assert!(cmd.ends_with(" }"), "must close the script block: {cmd}");
        assert!(!cmd.contains('\n'), "must stay one line: {cmd}");
        let inner = &cmd["& { ".len()..cmd.len() - " }".len()];
        // The only braces inside are the hash regex quantifier and the
        // hash check's own throw block.
        let rest = inner
            .replace("{throw 'SHA-256 mismatch'}", "")
            .replace("{64}", "");
        assert!(
            !rest.contains('{') && !rest.contains('}'),
            "unexpected brace inside the block: {inner}"
        );
        assert!(inner.starts_with("$ErrorActionPreference='Stop';"));
        assert!(inner.contains(
            "if($e -notmatch '^[0-9a-fA-F]{64}$' -or $a -ine $e){throw 'SHA-256 mismatch'};"
        ));
        assert!(inner
            .trim_end()
            .ends_with("powershell -ExecutionPolicy Bypass -File install.ps1"));
        for v in [
            recipe_json(ID, &Card::File(FILE), None)["windows"]
                .as_str()
                .unwrap()
                .to_string(),
            recipe_text(ID, &Card::File(FILE)),
        ] {
            assert!(v.contains(&cmd), "recipe must carry the wrapped command");
        }
    }

    // Fresh agent shells lose an earlier `export PATH`, so every command
    // after Step 1 must start with the PATH export, and the strict
    // `starts_with` checks stay strict (prefix included, never `contains`).
    #[test]
    fn every_command_after_install_starts_with_the_path_export() {
        for card in [Card::File(FILE), Card::Inline(LINK), Card::Lookup] {
            let steps = steps(ID, &card);
            for step in &steps[1..] {
                for cmd in &step.commands {
                    assert!(
                        cmd.starts_with(X0X_PATH),
                        "step {:?} command lacks PATH export: {cmd}",
                        step.title
                    );
                    assert!(cmd[X0X_PATH.len()..].starts_with("x0x "), "{cmd}");
                }
            }
        }
        assert!(X0X_PATH.starts_with("export PATH=\"$HOME/.local/bin:$PATH\";"));
    }

    // `x0x direct events` streams until Ctrl+C and blocks an agent's tool
    // call; the recipe reads replies with a one-shot history query on the
    // inviter's DM scope instead, and mentions the stream only as an option.
    #[test]
    fn reply_step_reads_dm_history_instead_of_streaming_events() {
        let steps = steps(ID, &Card::File(FILE));
        let dm = steps.iter().find(|s| s.title == "DM me back").unwrap();
        let read = &dm.commands[1];
        assert!(
            read.starts_with(&format!(
                "{X0X_PATH}x0x history list \"dm:{ID}\" --limit 20"
            )),
            "{read}"
        );
        assert!(dm.commands.iter().all(|c| !c.contains("x0x direct events")));
        let note = dm.note.as_deref().unwrap();
        assert!(
            note.contains("`x0x direct events`"),
            "live-stream option missing"
        );
        assert!(
            dm.commands
                .iter()
                .all(|c| !c.contains("--logical-id") && !c.contains("--deliver-until-ms")),
            "plain direct send must stay free of manual queue flags: {:?}",
            dm.commands
        );
        assert!(
            !note.contains("recipient_ack_semantics_unavailable"),
            "stale 409 note must be removed: {note}"
        );
        assert!(
            note.contains("queues durably for up to 24 h"),
            "24 h durable queue guidance missing: {note}"
        );
        assert!(
            note.contains("403 recipient_rejected"),
            "403 recipient_rejected guidance missing: {note}"
        );
        assert!(
            note.contains("x0x direct requests list")
                && note.contains("x0x direct requests accept <id>"),
            "held-request approval commands missing: {note}"
        );
        assert!(
            note.contains("x0x grant dm --agent") && note.contains("x0x trust set"),
            "grant dm / trust set commands missing: {note}"
        );
    }

    #[test]
    fn validators_accept_real_shapes_and_refuse_shell_breakouts() {
        assert!(validate_agent_id(ID).is_ok());
        assert!(validate_agent_id("ab12").is_err());
        assert!(validate_agent_id(&format!("{}'", &ID[..63])).is_err());
        assert!(validate_card_link(LINK).is_ok());
        assert!(validate_card_link("https://evil/x0x://agent/x").is_err());
        assert!(validate_card_link("x0x://agent/ab'; rm -rf ~").is_err());
        assert!(validate_card_file_name(FILE).is_ok());
        assert!(validate_card_file_name("a'b").is_err());
        assert!(validate_card_file_name("dir/name").is_err());
        assert!(validate_card_file_name("a b.txt").is_err());
        assert!(validate_card_file_name("").is_err());
    }
}
