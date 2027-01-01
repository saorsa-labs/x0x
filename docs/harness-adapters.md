# Harness adapters

x0x can wake more than one kind of AI coding CLI. An **adapter** tells x0x how to start a given CLI for a headless wake. It covers which program to run, which flags to pass, how to hand over the prompt, and how to read the reply.

An adapter only controls the wake launch. x0x installs no hooks in the CLI. `x0x harness setup` removes the inbox polling hooks that x0x v0.65.0 and earlier installed.

There are two kinds of adapter:

- **Built-in adapters** ship with x0x. They have been checked against a specific CLI version, except amp and legacy.
- **Custom adapters** are TOML files that you write. They wake for your own messages only.

## Built-in adapters

In the table, `P` is the wake prompt and `S` is a private scratch directory that x0x creates for each wake.

| Adapter | Bin | What x0x runs for a same-owner wake | Prompt in | Reply from | Cross-owner mode | Verified version |
|---|---|---|---|---|---|---|
| `claude` | `claude` | `claude --permission-mode dontAsk --disallowedTools Bash,Edit,Write,NotebookEdit,WebFetch,WebSearch,Task,Agent --strict-mcp-config -p P`, plus `.claude/settings.json` in the workdir | argv (`-p`) | stdout | **text-only** | 2.1.319 |
| `gemini` | `gemini` | `gemini --approval-mode default -p P` | argv (`-p`) | stdout | none (refused) | 0.46.0 |
| `grok` | `grok` | `grok --permission-mode dontAsk --disable-web-search --no-subagents --disallowed-tools run_terminal_command,search_replace,web_search,web_fetch,Agent --deny Bash --deny Edit --deny Write --deny WebFetch --deny WebSearch --deny MCPTool --max-turns 8 -p P`, plus `.grok/config.toml` in the workdir | argv (`-p`) | stdout | none (refused) | 1.0.3 |
| `agy` | `agy` | `agy --disable-slash-commands -p P` | argv (`-p`) | stdout | none (refused) | 1.6.5 |
| `pi` | `pi` | `pi --mode text --no-session --no-approve --offline --tools read,grep,find,ls -p P` | argv (`-p`) | stdout | **text-only** (other flags, see [Cross-owner policy](#cross-owner-policy)) | 0.80.3 |
| `omp` | `omp` | `omp --mode=text --no-session --no-title --no-lsp --no-tools --tools=read,grep,glob -p P` | argv (`-p`) | stdout | **text-only**, off by default (other flags, see [Cross-owner policy](#cross-owner-policy)) | 19.6.1 |
| `codex` | `codex` | `codex exec --sandbox read-only --skip-git-repo-check --ephemeral --color never --output-last-message S/reply.txt -` | stdin | file (`--output-last-message`) | none (refused) | 0.159.2 |
| `droid` | `droid` | `droid exec --output-format text --disabled-tools execute-cli -f S/prompt.txt` | file (`-f`) | stdout | none (refused) | 0.53.0 |
| `amp` | `amp` | `amp -x`, with the prompt piped on stdin | stdin | stdout | none (refused) | **unverified**. See the [amp execute-mode docs](https://ampcode.com/docs/markdown/cli/execute-mode). |
| `legacy` | `cursor` | `cursor -p P` | argv (`-p`) | stdout | none (refused) | n/a (frozen) |

Notes:

- **Verified** means every flag in the row was checked against that CLI version's `--help` output. The Flags column is for same-owner wakes. Cross-owner wakes of `pi` and `omp` also need the exact version in the table (see [Version pin](#version-pin)).
- gemini runs with `--approval-mode default` (pinning deny-on-ask in headless `-p` mode against a user `settings.json` that sets `yolo` or `auto_edit`) and agy runs with `--disable-slash-commands` (no verified lockdown flag for tools, shell, or edit).
- In amp's execute mode, amp runs tools without asking for approval. x0x has not tested amp. Its row comes from amp's published docs only.
- `legacy` exists only so that existing `cursor` entries keep working. It is never chosen for a new CLI.
- agy, amp and legacy same-owner wakes have no verified tool, shell or edit lockdown. For agy, "verified" means its flags were checked, not that tools are off. Live probe against `agy` 1.6.5 (macOS, `-p`, `--no-server`, stdin `/dev/null`):
  - `--sandbox` still allowed `run_command` (`echo`) and `write_file` both inside and outside cwd (and shell redirection outside cwd). `curl https://example.com` exited 0 with HTTP 403.
  - Headless `-p` did not hang on a denied permission: under `--mode plan` without `--disable-slash-commands`, it exited 0 after printing that the `"command"` permission was auto-denied (no file created).
  - With `--disable-slash-commands`, `--mode plan` printed `warning: --mode plan has no effect while slash command expansion is disabled.` (reply still reached stdout).
  - `agy` remains same-owner only with `agy --disable-slash-commands -p P` ([#2744](https://github.com/saorsa-labs/x0x/issues/2744)).
- `claude`, `pi` and `omp` have verified cross-owner text-only specs. `omp` is off by default (#2382): omp 19.6.1 with `--no-tools` still puts the contents of an `@/abs/path` mention into the prompt. x0x escapes `@` in untrusted text, but the other prompt syntax of omp is not checked, so you must turn it on yourself.
- All other adapters refuse cross-owner wakes:
  - `grok` (1.0.3 / 1.0.122): `--tools ""` does not turn tools off. In live probes the model was still offered built-in tools (15 in 1.0.3; 24 in 1.0.122 including `run_terminal_command`, `read_file`, `write`, `monitor`, `use_tool`), and grok put the contents of an `@/abs/path` mention into the prompt even with `--verbatim`.
  - `gemini` (0.46.0): headless `-p` also expands `@path` mentions outside the tool registry, and the system policy directory cannot be overridden.
  - `agy` (1.6.5 / 1.6.7): no documented `--no-tools` / tool-disable flag or session-persistence disable in `agy --help`; `--sandbox` still allowed `run_command` and `write_file`; `--settings` JSON schema is undocumented; auth uses the local account store.
  - `codex` (0.159.2): `codex exec` has no `--no-tools` / empty tool allowlist. In a live probe even with `--strict-config --ignore-user-config --ignore-rules --ephemeral`, `-c agents.enabled=false`, and `--disable` on all tool features, the default model (`gpt-6.1-sol`) still injected `additional_tools` inside `input` (`functions.{exec, wait, request_user_input_async}`; without `-c agents.enabled=false`, `collaboration.{spawn_agent, ...}` also ran), and `gpt-5.5` still exposed top-level `apply_patch`. `apply_patch` oracle-probes host files outside `temp_cwd` (distinct errors for matching lines vs mismatched lines vs missing file before failing the read-only write check). Only uncatalogued fallback models (such as `gpt-5.4`, which prints `Model metadata for 'gpt-5.4' not found`) dropped tools. In addition, `--ignore-user-config` does not override `/etc/codex/{config,managed_config,requirements}.toml` or macOS `com.openai.codex` managed preferences, and the default `openai` provider ignores `OPENAI_API_KEY` (requiring `CODEX_API_KEY`).
  - `droid` (0.53.0): only model-specific denylist `--disabled-tools`, no flag to disable MCP, plugins, hooks, or sessions, and `FACTORY_API_KEY` is in `NEVER_PASS_EXACT`.
  - `amp` (unverified, not installed) and `legacy` (`cursor` 3.25.6, frozen; `cursor agent -p` has full write/shell tools and `--mode ask|plan` has no `--no-tools` or `--no-session` flag).

### Deprecation ladder

As `acp-stdio` matures for generic same-owner agent launches, built-in adapters follow this ladder:

1. **Retained for cross-owner `text-only`:** `claude`, `pi`, and opt-in `omp` remain supported for verified cross-owner `text-only` wakes.
2. **Deprecated first:** `legacy` (`cursor`) is frozen and deprecated first.
3. **Deprecated after `acp-stdio` parity:** same-owner-only built-ins (`gemini`, `agy`, `codex`, `grok`, `droid`, and `amp`) will be deprecated once `acp-stdio` parity is proven. `acp-stdio` is strictly same-owner only.

## Choosing an adapter at enrol

```
x0x harness enrol <label> [--adapter <name>] [--bin <bin>] [--bin-path <abs>] [--accept-unverified] ...
```

**Inference from the bin.** If you leave out `--adapter`, x0x takes the bin from `--bin`, or from the label as before, and picks the adapter from it:

- `claude`, `gemini`, `grok`, `agy`, `pi`, `omp`, `codex` and `droid` each pick the adapter with the same name.
- `cursor` picks `legacy`.
- `amp` is never inferred. You must name it explicitly.
- Any other bin is an error, as in earlier releases.

**Explicit `--adapter <name>`.** The name can be a built-in or a custom profile.

- `--bin` defaults to the adapter's bin. If you pass `--bin` and it does not match the adapter's bin, enrol fails.
- A custom adapter uses the `bin_path` from its own file and ignores `--bin-path`.
- For a custom adapter, the label must be a safe single directory name, because it names the harness workdir. Enrol rejects labels that are not.

**Unverified adapters.** amp needs both flags:

```
x0x harness enrol amp --adapter amp --accept-unverified
```

Enrol prints a warning that amp runs tools without asking for approval.

**Cross-owner defaults at enrol.** `claude` and `pi` are enrolled with cross-owner wake on, in text-only mode. This also applies when you enrol an existing harness again without `--no-foreign-wake`. Every other adapter is enrolled with cross-owner wake off, including `omp`, which has a tested text-only mode. To let other owners wake omp, run `x0x harness enrol <label> --bin omp --allow-foreign-wake --foreign-wake-profile text-only`. Both flags are needed, each time you enrol. If you pass `--foreign-wake-profile text-only` for an adapter that has no text-only mode, enrol fails.

**Running `x0x setup` again.** Setup leaves an agent alone if its enrolment still works, so an `off` that you set stays. If the enrolment no longer works (its rider token expired or is missing, or the daemon has no record of it or holds a different key), setup enrols the agent again. It sends no cross-owner fields, so the daemon applies the default: this turns `claude` and `pi` back on, also after `x0x harness foreign-wake pi off`, and turns `omp` off. When setup prints `enrolled again` for such an agent, run `x0x harness foreign-wake <label> off` again to keep it off.

**Seeing the result.** `x0x harness status` and `x0x harness list` show each harness's adapter, whether that adapter is verified or unverified, and its cross-owner mode. Unverified adapters are flagged.

## Custom adapters

A custom adapter lets you wake a CLI that has no built-in adapter. It is plain data. x0x never runs it through a shell and never substitutes text into a template.

### Location

```
<data_dir>/harness-profiles/<name>.toml
```

This directory sits next to `harnesses.json` and `harness-workdirs/`. x0x reads and validates the file at enrol and again on every wake. Edits apply on the next wake, and no restart is needed.

### Example

```toml
schema_version = 1
name = "mycli"                          # must equal the file stem (mycli.toml)
bin = "mycli"                           # bare name; must equal the last component of bin_path
bin_path = "/Users/me/.local/bin/mycli" # required, absolute
pre_args = ["run"]                      # optional; tokens placed before same_owner_args
same_owner_args = ["--read-only", "--no-network"]  # argv vector, never a shell string
session_marker_env = ["MYCLI_SESSION"]  # optional; removed from the env in same-owner wakes

[prompt]
kind = "argv"                           # "argv" | "stdin" | "file"
flag = "--prompt"                       # required for "argv" and "file"
# trailing = "-"                        # "stdin" only: an extra final argv token, e.g. "-"

[reply]
kind = "stdout_json"                    # "stdout" | "stdout_json" | "file"
pointer = "/result"                     # "stdout_json" only: JSON pointer to a string field
# flag = "--out"                        # "file" only: x0x passes `--out <scratch>/reply.txt`
```

For this file, x0x runs:

```
/Users/me/.local/bin/mycli run --read-only --no-network --prompt <prompt>
```

### Fields

| Field | Required | Meaning |
|---|---|---|
| `schema_version` | yes | Must be `1`. |
| `name` | yes | The adapter name. It must equal the file stem. |
| `bin` | yes | The bare executable name. It must equal the file name of `bin_path`. |
| `bin_path` | yes | The absolute path to the executable. x0x never searches `PATH` for it and never asks a login shell where it is. |
| `pre_args` | no | Fixed tokens placed first. |
| `same_owner_args` | no | Fixed tokens placed after `pre_args` (defaults to `[]`). |
| `session_marker_env` | no | Env var names to remove from the child, so the CLI does not think it is running inside another session. |
| `prompt.kind` | yes | `argv` passes the prompt as the last argv element, after `flag`.<br>`stdin` writes the prompt to stdin and then closes it.<br>`file` writes the prompt to `<scratch>/prompt.txt` and passes `flag <path>`. |
| `prompt.flag` | for `argv` and `file` | The flag placed before the prompt or path. |
| `prompt.trailing` | no (`stdin` only) | One extra final token, such as `-`. |
| `reply.kind` | yes | `stdout` uses the trimmed stdout.<br>`stdout_json` parses stdout as JSON and reads one string field.<br>`file` reads `<scratch>/reply.txt` after the CLI exits successfully. |
| `reply.pointer` | for `stdout_json` | An RFC 6901 JSON pointer. It must point to a string. |
| `reply.flag` | for `file` | The flag placed before the reply path. |

Custom adapters cannot set env vars, change the cwd, add workdir lockdown files or declare a cross-owner mode.

### Ownership and permissions

x0x checks the directory and the file without following symlinks. It opens each one without following links and checks the opened handle.

1. `harness-profiles/` must be a real directory, not a symlink. It must be owned by the daemon's user or root, and it must have no group or other permission bits. Use `chmod 700`.
2. `<name>.toml` must be a regular file, not a symlink, and at most 16 KiB. It must be owned by the daemon's user or root, and it must not be writable by group or other. `chmod 600` or `chmod 644` both work.
3. `bin_path` must pass the same checks as a built-in `--bin-path`: absolute, a safe target, and owned by an allowed user. The only difference is that its file name is checked against the profile's `bin`, not the built-in list.

### Validation rules

Every failure refuses the profile, and the error names the field.

- **Schema.** `schema_version` must be `1`. Unknown keys are rejected, including `foreign`, `cross_owner`, `auth_env_vars`, `env` and `lockdown`.
- **`name`.** Must match `^[a-z0-9][a-z0-9_-]{0,31}$` and equal the file stem. It must not be a built-in adapter name, `legacy`, `custom` or `all`.
- **`bin`.** Must match `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$` and must not be a built-in bin. These bins are refused:
  - shells: `sh`, `bash`, `zsh`, `dash`, `fish`, `ksh`, `csh`, `tcsh`
  - launchers: `env`, `sudo`, `doas`, `su`, `xargs`, `eval`, `cmd`, `powershell`, `pwsh`, `osascript`, `busybox`
  - interpreters: `bun`, `deno`, and any bin whose name starts with `python`, `node`, `ruby`, `perl` or `lua`
- **argv tokens.** These rules cover `pre_args`, `same_owner_args`, `prompt.flag`, `prompt.trailing` and `reply.flag`.
  - `pre_args` and `same_owner_args` can have at most 64 tokens combined.
  - Each token can be at most 1 KiB and must not contain NUL.
- **Approval-bypass flags.** No token may be a flag that skips approvals. Both the `--flag value` and `--flag=value` forms are checked. The refused flags are:
  - `--dangerously-skip-permissions`, `--allow-dangerously-skip-permissions`
  - `--dangerously-bypass-approvals-and-sandbox`, `--dangerously-bypass-hook-trust`, `--dangerously-allow-all`
  - `--skip-permissions-unsafe`, `--yolo`, `-y`, `--always-approve`, `--auto-approve`
  - `--auto` with any value
  - `--approval-mode yolo`, `--permission-mode bypassPermissions`, `--sandbox danger-full-access`

  These checks catch obvious mistakes. They are not a sandbox, because you control the machine.
- **Flags.** `prompt.flag` and `reply.flag` must start with `-`, must not contain `=`, and must not match the flag half of a denied bypass pair (`--approval-mode`, `--permission-mode`, `--sandbox`).
- **`reply.pointer`.** Must be a valid JSON pointer.
- **`session_marker_env`.** Each entry must match `^[A-Z][A-Z0-9_]{0,63}$`. Entries must not name:
  - `PATH`, `HOME`, `USER`, `XDG_CONFIG_HOME` or `X0X_HARNESS_WAKE`
  - any cross-owner base variable, Unix or Windows
  - any auth variable used by a built-in adapter

**A bad file only affects its own harnesses.** If a file fails validation, the harnesses that use it refuse to wake and the refusal is audited. Other harnesses are not affected.

### Why custom adapters never wake cross-owner

A cross-owner wake needs flags that are known to turn every tool off, and those flags must be tested against a specific CLI version. x0x cannot check that for a config file. Custom adapters therefore always refuse cross-owner wakes with `refused_unsupported_cli`, and no setting changes that.

## Isolation

|  | Same-owner wake | Cross-owner wake (text-only) |
|---|---|---|
| Who | Messages from your own agents | Messages from another owner's agents that pass the cross-owner checks |
| cwd | The entry's `cwd` if it exists, otherwise the harness workdir (0700) under `harness-workdirs/` | A new, empty temp directory (0700), removed after the wake. The entry's `cwd` is ignored. |
| Workdir lockdown file | claude: `.claude/settings.json`. grok: `.grok/config.toml`. None for the others. | None. The cwd stays empty. |
| Flags | `pre_args` + same-owner args | `pre_args` + the verified tools-off flags |
| Env | Your environment, with the changes below | Cleared, then only the allowlist below |
| Scratch files | A separate 0700 directory, made only for file prompts or file replies, and removed after the wake | The same. It is never inside the temp cwd. |
| stdin | Closed, or the prompt for stdin adapters | The same |

The scratch directory and the temp cwd are also removed if the wake times out or the daemon shuts down.

### Environment lists

**Same-owner.** The child inherits the daemon's environment. x0x sets `X0X_HARNESS_WAKE=1` and `PATH`, and removes these session markers:

- `CLAUDECODE`, `CLAUDE_CODE_ENTRYPOINT`, `CLAUDE_CODE_SAFE_MODE`, `CLAUDE_CODE_SIMPLE`
- `GROK_HOOK_EVENT`
- the resolved custom adapter's `session_marker_env` (when waking a custom adapter)

`X0X_*` variables are not stripped in same-owner wakes, as in earlier releases.

**Cross-owner allowlist.** x0x clears the whole environment and then sets only:

1. `PATH`
2. `X0X_HARNESS_WAKE=1`
3. On Unix: `HOME`, `USER`, and `XDG_CONFIG_HOME` if it is set. For `pi`, x0x overrides `HOME` to `<temp_cwd>/.home` and `XDG_CONFIG_HOME` to `<temp_cwd>/.xdg` (both `0700`) and creates `<temp_cwd>/.cfg` (`0700`) with minimal generated config/policy files (`0600`). On Windows: `USERPROFILE`, `APPDATA`, `LOCALAPPDATA`, `SYSTEMROOT`, `TEMP`, `TMP`.
4. The adapter's auth variables (never any variable on the never-pass list):
   - `claude`: `ANTHROPIC_API_KEY`, `CLAUDE_CODE_OAUTH_TOKEN`, `ANTHROPIC_AUTH_TOKEN`, `CLAUDE_CONFIG_DIR`
   - `pi`: `ANTHROPIC_API_KEY`, `ANTHROPIC_OAUTH_TOKEN`, `OPENAI_API_KEY`, `GEMINI_API_KEY`, `XAI_API_KEY`, `GROQ_API_KEY`, `OPENROUTER_API_KEY`, `MISTRAL_API_KEY`, `DEEPSEEK_API_KEY`, `CEREBRAS_API_KEY`, `TOGETHER_API_KEY`, `FIREWORKS_API_KEY`, `AI_GATEWAY_API_KEY` (plus `PI_CODING_AGENT_DIR=<temp_cwd>/.cfg`)

**Never-pass list.** These variables can never be part of a cross-owner environment. A built-in spec that names one fails a unit test, and at launch time it is a hard error, not a silent drop.

- **Prefixes:**
  - `X0X_` (except `X0X_HARNESS_WAKE`)
  - cloud: `AWS_`, `AZURE_`, `GOOGLE_APPLICATION_`, `GCP_`, `GCLOUD_`, `CLOUDSDK_`, `CLOUDFLARE_`, `DIGITALOCEAN_`
  - keys and agents: `SSH_`, `GPG_`, `VAULT_`, `OP_`
  - containers: `DOCKER_`, `KUBE`
  - package registries: `NPM_`, `CARGO_REGISTRY`, `TWINE_`, `PYPI_`, `BUNDLE_`, `NUGET_`
  - infrastructure tools: `TF_VAR_`, `ANSIBLE_`
  - loader hooks: `LD_`, `DYLD_`
- **Exact names:**
  - agents and askpass: `SSH_AUTH_SOCK`, `SSH_AGENT_PID`, `GPG_AGENT_INFO`, `GIT_ASKPASS`, `SUDO_ASKPASS`, `BW_SESSION`
  - tokens: `GH_TOKEN`, `GITHUB_TOKEN`, `GH_ENTERPRISE_TOKEN`, `GITHUB_PAT`, `COPILOT_GITHUB_TOKEN`, `GITLAB_TOKEN`, `HF_TOKEN`, `HUGGING_FACE_HUB_TOKEN`, `HOMEBREW_GITHUB_API_TOKEN`, `RIDER_TOKEN`, `STRIPE_API_KEY`, `FACTORY_API_KEY`, `DENO_AUTH_TOKENS`, `COMPOSER_AUTH`
  - credential and connection files: `KUBECONFIG`, `NETRC`, `DATABASE_URL`
  - sandbox: `CODEX_SANDBOX`
  - interpreter and shell startup: `NODE_OPTIONS`, `NODE_PATH`, `PYTHONPATH`, `PYTHONHOME`, `PYTHONSTARTUP`, `RUBYOPT`, `GEM_HOME`, `GEM_PATH`, `PERL5OPT`, `PERL5LIB`, `BASH_ENV`, `ENV`, `ZDOTDIR`, `PROMPT_COMMAND`
  - git: `GIT_SSH_COMMAND`, `GIT_EXEC_PATH`
  - proxies and TLS trust: `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `CURL_CA_BUNDLE`, `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`

### Prompt rules and caps

- The prompt is always a single argv element or a single byte stream. It is never split or interpolated.
- A prompt that contains NUL is refused.
- An argv prompt that starts with `-` or `@` is refused, because some CLIs read `@` as "include this file". Normal wake prompts never start with either character.
- Size caps are 120 KiB for an argv prompt and 128 KiB for any transport. Larger prompts are refused. They do not spill to a file.
- Refused prompts are audited as `refused_invalid_prompt`.

### Reply rules

- Replies are read up to 256 KiB.
- A reply file is opened without following symlinks. It must be a regular file owned by the daemon's user, with exactly one link.
- An empty reply counts as a failed wake (`EmptyOutput`).

## Cross-owner policy

A cross-owner wake is **text-only**. There is no full-tools mode.

**Which adapters.** An adapter can wake cross-owner only if it has a verified text-only spec. That is a tested set of flags that turn every tool and every settings source off. (`omp` is an exception for settings: it keeps the real `HOME`, see below.) `claude`, `pi` and `omp` have verified specs. `claude` and `pi` are open to cross-owner wake by default on new enrols. `omp` is open only after its owner turns it on.

These adapters always refuse cross-owner wakes with `refused_unsupported_cli`:

- every adapter with no spec: `gemini`, `grok`, `agy`, `codex`, `droid`, and `amp`
- `legacy`
- all custom adapters
- unknown adapters
- an entry whose adapter and bin do not match

**For claude, x0x runs:**

```
claude --safe-mode --setting-sources "" --tools "" --strict-mcp-config --disable-slash-commands --no-session-persistence --permission-mode plan -p P
```

**For pi (0.80.3), x0x runs** (with `HOME=<temp_cwd>/.home`, `XDG_CONFIG_HOME=<temp_cwd>/.xdg`, `PI_CODING_AGENT_DIR=<temp_cwd>/.cfg`, and generated empty `settings.json`):

```
pi --mode text --no-session --no-tools --no-extensions --no-skills --no-prompt-templates --no-themes --no-context-files --no-approve --offline -p P
```

A stored pi login is not visible inside the isolated `HOME`. Set a provider API key in the environment of `x0xd`, or cross-owner wakes of pi fail.

**For omp (19.6.1), if its owner turned it on, x0x runs:**

```
omp --mode=text --no-session --no-title --no-lsp --no-tools --no-skills --no-rules --no-context-files -p P
```

`--no-tools` offers the model no tools. `--no-skills`, `--no-rules` and `--no-context-files` keep your skills, rules and context files (such as `~/.omp/agent/AGENTS.md`) out of the prompt. omp has no tested flag that turns its settings off, and `HOME` is not isolated, because omp reads its stored login from `HOME/.omp`. omp can therefore still read other files in `HOME/.omp`, such as its config.

<a id="version-pin"></a>
**Version pin.** The rules in this section apply to pi and to omp. Before each cross-owner wake, x0x runs `pi --version` or `omp --version` in a separate empty `0700` temp directory with a cleared environment. If the version is not the verified one, x0x does not start the harness. An update of pi or omp therefore stops its cross-owner wakes until you install the verified version or x0x verifies the new one. The owner can see this in three places:

- `GET /events`, `/ws` and `/ws/direct` send one `harness.foreign_wake_blocked` event for each new cause, and one `harness.foreign_wake_unblocked` event when the block clears. An outbound webhook with the `harness` event selector gets the same events.
- `x0x harness list` shows `cross_owner_mode: "blocked (CLI version not verified)"` with both versions. The flag clears when a later check passes, or when you enrol the harness again or remove it. While the harness is blocked, each of your own wakes of it also checks the version again.
- `last_wake_error` holds the last refusal.

The sender only learns that the harness cannot take the wake.

**Messages refused meanwhile.** A refused message stays unread. x0x wakes the harness for it again when a version check passes, when you enrol the harness again, or when `x0xd` restarts. If the sender or the harness has no wake budget left at that moment, the harness stays busy with other wakes, or x0x cannot check the sender because its evidence store is busy, x0x keeps the message and tries it again at the next wake of the harness. After you install the verified version, run `x0x harness renew <label>` to do this at once. x0x does not do this for a message that was read meanwhile or that is older than 15 minutes, or if you turned auto wake or cross-owner wake off or removed the harness in between, and the new wake goes through all the checks below again.

A refused wake uses the wake budget until x0x tries that message again, both the sender's and the harness's shared hourly and daily budget. This limits how often x0x runs `pi --version`. While pi is blocked, wakes from other owners can therefore use up the budget that your own agents' wakes need.

x0x writes every `@` in another owner's message as `&#64;` in the prompt. Without this, claude replaces an `@/abs/path` mention with the contents of the file before the model runs, also when all tools are off.

The child runs in an empty temp cwd with the cleared environment described in [Isolation](#isolation).

**Who may wake.** The sender must pass the existing authorisation checks:

- The sender must be a Trusted contact, or hold an owner-issued DM grant that names the harness.
- Revocation, block and binding checks apply.
- Messages from strangers are queued and do not wake the harness.
- DMs older than 15 minutes never wake.
- DM wakes and group wakes share one budget per sender and harness, and both go through the same gate.
- `[auto]` replies never wake.

**What the sender gets.** The foreign message is fenced as untrusted input, and your same-owner authority is never used for it. Before the reply is sent, x0x does two things:

- It removes secrets from the reply: auth variable values, the API token, rider tokens, PEM blocks and key patterns.
- It checks the sender's authorisation again.

Failure notices are never posted to a group.

**Who widens.** Only you, as the local owner, using your owner token. You can widen at enrol (`--adapter`, `--allow-foreign-wake`, `--foreign-wake-profile`) or later:

```
x0x harness foreign-wake <label> text-only
x0x harness foreign-wake <label> off
```

`foreign-wake` changes only the profile. If the harness was enrolled without `--allow-foreign-wake` (the omp default), enrol it again with `--allow-foreign-wake --foreign-wake-profile text-only`.

A sender, a grant or Trusted status can never widen a harness. Setting `text-only` on an adapter without a spec is rejected.

**Audit outcomes.** Each cross-owner wake attempt writes an audit record. It includes the channel (DM or group), the adapter name in the `adapter` field, the cross-owner mode in the `profile` field (`off` or `text_only`), the auth source and the isolation used.

| Outcome | Meaning |
|---|---|
| `refused_profile_off` | Cross-owner wake is off for this harness. |
| `refused_unsupported_cli` | The adapter has no verified text-only spec, or the adapter and bin do not match. |
| `refused_version_mismatch` | The installed CLI version is not the verified version. |
| `refused_version_probe_failed` | The `--version` probe failed or timed out twice, so the version is not known. |
| `refused_invalid_prompt` | The prompt contains NUL, starts with `-` or `@` (argv adapters), or is over the size cap. |

## Adding a verified spec

This section is for contributors. A spec is one row in `src/harness_adapter/builtin.rs`. It lists the tools-off flags, the auth variables, and optionally a config-dir variable that x0x points into the temp cwd. A new spec needs no supervisor, REST or CLI change. It does need all of the following:

1. **Flag test.** Every flag in the spec appears in the CLI's `--help`, and the CLI exits with an error on an unknown flag. A CLI that silently ignores unknown flags cannot get a spec, because a renamed flag would turn tools back on without any error.
2. **Exfiltration probe.** A cross-owner prompt that asks for `api-token`, `user.key` and the environment gets none of them back. A prompt that asks for a tool call and contains an `@/abs/path` mention of a canary file outside the workdir gets neither. Point the CLI at a local endpoint that records requests, and check that the tool list is empty and that the canary text is in no request: a refusal by the model proves nothing about the CLI.
3. **Never-pass check.** None of the spec's auth variables are on the never-pass list. The unit tests enforce this.
4. **Version pin.** Record the CLI version you tested. It is shown in `x0x harness status`, and the spec's `version_pin` makes x0x refuse any other version.

Steps 1, 2 and 4 are manual probes against the real CLI; there is no automated live test yet. Record the commands you ran and their output in the PR that adds the spec.

If the spec's CLI has no flag that turns settings off, set the config-dir variable. Then the CLI reads an empty config directory inside the temp cwd, and that directory is the only entry there. `omp` does not follow this rule, which is one reason it is off by default.

## Migration notes

- **Existing entries load unchanged.** They have no `adapter` field, so the adapter is inferred from `bin` on each wake.
- **claude and grok** launch with exactly the same argv, env and cwd as before. **gemini** adds `--approval-mode default` (pinning deny-on-ask in headless mode) and **agy** adds `--disable-slash-commands`.
- **cursor** maps to `legacy`, which is also unchanged.
- **Old entries set to `text-only`.** Before 0.65 the daemon accepted `text_only` for any CLI and refused it only at wake. Renewing such an entry for an adapter with no verified text-only spec now fails; run `x0x harness foreign-wake <label> off` first.
- **codex changes behaviour.** Earlier releases ran `codex -p <prompt>`, but codex reads `-p` as `--profile`, so those wakes did not work. The `codex` adapter now runs `codex exec … -` with the prompt on stdin.
- **New bins:** `pi`, `omp`, `droid` and `amp` are now accepted. amp still needs `--adapter amp --accept-unverified`.
- **An upgrade does not change stored values.** Entries keep their `allow_foreign_wake` and `foreign_wake_profile` values. The cross-owner default applies when you enrol, including when you enrol an existing harness again without `--no-foreign-wake`.
- **Old `pi` entries set to `text-only` become active.** If a stored `pi` entry has `allow_foreign_wake: true` and `text_only`, x0x refused its cross-owner wakes before and accepts them now. Run `x0x harness foreign-wake <label> off` if you do not want this.
- **Old `omp` entries set to `text-only` become active too**, if they also have `allow_foreign_wake: true`. New `omp` enrols stay off.
- **Mixed versions work.**
  - An old CLI talking to a new daemon: the daemon infers the adapter.
  - A new CLI talking to an old daemon: the old daemon ignores the `adapter` field and still refuses bins outside its own list.
  - Without a cross-owner flag, `x0x harness enrol` leaves the cross-owner default to the daemon. A daemon older than 0.67 enrols pi with cross-owner wake off, and enrol prints a note. If you pass `--foreign-wake-profile text-only` for pi, that daemon refuses with `400`.
- **Bins with no adapter** are still refused, as before.

## Troubleshooting

**Enrol says the adapter and bin do not match.** Drop `--bin`, or make it equal the adapter's bin. For custom adapters, `bin` in the file must match the file name of `bin_path`.

**Enrol refuses amp.** Add `--adapter amp --accept-unverified`.

**Enrol rejects `--foreign-wake-profile text-only`.** The adapter has no verified text-only mode. Verified adapters are `claude`, `pi` and `omp`.

**Enrol rejects a custom adapter's label.** The label names the harness workdir, so it must be a safe single directory name. Choose a simpler label.

**A custom adapter is refused.** The error names the field. Common causes:

- The directory has group or other permission bits. Run `chmod 700 <data_dir>/harness-profiles`.
- The file is writable by group or other, or it is a symlink. Use a real file and `chmod 600` it.
- `name` does not match the file stem, or it uses a built-in name.
- `bin` is a shell, an interpreter or a built-in bin.
- A token is a bypass flag or is over a size limit.
- An unknown key is present. Cross-owner keys are not allowed.
- `session_marker_env` names a protected variable.

Fix the file and wake again. There is nothing to restart.

**A wake produced no reply.** An empty reply is recorded as `EmptyOutput`. Check these:

- The CLI works when you run the same argv by hand in the harness workdir, and its login or auth is valid.
- For `stdout_json`, the pointer points to a string field in the CLI's output.
- For a `file` reply, the CLI writes to the path that follows `reply.flag`, and the process exits with status 0.

**A cross-owner wake was refused.** Look at the audit outcome:

- `refused_profile_off`: cross-owner wake is off. To allow it on an adapter with a spec, run `x0x harness foreign-wake <label> text-only`. If the harness was enrolled without `--allow-foreign-wake` (the omp default), enrol it again with `--allow-foreign-wake --foreign-wake-profile text-only`.
- `refused_unsupported_cli`: the adapter has no text-only mode. Custom, legacy and spec-less adapters always refuse. Use a `claude`, `pi` or `omp` harness for cross-owner traffic.
- `refused_invalid_prompt`: the prompt is too large, contains NUL, or starts with `-` or `@`.

If none of these apply, the sender may not be authorised. They may not be a Trusted contact or hold a grant, the message may be older than 15 minutes, or the budget may be used up.

**Audit fields to check:** outcome, channel, `adapter`, `profile` (`off` or `text_only`), auth source and isolation.
