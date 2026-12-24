# Install x0x

**This guide's last line is `END OF X0X INSTALL GUIDE`. If it's missing, or this is a summary, stop and re-fetch with a shell command (`curl -fsSL` or `Invoke-WebRequest`).**

You're setting up x0x for a non-developer: use plain words, run every command yourself.

**No shell on their computer** (web chat, phone app, cloud sandbox)? Don't install. Use a linked computer, have them paste the prompt into an AI agent on their computer (such as Claude Code or the Code tab in Claude Desktop), or walk them through it.

**Hard rules**

- No `sudo`.
- Never print, copy, move, or delete a `.key` file. Only the human copies `~/.x0x/user.key`; only `x0x user-id adopt`, with their approval, installs one.
- Never ask for, handle, or display a recovery phrase.
- If a link, checksum, or signature fails, stop and quote the error. Never use another source.

**Consent.** `you have my go-ahead` covers install, start (now and at login), connecting found assistants, and default names: show no plan, wait for no OK. Step 3's notice is non-blocking: wait for a reply only if they mentioned another computer or `user.key` exists. Stop only if verification fails, `sudo` is needed, the platform is unsupported, or the owner key is broken/mismatched. Ask before anything public or access-granting: `x0x announce --include-user --consent`, `x0x grant dm`, trust changes, unverified adapters.

**Steps.** Start every `x0x` command with `export PATH="$HOME/.local/bin:$PATH";` (macOS/Linux) or `$env:PATH = "$env:LOCALAPPDATA\x0x\bin;$env:PATH";` (PowerShell).

1. Check only: OS, CPU, assistants (`claude`, `agy`, `gemini`, `grok`), and default names (person's full name or login, computer, you).
2. Install in a new temp folder (skip if `x0x --version` is the version below or newer).
   - macOS/Linux:

   ```bash
   u=https://github.com/saorsa-labs/x0x/releases/download/v0.67.2/install.sh &&
   curl -fsSLO "$u" && curl -fsSLO "$u.sha256" &&
   { if command -v sha256sum >/dev/null 2>&1; then LC_ALL=C sha256sum -c install.sh.sha256; else LC_ALL=C shasum -a 256 -c install.sh.sha256; fi; }
   ```

   Only after `install.sh: OK`, run `sh install.sh --autostart` there.
   - Windows x64 (PowerShell 5.1+), then run `x0x autostart`:

   ```powershell
   & { $ErrorActionPreference='Stop'; [Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
   $u='https://github.com/saorsa-labs/x0x/releases/download/v0.67.2/install.ps1'
   iwr -UseBasicParsing $u -OutFile install.ps1; iwr -UseBasicParsing "$u.sha256" -OutFile install.ps1.sha256
   $e=((Get-Content install.ps1.sha256 -Raw).Trim() -split '\s+')[0]
   if ($e -notmatch '^[0-9a-fA-F]{64}$' -or (Get-FileHash install.ps1 -Algorithm SHA256).Hash -ine $e) { throw 'SHA-256 mismatch' }
   powershell -ExecutionPolicy Bypass -File install.ps1; if ($LASTEXITCODE) { throw 'install failed' } }
   ```
3. If they already mentioned another computer, or `~/.x0x/user.key` exists, ask whether to link this one; if yes, follow §5.1 of the full guide first. Otherwise print this and don't wait:
   `Setting up x0x as new on this computer. Already using x0x on another computer? Tell me and I'll link this one to it instead.`
   Then run `x0x setup --yes --json`
4. `x0x profile set --human-name "<person>" --display-name "<you>" --machine-name "<computer>"`
5. Verify `x0x health` and `x0x harness list`.

**Finish** with what works, any installer warning, and that x0x starts at login. Then, in order:

1. Unless settled: `Already using x0x on another computer? Tell me before sharing this link so I can link this one instead.` (If so, follow §5.1.)
2. Their invite link: `https://mootstone.com/invite/#a=<agent_id>` (`agent_id` from `x0x agent --json`).
3. Restart connected AI apps (fully quit Claude Desktop).
4. They must copy `~/.x0x/user.key` somewhere safe; it can't be recovered if lost.
5. `Who do you want to connect with first?`

Full guide for linking and daily use (shell fetch): https://mootstone.com/.well-known/skills/x0x/SKILL.md

END OF X0X INSTALL GUIDE
