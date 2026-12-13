# x0x-Fae Voice Companion ("the Fae")

> *Solo on one node, it is **your Fae** — a nimble local voice assistant bound to `x0xd`.*
> *Linked across the `x0x` gossip network, helpers cooperate as **the Fae** circle.*

`x0x-Fae` runs strictly out of process as a companion Python sidecar (`saorsa-labs/x0x-Fae`) so core `x0x` and `x0xd` binaries remain zero-bloat with no embedded ML or Python runtimes.

## Installing

```bash
x0x plugin install fae
```

Aliases `x0x-fae` and `personal-helper` are also accepted. Installation:
1. Clones or updates `saorsa-labs/x0x-Fae` under `~/.x0x/plugins/fae`.
2. Creates an isolated `uv` Python environment under `~/.x0x/plugins/fae/.venv`.
3. Writes `~/.x0x/plugins/fae.toml` and records the install in `~/.x0x/plugins/plugins.lock`.

## Voice Control Commands

```bash
x0x voice start      # or: x0x fae start
x0x voice status     # or: x0x fae status
x0x voice stop       # or: x0x fae stop
```

## Daemon Configuration (`config.toml`)

```toml
[plugins.fae] # alias: [plugins.personal_helper]
enabled = true
trigger_mode = "push_to_talk" # push_to_talk | wake_word | always_listening
wake_word = "hey fae"
speaker = "Chelsie"           # Chelsie | Ethan | Aiden
```
