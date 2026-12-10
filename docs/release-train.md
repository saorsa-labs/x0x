# Release trains (studio1 PR bundling)

How x0x changes reach `main`. PRs are reviewed and tested locally, then
bundled into one `train/<N>` PR. Ruling of 10 Dec 2026 (David): review and
test locally on macOS and Linux, bundle the checked PRs, and submit a single
PR to GitHub, because per-PR Actions runs take too long.

## 1. Why

GitHub-hosted runners have 4 vCPUs and 16 GB RAM. From 13 Nov 2026 the full
test set stopped going green there: `Test Suite` died with exit 143 while
compiling, and other jobs lost their runners (see `docs/cicd.md`, "Hosted CI
is the slim set"). Hosted `ci.yml` now runs only the library unit tests; the
full workspace suite runs nightly in `ci-full.yml` and on the studio1 trains,
which are the merge gate. Bundling means one Actions cycle per train instead
of one per PR.

## 2. Who this applies to

- Every coder and reviewer: Fable, Neon (`agy -p --mode plan`,
  gemini-4-neon-high), Opus (`claude -p`), Winston (Ben's agent, DeepSeek
  coder on his Studio).
- Local testing happens on David's Mac (macOS) and on the studio1 Lima VM
  `x0x-ci3` (Linux). NEVER on the shared Grok box: no Rust builds there,
  ever. `cargo build`, `test`, `check`, `clippy` and `doc` all count.
- Not allowed as coders or reviewers: GLM, ZCode, Cursor models, cloud
  agents, Codex. (Older train bodies name ZCode as a reviewer; that is
  history, not permission.)
- Nothing merges to `main`, and nothing is tagged or released, without
  David's explicit go. Agents never approve the `release` environment.

## 3. Branch names

- Member PRs: ordinary topic branches. Never use a `train/` prefix for
  member work.
- Train PR head: `train/<N>` on GitHub. N is the next integer after the most
  recent train; find it with
  `git log --merges --grep='from saorsa-labs/train/'` (train 157 was the
  last as of 10 Dec 2026). Numbers are never reused; an abandoned attempt
  keeps its number, so gaps are normal.
- Local train branch on studio1: `train<N>-<YYYY-MM-DD>` in `~/x0x-ci/train`
  (for example `train157-2026-11-26`).

## 4. Member PR flow

1. Open the PR as a draft (`gh pr create --draft`). Note: a member PR still
   triggers hosted CI today, draft or not (section 8).
2. Run the local checks for both OSes (section 5) on the exact head.
3. Review is exact-head: each verdict names the PR and the head SHA it
   reviewed, and is recorded as a file on David's Mac under
   `~/x0x-review/verdicts/`. If the head moves, every verdict is void.
4. Cross-review rule, two models per PR:
   - Neon-coded: Fable AND Opus.
   - Opus-coded: Fable AND Neon.
   - Fable-coded: Neon AND Opus.
   - Winston-coded: any two of Fable, Neon, Opus.
   (Train 148 accepted one reviewer for a test-only PR; treat two as the
   default and any exception as David's call.)
5. Record the approved head in the train's `approved.txt`, one line per PR:
   `<pr-number> <full-sha>`.

## 5. Local check lists

macOS, on David's Mac:

```
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
python3 scripts/ci/check-skill-size.py
RUSTDOCFLAGS="-D warnings" cargo doc --all-features --no-deps
scripts/check-panics.sh
python3 scripts/check-crate-direction.py
cargo zigbuild --release --locked --target x86_64-unknown-linux-gnu --bin x0xd
python3 scripts/dev/test-isolated.py nextest --all-features -- -E 'test(<name>)'
```

Targeted tests only on macOS: the isolated runner fails closed there for
network-namespace tests, so anything needing netns must run on Linux.

Linux, on `x0x-ci3`: the full suite, exactly as the harness runs it:

```
scripts/ci/nextest-isolated.sh --all-features --workspace -- --no-fail-fast
```

`ci-local.sh` adds `-E '!binary(x0x_0041_synthetic_kill_restart) and
!binary(file_v047_interop)'`: those rows execute x86_64-only binaries, which
QEMU on the aarch64 VM cannot run. That gap is real; the hosted run on the
merge push to `main` is what covers it. Any non-zero nextest exit is a FAIL
(rule of 16 Nov 2026): a run with tests "not run" is not a pass, whatever
the failed count says.

## 6. The studio1 VM

`ssh studio1@studio1.local`, then `limactl list`. The VM is `x0x-ci3`: Lima
vz, aarch64 Ubuntu 24.04, 24 CPUs, 96 GiB RAM, 200 GiB disk, Rust 1.95.0,
cargo-nextest 0.9.144. Mounts: `~` read-only, `~/x0x-ci` read-write at
`/x0x-ci`.

It is started with `limactl start x0x-ci3` (`ci-local.sh` does this itself
when the VM is not running). BUT: the VM is currently Stopped, and an agent
must not start it without checking with x0x/David first. studio1 also hosts
the DeepSeek models; David ruled (10 Dec, 12:29) that `x0x-ci3` and
`llama-server` are what get stopped if memory is tight, and roadmap D9
pauses studio1 work during the 0.63 soak.

The harness lives in `~/x0x-ci/`:

- `ci-local.sh <ref|PR|sha>` runs the five required checks: Format, Clippy,
  Documentation and the linux-x64-gnu zigbuild natively on studio1, and the
  Test Suite inside the VM.
- One run at a time: the `~/x0x-ci/.run.lock.d` mkdir lock. Train scripts
  wait while it exists.
- `~/x0x-ci/train<N>.sh` scripts assemble each train (section 7).
- aarch64 patching: `patch-aarch64-prepare.py` patches
  `prepare-v047-pinned.sh` and `prepare-released-h-s3-home.sh` to skip
  x86_64-binary execution (QEMU 8.2.2 SIGSEGVs on PIE x86_64 binaries) and
  cleans AppleDouble `._*` files out of `.git/objects/pack` for
  `nextest-reuse.py`.
- Logs: `~/x0x-ci/runs/` (`train<N>-build.out`, `train<N>-ci.out`, and a
  `<ref>-<sha>-<timestamp>/` directory per ci-local run).

## 7. Stacking PRs into the train

In `~/x0x-ci/train` (pattern of `train157.sh`):

```
A="$(git rev-parse --git-common-dir)/info/attributes"
printf 'CHANGELOG.md merge=union\ndocs/adr/consolidated/*.md merge=union\n' >> "$A"  # once
git fetch origin main
git checkout -B train<N>-<date> origin/main
# per member, in approved.txt order:
git fetch origin pull/<pr>/head
[ "$(git rev-parse FETCH_HEAD)" = "<approved-sha>" ] || # HEADMOVED: skip, needs re-review
git merge --no-ff -m "train<N>: #<pr>" <approved-sha>
python3 ~/x0x-ci/repin.py  # then commit "train<N>: repin after #<pr>" if index.json changed
```

- HEADMOVED: the pull head no longer matches the approved SHA. Skip the PR;
  it needs a fresh exact-head review before the next train.
- CONFLICT: if the only conflicted file is `docs/adr/consolidated/index.json`,
  take ours, commit, and let `repin.py` recompute the sha256 pins (IN-REPIN).
  Any other conflict: `git merge --abort` and drop the PR from this train.
- The union merge driver keeps both sides of `CHANGELOG.md` and the
  consolidated ADR slot files, so two PRs that each add a paragraph do not
  conflict. The repo's `.gitattributes` carries the CHANGELOG entry; the
  consolidated-ADR entry is local to the train clone. GitHub's own merge
  check does not honour union merges, which is one reason trains merge the
  exact SHAs locally.
- `repin.py` runs after every merge so `index.json` pins match the slot
  files; `adr-governance.yml` and `scripts/check-adr-consolidation.py` check
  the same thing.
- Stacked PRs (PR2 built on PR1) go into the train in stack order.

Then run the five checks on the result:
`./ci-local.sh $(git -C train rev-parse HEAD)`.

## 8. Hosted CI on the train PR

What the workflows do today (A15 amendment of 22 Nov 2026, pinned by
`scripts/ci/test_train_bundle_skip.py`): every job in `ci.yml`, `build.yml`,
`integration.yml`, `security.yml`, `release-custody-check.yml`,
`python-client-example.yml` and `adr-governance.yml` skips a PR when all
three hold: head branch starts with `train/`, head repo is this repo, and
the author is in `["dirvine"]`. Every agent acts as the `dirvine` account,
so a train PR we open runs NO hosted jobs. A job skipped by `if:` satisfies
a required check. The full hosted set runs on the push of the merge commit
to `main`, and the release gate reads that run. Member PRs always trigger
hosted CI when opened; nothing exempts them, draft or not.

David's 10 Dec ruling emphasises the opposite: members are checked locally
and the single train PR goes through Actions. With today's conditions that
cannot happen on a `train/<N>` head authored by dirvine. The only levers in
the workflows are the head branch name and the author, so today the one way
to get a hosted run on the bundle is a head branch that does not start with
`train/` — then every job runs and the required checks must genuinely pass.
But the member PRs will already have paid their own hosted runs when opened,
and the train script needs `refs/pull/<pr>/head`, so members must exist as
PRs. There is no way today to run Actions exactly once, on the bundle only.

Follow-up needing David's explicit go (do not edit workflows without it):
invert the skip, so hosted jobs run on `train/*` bundle PRs and skip
bundle-author member PRs instead. That change must touch the seven workflow
anchors, `scripts/ci/test_train_bundle_skip.py` and the A15 paragraph
together. Until he rules, keep the current pattern: train PR skips hosted
jobs, the studio1 run is the gate, and the merge push to `main` is the one
full hosted run.

## 9. Opening the train PR, the gate, and the merge

Open it from the pushed train branch:

```
gh pr create --draft --base main --head train/<N> \
  --title "train <N>: #a + #b + ..."
```

Body format, as in trains 148, 152 and 157 (#2210, #2216, #2234): the base
SHA the train was cut from; one line per member with its summary, its gate
("<reviewers> exact-head APPROVE @ <sha>") and anything David decided; the
studio1 ci-local result on the exact merged head ("Format/Clippy/Docs/Build/
Test Suite all PASS @ <train-head-sha>"); the ADR pin state ("All 15 ADR
pins match their files at this commit"); known follow-ups.

Gate before asking for the go:
- Five PASS lines from ci-local at the exact train head.
- Every member verdict matches the SHA that was merged.
- An exact-head verdict on the train head itself covering any
  merge-resolution or repin commits the train added.
- CI state on the train PR noted honestly (today: jobs skipped, counted as
  passing; see section 8).

Then report to x0x/Feynman and wait for David's explicit go. On his go:

```
gh pr merge <train-pr> --merge --match-head-commit <train-head-sha>
```

`--match-head-commit` aborts if the branch moved after review. The merge
push to `main` runs the full hosted set; watch it. Close each member PR with
a comment "landed via train <N>", and delete the `train/<N>` branch. No tag
and no release without a separate go from David.

## 10. Quick reference

1. Code on a topic branch; open a draft PR.
2. macOS checks on David's Mac (fmt, clippy, skill-size + doc, panics,
   crate-direction, zigbuild, targeted isolated tests).
3. Full Linux suite on `x0x-ci3` — ask x0x/David before starting the VM.
4. Two exact-head reviews per the cross-review rule; verdict files in
   `~/x0x-review/verdicts/`; never Grok box, never GLM/ZCode/Cursor/cloud/Codex.
5. Record `<pr> <sha>` in approved.txt.
6. Stack on studio1: `train<N>-<date>` off origin/main, `merge --no-ff`
   each approved SHA in order; HEADMOVED skips, real conflicts drop; repin.
7. `ci-local.sh <train-head>`: all five must PASS.
8. Push `train/<N>`; open the draft train PR with the standard body.
9. Verdicts at merged SHAs + verdict on merge/repin commits + CI state.
10. Report to x0x/Feynman; wait for David's go; `gh pr merge --merge
    --match-head-commit <sha>`; close members as landed via train N.
11. No tags or releases without David's go.
