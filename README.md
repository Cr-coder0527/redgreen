# redgreen

Find, prove, fix, lock. A local security pipeline that ends in regression tests.

Most security tools stop at a list of maybe-problems. redgreen keeps going: it runs free
scanners, confirms each finding with ordinary code (no AI in the verdict), and turns every
confirmed finding into a small test that fails while the bug exists and passes once you
fix it. Red to green.

> Status: early (v0.6). Expect rough edges.

## How it works

```
redgreen scan <dir>            # run scanners in Docker, merge into .redgreen/findings.sarif
redgreen triage <dir>          # judge findings with a local AI CLI -> .redgreen/triaged.json
redgreen prove <dir>           # re-check each finding with a non-AI oracle -> .redgreen/proofs.json
redgreen lock <dir>            # write a red test per confirmed finding into .redgreen/tests/
redgreen lock --verify <dir>   # re-run the saved tests: green means fixed, red means still there
redgreen report <dir>          # write .redgreen/report.md and .redgreen/report.sarif
redgreen baseline <dir>        # scan and write .redgreen-baseline.json: accept today's findings
redgreen check [--no-verify] <dir>  # scan, prove, re-run saved tests; exit 1 on new or red
```

1. **Find.** gitleaks, trivy, osv-scanner, checkov and opengrep run as containers with the
   source mounted read-only, all capabilities dropped, and no network unless the tool needs it
   (trivy, osv-scanner and opengrep do). Results merge into one deduplicated SARIF file.
2. **Prove.** Oracles re-read the code and lockfiles to decide whether a finding is real:
   secrets by rule shape and entropy, dependencies by installed version against the affected
   range, patterns by re-checking the flagged construct. Findings no oracle can judge stay
   `inconclusive`; nothing is marked confirmed without proof. An AI
   verdict from `triage` never confirms a finding; it can only mark it `triaged` or `dismissed`.
3. **Lock.** Each confirmed finding becomes a self-contained shell test. It must fail on the
   current tree; a test that passes on a vulnerable tree is rejected, not kept.
4. **Fix, then verify.** Fix the issue and run `redgreen lock --verify`. The tests flip to green.

## Install

Needs Go 1.23+ and Docker.

```
go install github.com/Munawarhussain729/redgreen/cmd/redgreen@latest
```

### From a release binary

Each tagged release attaches `redgreen_<version>_<os>_<arch>.tar.gz` for linux and darwin,
amd64 and arm64, plus `checksums.txt`. Replace the version and platform in this example:

```
VERSION=0.6.0
PLATFORM=linux_amd64
BASE=https://github.com/Munawarhussain729/redgreen/releases/download/v$VERSION
curl -fsSLO "$BASE/redgreen_${VERSION}_${PLATFORM}.tar.gz"
curl -fsSLO "$BASE/checksums.txt"
sha256sum --ignore-missing -c checksums.txt     # on macOS: shasum -a 256 --ignore-missing -c checksums.txt
tar -xzf "redgreen_${VERSION}_${PLATFORM}.tar.gz" redgreen
sudo install -m 0755 redgreen /usr/local/bin/redgreen
```

## Try it

```
redgreen scan .
redgreen triage .
redgreen prove .
redgreen report .
redgreen lock .
# fix something, then
redgreen lock --verify .
```

While a command runs, its steps are printed to stderr, and a long step repeats every 10 seconds
that it is still running. Results go to stdout.

Everything is written under `.redgreen/` in the scanned directory. Add it to `.gitignore`,
or commit `.redgreen/tests/` if you want the regression tests in your repo. redgreen refuses
to run if `.redgreen` or anything inside it is a symlink.

## Baseline and check

`redgreen baseline <dir>` scans the project and writes `.redgreen-baseline.json` at its root.
Commit that file. It lists each finding by id, rule and path, never by snippet or value.
Running it again keeps the `suppress` list. A suppression needs a reason:

```json
{
  "version": 1,
  "findings": [{ "id": "9b05ff442f358703d04b433036a2c43d", "rule": "aws-access-token", "path": "config.env" }],
  "suppress": [{ "id": "d58f49dfbdb34bb439c77e28684893f3", "reason": "test fixture, not a real key" }]
}
```

`redgreen check <dir>` scans, runs the proof oracles and re-runs any saved tests, then
judges each finding. It writes `.redgreen/report.md` and `.redgreen/report.sarif` and exits:

- `0` pass: every finding is in the baseline, suppressed or refuted, and no saved test is red
  outside the baseline.
- `1` fail: a new finding (not baselined, suppressed or refuted), or a saved test still red
  for a finding that is not accepted. Each failure prints its file, line, rule, verdict and
  evidence.
- `2` could not complete: a scanner did not run, the baseline is invalid, or a step failed.
  A baseline never turns an incomplete scan into a pass.

With no baseline file, every finding that is not refuted counts as new. `--no-verify` skips
running the saved tests and judges findings only. The baseline file is read as untrusted
input: it must be at most 1 MiB, must not be a symlink, and must match the schema exactly.

Saved tests live in `.redgreen/tests/`, and `status.json` there says which finding each one
covers. If the tests are committed without `status.json`, `check` exits `2` rather than
guess. On a fresh checkout with no `.redgreen/`, `check` finds no saved tests and judges
findings only.

Saved tests are shell scripts, so running `check` or `lock --verify` runs code from the
repository with your permissions. Each script gets an empty `HOME` and a short environment
(`PATH`, `TMPDIR`, `LANG`, `LC_ALL`). A child process can still read its parent's environment,
so that is not a sandbox. Before either command runs scripts, it prints a warning that names
`.redgreen/tests/`. On a repository you did not write, use `--no-verify`. A symbolic link in
`.redgreen/tests/` is refused.

## CI

The repository ships a composite GitHub Action at `action.yml`. It builds redgreen from its own
source at the action's ref, then runs `redgreen check` on a path. It uploads
`.redgreen/report.sarif` to code scanning, adds `.redgreen/report.md` to the job summary, and
fails the job with check's exit code: `0` pass, `1` new or still-red findings, `2` could not
complete.

| Input         | Default | Meaning                                                                                  |
|---------------|---------|------------------------------------------------------------------------------------------|
| `path`        | `.`     | Directory to check, relative to the workspace                                            |
| `verify`      | `true`  | `true` runs the saved lock tests too; `false` passes `--no-verify`. On pull requests the saved tests come from the base branch |
| `upload-sarif`| `true`  | Upload the SARIF report to code scanning (needs `security-events: write`)                |

The output `exit-code` holds check's exit code.

```yaml
name: redgreen

on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read
  security-events: write

jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
        with:
          persist-credentials: false
      - uses: Munawarhussain729/redgreen@v0.6.0
        with:
          path: .
```

Pin the action to a release tag or to a full commit SHA.

Permissions: `contents: read` is enough to check. `security-events: write` is needed only for the
SARIF upload. On pull requests from forks the token cannot write code scanning results, so the
upload step logs a warning and the job result still follows check's exit code.

On pull requests the action takes the baseline and the saved tests from the base branch. A pull
request cannot accept its own findings, and the saved tests it runs are the base branch's
copies. A script the pull request adds, edits or deletes under `.redgreen/tests/` is never run,
and neither is its `status.json`. `trust-head-baseline: "true"` changes only the baseline; it
does not change where the saved tests come from. Protect `.redgreen-baseline.json` and
`.redgreen/tests/` with CODEOWNERS, because what the base branch contains is what runs.

The example sets `persist-credentials: false` on the checkout step. The base-branch scripts run
inside the pull request's checkout, so a token left in `.git/config` would be readable by them.
The action fetches the base commit with the job token on the command line and stores nothing, so
the checkout does not need stored credentials.

What changes for pull requests:

- A test that a pull request adds does not run on that pull request. It runs once it is on the
  base branch.
- A pull request that fixes a locked bug turns the base branch's saved test green in its own
  checkout, as before.
- If the base branch has no saved tests, no saved test runs on the pull request. The log says so.
- The redgreen process gets only `PATH`, `HOME`, `TMPDIR`, `LANG`, `LC_ALL`, the Docker settings
  (`DOCKER_HOST`, `DOCKER_CONFIG`, `DOCKER_CONTEXT`), proxy variables and `XDG_RUNTIME_DIR`.
  Runner tokens are not passed on.
- Symbolic links under the base branch's `.redgreen/tests/` are dropped.

What still runs: a base-branch script can read any file in the pull request's checkout, and a
script that runs a tool on that tree (for example `go test ./...` or `npm test`) would run the
pull request's code. The generated tests use only `sh`, `find`, `grep` and `awk` on project
files, which is what the generator in this version writes. The action cannot check a script you
wrote by hand, so review saved tests as code. Do not run this action from
`pull_request_target`; it would run base-branch scripts with a write-scoped token against a
fork's checkout.

### Install in CI without the action

Use the release binary in a job when you do not want the composite action. Follow the
[release binary steps](#from-a-release-binary) and then run `redgreen check <path>` yourself.

## MCP server

`redgreen mcp` runs the pipeline as MCP tools over stdio, so an agent can drive it
directly:

```
claude mcp add redgreen -- redgreen mcp --root ~/Projects/yourrepo
```

Tools: `redgreen_scan`, `redgreen_prove`, `redgreen_lock` and
`redgreen_report`. Each takes a `dir` and returns a short summary plus structured
counts. `--root` bounds which directories the tools may touch (default: the working
directory); relative `dir` values resolve against the root and anything outside it
is refused. `redgreen_triage` is off by default because it sends redacted findings
to an AI CLI — start with `--allow-triage` to expose it. `redgreen_verify` is off
by default because it executes shell scripts in the project's `.redgreen/tests/`
directory — start with `--allow-verify` only for repos you trust. With `--allow-verify`
it also serves `redgreen_check`, which returns `pass` and the `failures` still open (new
findings and red tests, with file, line and evidence); the agent is done when `pass` is true.
`redgreen_verify` lists its still-red tests the same way.

## What leaves your machine

- Scanners run locally in containers. trivy fetches its vulnerability database, osv-scanner
  queries osv.dev with package names and versions, and opengrep downloads its rule set.
- The prove and lock stages make no AI calls and no network calls.
- `redgreen triage` sends redacted finding details and a redacted slice of the flagged code to
  an AI CLI you already use and are logged into (currently Claude Code). That CLI runs with
  read-only file tools inside a temporary redacted copy of the project, not the project itself.
  The copy leaves out `.env*`, key and credential files, symlinks, binaries and large files, and
  is deleted after the run. Redaction is pattern-based and can miss a secret with an unusual
  format or name, so skip `triage` on code you cannot share with that provider. redgreen never reads or forwards your login tokens. The scanned
  project's own Claude settings, hooks and MCP servers are not loaded; your user settings are,
  so permissions you granted there still apply.
- With `--local-model`, `redgreen triage` first sends the same redacted prompt to a model on
  your machine through Ollama (`http://127.0.0.1:11434` by default). Only findings the local
  model is unsure about, or rates high or critical, go on to Claude. The local model can
  record a verdict and raise severity, but it never dismisses or confirms a finding. A host
  that is not on this machine is refused unless you also pass `--allow-remote-ollama`, because
  the prompt would then leave the machine.

## Local model tier (optional)

Triage can run a local model before Claude. It is off by default.

```
ollama pull qwen3:8b
redgreen triage --local-model qwen3:8b .
```

Only `triage` uses the local model. Prove and lock still make no AI calls.

## Footprint

Measured on an Apple M1 with 16 GB RAM, scanning a 225-file TypeScript monorepo. Your numbers
will vary with project size and network speed.

| | |
|---|---|
| Binary | about 5 MB from `go install` (3.5 MB stripped), no third-party Go dependencies |
| Source | about 4,400 lines of Go, about 3,000 lines of tests |
| Memory, redgreen itself | 31 MB peak during `scan`, 8 MB for `prove`, `lock` and `report` |
| Memory, scanners | each runs in its own container, capped at 2 GB RAM, 2 CPUs and 256 processes |
| First `scan` | 80-90 s, including the one-time trivy vulnerability database download |
| Next project, first `scan` | about 35 s, the database is already there |
| Repeat `scan`, no files changed | 0.2 s, served from the cache |
| `prove`, `lock`, `lock --verify`, `report` | under 0.1 s each, no network and no AI calls |
| Docker images | 1.9 GB in total: gitleaks 57 MB, trivy 199 MB, opengrep 326 MB, osv-scanner 458 MB, checkov 897 MB |
| Results on disk | tens of KB per project: findings, proofs and tests were 12 KB, 16 KB and 32 KB |
| trivy database | 1.8 GB, downloaded once and shared by every project (`~/Library/Caches/redgreen` on macOS, `~/.cache/redgreen` on Linux, or `$REDGREEN_CACHE_DIR`) |

## Known limits

- opengrep runs from an image we build ourselves (see docker/opengrep/); it needs
  network access to download its ruleset on each scan.
- Oracles cover secrets, dependency versions, simple patterns and a few configuration rules
  (Dockerfile `USER` and `HEALTHCHECK`, GitHub workflow permissions). Other findings stay
  inconclusive.
- Routes that write data with no visible session or owner check (redgreen's `auth` opengrep
  rules) are reported as `inconclusive`, with evidence starting `suspected:`. A static rule cannot
  show that the request succeeds, or that middleware outside the file enforces the check, so
  these are never confirmed and get no lock test. Review each one.
  `redgreen sandbox` can replay them in Docker; see above.
- Published documentation keys (ending in `EXAMPLE` or `EXAMPLEKEY`) are not reported.
- Finding ids come from the flagged code, so they survive line moves. Editing that line, renaming
  the file, or adding an identical line above it gives a new id. Ids from 0.5.x do not carry over:
  run `scan`, `prove` and `lock` again after upgrading.
- A baseline accepts a flagged line, not a particular value or position. Replacing a baselined
  secret with another on the same line, or fixing one of several identical lines while adding the
  same line elsewhere in the file, is not reported as new.
- Generated tests are POSIX shell and read files; they do not exercise a running app.
- Generated secret and pattern tests count matching lines in the whole file, not a fixed line
  number, so adding or moving lines does not turn them green. When several identical lines
  are flagged, fixing one turns one test green, but the test cannot tell which copy was
  fixed, and removing an unflagged identical line also counts; rescan to confirm. Adding a
  new matching line turns a test red. Tests made by older versions must be regenerated with
  `scan`, `prove` and `lock`.
- `redgreen lock --verify` runs only `sh` on regular files inside `.redgreen/tests/` and
  ignores any command stored in `status.json`. The scripts still come from the project, so read
  them before running on code you do not trust: they run with an empty `HOME` but with your
  permissions, and a child can read its parent's environment. It exits non-zero while any test
  is red or cannot run, so it can gate CI.
- Scanner ignore and suppression files in the scanned project do not apply. gitleaks, osv-scanner
  and checkov run with redgreen's own configs, so `.gitleaks.toml`, `.gitleaksignore`, inline
  `gitleaks:allow`, `osv-scanner.toml`, `.checkov.yaml`, inline `trivy:ignore`, `tfsec:ignore`
  and `checkov:skip` cannot hide a finding. Trivy's and
  opengrep's ignore files were not honoured in testing either, so do not rely on them. To accept
  a finding, use the redgreen baseline (`redgreen baseline`).
  A committed secret under `.redgreen/` is still reported.
- `triage` reuses an earlier AI verdict for a finding whose redacted context, model and prompt
  version are unchanged. Verdicts are kept in redgreen's user cache, not in the project, so a
  committed file cannot dismiss a finding. A verdict can outlive a change to code outside the
  finding's context, so use `triage` again after such a change.
- Secret values are not written under `.redgreen/`: findings, proofs, triage state, reports
  and generated tests hold a `<redacted>` placeholder in place of a detected value. State
  written by 0.5.1 may still hold one, so delete `.redgreen/` and run `scan`, `prove` and
  `lock` again after upgrading.
- `.redgreen/` holds scan results and generated tests for the project. Add it to your
  `.gitignore` unless you want to commit the tests.

## Sandbox proof for suspected missing-auth routes (opt-in)

`redgreen sandbox` is a separate, explicit command. `scan`, `prove` and `lock` never run it.
It takes the findings that `prove` left as `suspected:` (unguarded Express write routes) and
replays the same write with no credentials in Docker. Only Express apps are supported for now.

```
redgreen sandbox install <dir>   # copy the project, npm ci --ignore-scripts (uses the network)
redgreen sandbox run <dir>       # replay the writes on an internal-only network, no network access
```

- A finding is `confirmed` only when the unauthenticated write returns 2xx and a GET on the same
  path changes (status or body). A 2xx alone is not enough. A rejected write is `inconclusive`,
  because that does not show the route is protected in general.
- Results go to `.redgreen/sandbox.json`. `proofs.json` is not changed, and `lock` makes no test from them.
- The app and probe containers run as your user, read-only, with no capabilities, no new
  privileges, memory, CPU and pid limits, and no host env or `.env` files. The app is on a
  network created with `--internal`, and only the probe reaches it, as the host `app`.
- Install is the only step with network access: npm fetches packages, so the install container
  can reach whatever npm can. Install scripts are disabled.
- The staged copy lives in your user cache (`REDGREEN_CACHE_DIR` or the OS cache dir), not in `.redgreen`.
- Limits: one write per finding, a body of `{}` and path parameters set to `1`, no seeded data,
  and the app must answer on port 3000. Routes mounted under a prefix elsewhere usually come back `inconclusive`.

## Claude Code skill

A skill that teaches an agent the redgreen workflow ships in `skills/redgreen/`. To install it:

```
cp -r skills/redgreen ~/.claude/skills/
```

## Roadmap

More lockfile types (pnpm, yarn, poetry, cargo), offline rules, parallel scanners, reachability
for dependency findings, and more oracles and test generators.

## Contribute and give feedback

- Tried it? Tell us how it went in [Discussions](https://github.com/Munawarhussain729/redgreen/discussions),
  good or bad.
- Found a wrong result? [Open an issue](https://github.com/Munawarhussain729/redgreen/issues/new/choose).
- Want to add an oracle or a fix? Read [CONTRIBUTING.md](CONTRIBUTING.md).
- If redgreen is useful to you, a star helps others find it.
- Interested in backing or investing in the project? Start a discussion.

## License

Apache-2.0
