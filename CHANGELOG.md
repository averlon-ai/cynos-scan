# Changelog

## 0.3.4 - 2026-12-22

### Added

- A scan's knowledge base reviews CI and CD pipelines: GitHub Actions workflows and local actions, GitLab CI, Jenkins, CircleCI, Azure Pipelines and others. A pipeline runs on events an outside party can send, such as a pull request or a comment, and often with the repository's secrets, but its files were left out of the threat model, so a scan could miss an injection in one.

### Changed

- Scans run `@openai/codex-security` 0.12.1 (was 0.9.1), with Codex 0.172.0 (was 0.167.0). The first Docker scan after upgrading prepares a new image; `cynos doctor --runtime docker --fix` does it ahead of time.
- Files in a tracked `build/` directory are reviewed as source. A configuration, data or SQL file over 1,000 lines is reviewed too when it has a role in the architecture, such as a long release pipeline or a Helm chart's values; before, its length alone left it out.
- The first scan of a repository after upgrading asks the knowledge base's questions of every file again, so it takes longer and costs more than the ones after it.

### Fixed

- A Docker scan on a Mac no longer fails now and then because Codex's sandbox could not start. Each scan writes its results to a Docker volume of its own, and they are copied to the run directory when the scan ends, including after a failure or cancellation. If the copy fails, the error names the container that holds them.
- A scan no longer ends early, with "The latest saved scan draft is incomplete", when its lead agent writes a progress line in a reply of its own.
- Building the knowledge base sends Cynos at most 50 file and function questions at once (a diff scan could send 96), and requests that fail together no longer all retry at the same moment.
- `cynos debug bundle` leaves out SQLite's rollback journals, as it does the databases they belong to.

## 0.3.3 - 2026-12-09

### Added

- `cynos scan` scans a checkout with uncommitted or untracked files as its working tree. Such a scan used to run to the end and then fail with "CLI scan revision does not match the requested checkout commit". A note before the scan says the working tree is reviewed; `--format json` gives `scannedSha: null` and the tree's `snapshotDigest`; `scans list` shows it as `@ working tree <hash>`; and `--since-last-scan` does not count it, since it is no commit. `--diff` still scans the committed change. Engine callers opt in with `ScanConfig.acceptsWorkingTree`; without it, a full scan of a checkout with uncommitted changes is refused before anything starts.
- In an interactive terminal, cynos offers a newer version before the command runs: update now (through the package manager that installed it, after which the new version runs the same command), skip until tomorrow, or skip until the next version. Where nobody can answer (`--quiet`, `--json` or `--format json`, stdin not a terminal, npx or a project install), the one-line notice after the command stays. `CI`, `CYNOS_NO_UPDATE_NOTICE` and `NO_UPDATE_NOTIFIER` turn both off. Each package now keeps its own update-check cache, so the first run after upgrading checks again.

### Changed

- A scan that names no model uses `openai/gpt-6.1-sol` (was `deepseek/deepseek-v4-pro-0813`). Set `CYNOS_SCAN_MODEL` to choose another.
- The scan's threat model now accounts for the repository's security files. The architecture review starts from a map of the files with a security label or architecture role and the project's own documentation, then reviews, in rounds, the files no session has opened yet, until a round changes little. Every file that decides access or runs code reaches a helper. Attackers are described by what they hold and lack, and the controls the threat model names are given to helpers as untested.
- A scan with a knowledge base splits its work into up to 16 investigation packets (was 8) and runs up to 20 helpers at once (was 12).
- Every Codex session a scan starts asks Cynos to give the model back its own earlier reasoning, and starts without the web search tool.

### Fixed

- A scan of a checkout with no commit no longer uses the knowledge-base cache. It failed to save one, later scans then silently saved nothing, and a restore could pick another repository's cache. Such a scan now builds its knowledge base every time, and says so before it starts.

## 0.3.2 - 2026-11-26

### Added

- A scan that calls the model reports its start and finish to Cynos, with the scan's own key, so a failed or slow scan is seen without you reporting it. It sends the outcome, duration, scan kind, runtime, CLI version, each phase's status and duration, and the number of files scanned; on failure, the failed phase and its error message with the key, the checkout's path and the home directory removed. The repository is sent only as a hash, and no code or findings are sent. A mock scan and `--dry-run` send nothing, and a report that can't be sent never fails the scan. See [Scan telemetry](packages/cli/README.md#scan-telemetry).

### Fixed

- A native scan in a terminal no longer ends by asking "Open findings for review?", which opened a patch review cynos does not offer. The dashboard no longer reads the keyboard during a scan.
- A scan no longer fails at the end with "The latest saved scan draft is incomplete" after resubmitting an already accepted draft. The scan's workflow now says that a later draft must be complete and must keep the findings already submitted.
- A scan no longer slows to a crawl on a repository with very long runs of one character: a remote URL with many slashes, a C file with a long run of spaces or name characters, or a long minified line. These were read with patterns that took quadratic time on such input.

## 0.3.1 - 2026-11-24

### Fixed

- Keep Codex's temporary sandbox launchers on a private tmpfs in Docker runs, preventing Docker Desktop on Mac from deleting active launchers and breaking subsequent shell commands.
- Point scan drafts and validation retries to the draft tool's schema, avoiding rejected threat-model scope fields.
- Require trace checks to account for every failed call, including yielded exec cells, and exclude duplicate run directories and the check's own sessions.

## 0.3.0 - 2026-11-19

### Changed

- **Breaking:** scan history commands read each scan's run directory for both native and Docker runs. Use `scans list`, `scans findings`, `scans export`, and `scans logs`; the previous `scans show` command is removed.
- **Breaking:** simplify the scan and garbage-collection interfaces. Model selection uses `CYNOS_SCAN_MODEL`; removed scan flags include `--model`, `--effort`, `--mode`, `--max-time`, `--no-knowledge-base`, `--load-apparmor`, `--no-judge`, and `--no-routing`. `gc --max-cache-size` is also removed (the cache limit is 2 GiB); see the CLI command reference for supported options.
- Debug bundles exclude session transcripts and read results from the scan's run directory.
- Rewrite the user guide and move public release documentation to `CONTRIBUTING.md`.

### Fixed

- Save helper results through a script and use slug identities for findings, avoiding invalid helper output and finding identifiers.
- Include the release's scanner image digest in both the engine and bundled CLI packages, and verify both pins before publishing.
- Stop releases on registry inspection errors; only an explicit missing manifest allows a new image version.
