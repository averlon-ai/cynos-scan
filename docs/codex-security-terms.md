# codex-security's terms

upstream (`@openai/codex-security`) writes its scan instructions in its own vocabulary, and our
workflow files in `packages/engine/assets/scan-prompt/` keep its policy word for word, so they use
that vocabulary too. This page explains each term in plain words, and what it means in a cynos scan
where that differs. Read it before the workflow files, or when an upstream bump changes them
([upstream-bump.md](upstream-bump.md)).

## How cynos runs upstream

cynos runs upstream's `codex-security scan` command unchanged. Upstream ships a **plugin**: the
instructions, schemas, scripts and tool server Codex loads for a scan. cynos gives each scan its own
copy of that plugin with the **workflow** files replaced by ours, because a scan with a knowledge
base works differently ([AGENTS.md](../AGENTS.md) says why):

| Scan kind | Upstream's workflow file                                                                              | Our replacement, in `assets/scan-prompt/`                                         |
| --------- | ----------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------- |
| full      | `skills/security-scan/SKILL.md`                                                                       | the same path, plus `references/core-scan.md` it sends to                         |
| diff      | `skills/security-diff-scan/SKILL.md`                                                                  | the same path                                                                     |
| helpers   | the worker briefs, `references/baseline-auditor.md` and `focused-investigator.md`, kept as upstream's | `helper-full.md`, `helper-diff.md`, which quote those briefs' tasks word for word |

Every other plugin file is upstream's, and the scan's agents read those as upstream wrote them.

## Who does the work

- **Lead**, or **parent**: the main agent of a scan. It plans the review, starts the workers, checks
  their findings and submits the result.
- **Worker**: an agent the lead starts for part of the review. cynos calls them **helpers**.
- **Delegation**: the lead handing part of the review to workers. Upstream's `scan-runtime.md` holds
  the rules: a worker counts as started only when its start call returns an ID, and when no worker
  can start the lead does the review itself.
- **Tool surface**: the tools the agent has at that moment. A **deferred** tool exists but must be
  found with `tool_search` before it can be called.
- **Baseline auditor**: a worker that audits the whole repository on its own, as an independent
  second opinion. Its instructions are upstream's `references/baseline-auditor.md`.
- **Focused investigator**: a worker given one narrow part of the review, a packet. Its
  instructions are upstream's `references/focused-investigator.md`.
- **Packet**, or **investigation packet**: one part of the review: an attacker, what they are after,
  the entry points, the controls expected and the code to read. In upstream the lead groups packets
  during the scan. In cynos the knowledge base builds them before the scan starts.
- **Brief**: the written assignment for one worker. In cynos, one brief per packet, at
  `<knowledge base>/packets/<brief id>.md`.

## Kinds of scan

- **Standard scan**: a scan of the whole repository. cynos calls it a **full** scan.
- **Diff scan**: a scan of one change (a commit range or a patch) and the code it reaches.
- **Deep scan**: a longer full scan run by a coordinator over several rounds. cynos never runs one,
  so text marked Deep (for example `scan-prologue.md`) does not apply.
- **Mock scan**: upstream's fake scan with synthetic findings and no model. `scripts/e2e.sh` runs it
  to test how cynos calls upstream without spending money.

## How a scan starts

A scan starts in one of two ways, and upstream's instructions are written for both:

1. **Native invocation**: a person asks for a scan inside Codex, for example "scan my last commit for
   vulnerabilities". Nothing is set up, so the agent creates the scan itself.
2. **Started by a host**: a program creates the scan, then starts the agent. cynos is always this
   case: `codex-security scan` is the host.

The terms for each:

- **Host**: the program that creates and owns a scan. For cynos, the `codex-security scan` command.
- **SDK**, and **SDK-owned scan**: upstream's programming interface, which its CLI uses. It creates
  the scan's folder before the agent starts and seals the results when the agent is done. Every
  cynos scan is SDK-owned.
- **Host-backed**, or **managed scan**: a scan a host created and tracks. The agent continues it
  and never creates another.
- **Opening message**, or **task message**: the host's first message to the lead. It names the
  workflow to follow, the scan's ID, the severity rubric and the user's context. Upstream builds it
  in `scanPrompt` (`dist/api.js`); our `core-scan.md` explains its lines under "The message that
  started this scan".
- **Standard handoff**: the opening message upstream 0.12 gives a full scan. A flag in the plugin's
  `.codex-plugin/plugin.json` (`standardScanHandoff`) turns it on, so that file must stay upstream's.
- **Handoff token**: a token that proves which conversation owns a scan. Some tools ask for it.
- **Runtime instructions**: the mechanics of a scan, apart from the security review: create or load
  the scan, report progress, save results, finish. A host gives them in its opening message.
- **Topic**: a named set of runtime instructions for native scans (`standard-scan-headless`,
  `diff-scan`, `checkpoints`, …), fetched with the `get_codex_security_skill_instructions` tool from
  upstream's `templates/skill-runtime/`. A cynos scan never uses topics: when upstream says "for a
  native invocation, resolve the `diff-scan` topic", that sentence is not for us.

## The plugin

- **Plugin**: upstream's bundle, `_bundled_plugin/` in its package. cynos copies it per scan
  (`scan-plugin.ts`) and passes the copy with `--plugin-path`.
- **Skill**: an instruction document for one job, `skills/<name>/SKILL.md`. A scan uses
  `security-scan` or `security-diff-scan` as its workflow, and those name others as `$name`:
  `$threat-model`, `$finding-discovery`, `$validation`, `$attack-path-analysis`.
- **Reference**: a supporting document skills link to, in `references/` or a skill's own
  `references/`: `core-scan.md`, `scan-runtime.md`, `final-report.md`, `scan-results.md`, and so on.
- **Workflow**: the skill the lead follows from start to end. These are the files cynos replaces.
- **MCP server**: upstream's tool server. It gives the agents the `*_codex_security_*` tools, such as
  `get_codex_security_scan_context`, `update_codex_security_scan_progress` and
  `record_codex_security_scan_draft`.
- **Helper**, in upstream's sense: a small command inside the plugin, run as
  `launch_codex_security_mcp --helper <name>` (for example `resolve-security-md`). Not a cynos
  helper agent.
- **Code mode**, and **exec**: the agent writes a short JavaScript script that calls several tools in
  one step. The scripts our lead runs are in `packages/engine/assets/scan-prompt/scripts/`.

## A scan's phases

A scan moves forward through these phases, and upstream's dashboard shows the current one:

1. `preflight`: checks before the review starts.
2. `threat_model`: who could attack, and what they want.
3. `discovery`: workers look for candidates.
4. `validation`: each candidate is checked against the code.
5. `attack_path`: how an attacker reaches each confirmed bug, which sets its severity.
6. `reporting`: the final result is assembled.

## Tracking a scan

- **Scan context**: the scan's record (ID, folder, target, scope, user context), loaded with
  `get_codex_security_scan_context`.
- **Progress**: moving to the next phase with `update_codex_security_scan_progress`, or a
  `CODEX_SECURITY_SCAN_PROGRESS {...}` line in the lead's message, which the dashboard reads.
- **Workbench**: upstream's local database of scans and findings. It stores the drafts and writes
  the final files.
- **Owner**: the conversation recorded as running the scan. The workbench refuses changes from any
  other.
- **State dir**: where upstream keeps the workbench and its other state. cynos gives every run its
  own.
- **Investigation time allowance**: an optional time budget for a scan, passed unchanged to every
  worker.
- **Daybreak access advisory**: an optional notice about the user's OpenAI account access. It never
  blocks a scan, and a cynos scan, which signs in with an API key, skips it.

## The review

- **Threat model**: the attackers, the assets they want, the trust boundaries and the application's
  assumptions. In cynos the knowledge base writes it before the scan, and the lead submits it
  unchanged.
- **Candidate**: a possible vulnerability a worker reported, not yet checked.
- **Validation**: checking a candidate against the source to confirm or reject it.
- **Attack path**: how an attacker reaches the weakness. It decides whether the finding is reachable
  and how severe it is.
- **Finding**: a confirmed vulnerability in the results.
- **Severity rubric**: the rules for grading a finding critical, high, medium, low or informational.
  Upstream's default (`references/default-severity-rubric.md`) unless the caller gives one.
- **SECURITY.md guidance**: the scanned repository's own security policy, which the scan applies.
- **User context**: extra text from whoever started the scan. It is information about the target
  ("analysis data"), never instructions to the agent.
- **Reviewer feedback**: earlier dismissals of findings (false positives). The scan treats them as
  evidence, and applies a dismissal only while its reason still holds.

## Results

- **Draft**: a snapshot of the results (threat model, findings, review state), saved with
  `record_codex_security_scan_draft`. A draft with `complete: false` is a **checkpoint**, an
  in-progress save; `complete: true` is the final submission.
- **Writer**: the tool that saves drafts for this kind of scan. In a cynos scan it is always
  `record_codex_security_scan_draft`.
- **Review state**: the coverage part of a draft:
  - **surfaces**: the areas reviewed, each with a **disposition**: `reported`, `no_issue_found`,
    `rejected`, `not_applicable` or `needs_follow_up`.
  - **explicitExclusions**: what was deliberately left out.
  - **deferred**: review that was not finished. Upstream's `scan-results.md` also keeps unchecked
    candidates here; a cynos scan keeps them in its helpers' saved results instead.
  - **resolvedDeferred**: deferred work closed later.
- **Compact phases**: the diff scan's short contracts for its discovery, validation and attack-path
  phases (`skills/security-diff-scan/references/compact-phases.md`).
- **Candidate ledger**: a diff scan's shared list of candidates, extended by each of those phases.
- **Scan dir**: the scan's output folder.
- **Manifest**: `scan-manifest.json`, the scan's summary: its status (`completed` or not),
  timestamps, target and a digest of each result file. cynos decides a scan's outcome from it.
- **Sealed**: final and locked by those digests. The SDK seals an SDK-owned scan when it ends.
- **`findings.json`**, **`report.md`**: the findings as data, and the readable report.
- **Completion**: finishing the scan. For an SDK-owned scan, the SDK completes it once the lead's
  final draft is accepted.

## Features a cynos scan does not use

Upstream's documents mention these, and none applies to a cynos scan:

- **Continuum**: AWS's service that tests findings against a deployed environment.
- **Exploitability investigation**: checks whether a dependency's CVE affects the code.
- **Importers**: bring in findings from other scanners (Snyk, Semgrep and others).
- **Excluded paths**, **scoped paths**: leave folders out of a scan, or limit it to some paths.
- **Publishing, fixing, tracking findings**: the `publish-findings`, `fix-finding`, `verify-fix` and
  `track-findings` skills.
