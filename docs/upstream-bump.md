# Moving the upstream pin

upstream (`@openai/codex-security`) releases every few days, and its result format has changed
between minor versions. This is what a bump changes, and what its review must check by hand
because no test can.

## The bump

The pin moves only through `bun packages/engine/src/upstream-bump.ts [--version X.Y.Z]`, never by
editing a `package.json`. The script rewrites every place the version is pinned
(both packages' dependency, `UPSTREAM_PIN`, the scanner image's tarball sha256, the vendored files
and their sha256) and reports what changed. Its doc comment lists them.

## Why the unit tests are not enough

The unit tests feed classify(), reports and the runtimes upstream's output as fixtures, so they
cannot tell when upstream changed. **Any change to how upstream is invoked or read needs
`scripts/e2e.sh native`**: it caught coverage completeness gone from upstream's result when the pin
moved from 0.2.0 to 0.7.0, while every unit test passed.

## The scan's workflow depends on upstream's plugin files

`assets/scan-prompt/` holds our copies of upstream's workflow files ([AGENTS.md](../AGENTS.md) says why).
`REPLACED_WORKFLOW_SHA256` pins the upstream files they are written against: a pin with other ones
stops every scan until ours are reviewed against them. They name the rest of the plugin directly:
the workflows' phases, the `$threat-model`, `$finding-discovery`, `$validation` and
`$attack-path-analysis` skills, `core-scan.md`'s policy sections, `scan-runtime.md`'s progress
phases, `final-report.md`, and the tools and schemas the scripts call.

Upstream rewrites these between releases, and nothing fails when it does: a renamed heading prints
nothing, a new required field rejects every draft, a reordered phase contradicts the plan, and the
e2e's mock scan never runs the model to notice. Run [the smoke scan](smoke-scan.md) on a bump, both
kinds: it catches what shows in a scan's traces. And whenever the pin moves, diff the old and new
versions of each of these, and update what depends on them in the same change:

- **The plugin**: `_bundled_plugin/` (`skills/`, `references/`, `schemas/`), against the prompt
  files and their scripts.
- **The task message**: upstream's opening message to the lead (`scanPrompt` in `dist/api.js`).
  The workflows quote its lines ("The message that started this scan"), and a release can change
  the scan there rather than in the plugin (0.9.1 added the severity rubric that way).
- **The scan's inputs**: `codex-security scan --help` and the `CODEX_SECURITY_*` switches upstream
  reads. The workflows rely on what cynos passes (`--rubric` only when the caller gives one, and
  every helper prints the scan's rubric, the caller's or upstream's default, from `{{RUBRIC}}`);
  check a new flag or switch against `scan-command.ts`, `nativeEnvironment`'s allow-list and the
  docker runtime's `-e` list.
- **The knowledge base**: `REVIEWER_TASK` (`architecture.ts`) follows `references/threat-model.md`
  and no test checks it; `packetRules` (`knowledge-base/diff.ts`) reads `core-scan.md`'s grouping
  steps and finding-discovery's diff rule, and throws when they move; `dist/knowledge-base.js` is
  how upstream reads our knowledge base.

## Review our workflow files sentence by sentence

Before the pull request is opened, read each of our workflow files (`skills/*/SKILL.md`,
`references/core-scan.md`, `parts/*.md`, `helper-*.md`) beside upstream's new version, and put
every upstream sentence in ours into one of three groups:

- **Policy** (the severity rules, the secrets standard, what validation establishes, the helpers'
  tasks): keep it word for word, and pin it in `POLICY` in `scan-plugin.test.ts`.
- **Mechanics a cynos scan replaces** (how work is split, started, returned and submitted; native
  setup; storage the knowledge base already holds): drop it, or rewrite it as what this scan does.
  Keeping a line the lead must then be told not to follow costs the lead a decision and the
  reviewer a question.
- **New or changed**: say how this scan meets it, or why it does not apply.

Ours then says only what cynos adds, and points to upstream's file for the rest (`compact-phases.md`
holds the diff phases' contracts; our stage says what this scan adds to them). List the result in
the pull request as a table: each changed passage, its group, and what ours does about it.

Every skill we replace has a `fixtures/<skill>.SKILL.md.diff`, ours against upstream's; review that
diff as the change. A new replaced file gets one in the same change.

Three rules from the scans of 0.12:

- **The two kinds share `parts/`.** `drafts.md`, `helpers.md` and the rest are included by both the
  full and the diff workflow. When a release changes how one kind starts or ends (0.12 made the
  diff lead complete its own scan, while the SDK still finishes a full one), reread each part
  against both kinds' opening messages, and write what differs in the kind's own file, not as a
  clause in the shared one.
- **The opening message outranks our skill.** The lead takes upstream's opening message as the
  user's own words and follows it over any skill: told to leave out a line that message asks for,
  it reasons "explicit user instructions take precedence over skill" and keeps it. Where a line of
  that message does not fit a cynos scan, make following it harmless, do it in a script, or say
  what it means for this scan; never forbid it.
- **Name the failure before adding a note.** A new upstream line can look as if it conflicts with
  ours without doing so (0.12's "preserve unresolved candidates in `reviewState.deferred`" against
  `drafts.md`'s "never to park a finding": a candidate is not yet a finding). Add a cynos note on an
  upstream line only for a failure it prevents, seen in a scan's traces or shown by reading the
  two; otherwise follow upstream.

## Account for every file that changed

The list above is what our files name; a release changes the rest of the package too. Diff the
whole installed package, old against new (`diff -rq -x node_modules` of the two
`node_modules/@openai/codex-security`, skipping `.map` files), read the release notes of every
version in between, and account for each changed, added or removed file: what in cynos depends on
it, or why nothing does (a command a scan never runs, Deep or Windows only, a flag cynos never
passes). Beyond the plugin and the task message, that covers:

- **`dist/`**: how upstream accepts a `--plugin-path` plugin (`validatePluginRoot`,
  `copyPluginTree`), finds Codex (`CODEX_BIN`, `upstream.ts`), reads `CODEX_HOME` and the state
  dir, and ends a scan (exit codes, the manifest's terminal status, `results.ts`). A file it now
  writes into the state dir or the scan dir (0.12's SQLite scan locks and their `-journal`) must
  meet `debug-bundle.ts`'s `leaveOut`, `gc` and the `scans` commands.
- **The plugin's runtime files**: `.mcp.json`, `.codex-plugin/plugin.json` (its `codexSecurity`
  flags choose the task message), `mcp/` and `scripts/`. Check what the MCP server and its launcher
  need inside the docker runtime (binaries, Node features such as `node:sqlite`, writable paths,
  syscalls the seccomp profile allows), and the input and output of every tool our scripts call.
- **The manifest and result**: `schemas/scan-manifest.schema.json` against the fields
  `pipeline.ts` and `results.ts` read.
- **The Codex it pins**: the `config.toml` keys and `model_providers` fields `scan-command.ts`
  sets, and the model catalog's format (`writeModelCatalog`).
- **A reference our documents print or link to** that now says something else: the lead reads both,
  so ours must say how this scan meets it (0.12's `scan-results.md` asks for candidate checkpoints
  in `reviewState.deferred`; `core-scan.md` says the helpers' saved results are those).

The pull request lists what changed and what was done about each.

## Run it on both runtimes

A bump changes what runs inside the docker runtime as well as natively (0.12 replaced the MCP
server's native addon with `node:sqlite`), and the two runtimes give upstream a different
filesystem, user and sandbox. On the bumped tree, run:

- `bun run check`.
- `scripts/e2e.sh native` and `scripts/e2e.sh docker`: upstream's mock scan, no key.
- `scripts/e2e-smoke.sh full` and `diff`: real scans on the native runtime, checked against the
  workflow. Ask first: [the smoke scan](smoke-scan.md) gives the cost.
- `scripts/e2e-real.sh docker`: a real scan in the hardened image. Ask first: it costs money.

Then read the results, not only the exit codes: each scan's outcome, findings and report.

## Read the traces

A passing smoke check says the workflow and upstream fit; it does not say the lead followed the
workflow. 0.12's smoke scans passed while the full lead wrote a progress line that went back a phase
and the diff lead added upstream's worker-progress line to every helper's first message, having
weighed our skill against the opening message and chosen the message. For every real scan of the
bump, run

```sh
node scripts/trace-summary.mjs <the scan's work dir>
```

and read, for the lead and each helper: its failed calls, the lead's progress lines in order, lines
it added to a helper's first message, files it read more than once (a schema the draft tool checks,
a reference already printed), and the reasoning where it weighs one instruction against another.
Each of those is a place our workflow said something the agent did not take, or did not say
something it needed. Fix what our files cause, rerun the kind it touches, and report the rest.

Report each run in the pull request, and any not run as not run.

## Read upstream's file; copy only what must be inside ours

Read upstream's own file rather than copying it: print it from the staged plugin
(`$CODEX_SECURITY_PLUGIN_ROOT/...`), as each helper's first exec prints the severity rubric. Copy
into `assets/scan-prompt/` only a passage that must sit inside one of our documents, and add it to
`POLICY` in `scan-plugin.test.ts`.

`prompt-template.test.ts` and `scan-plugin.test.ts` pin what a test can: the printed headings, the
draft's schema, every plugin file the workflow names, upstream's policy kept word for word, listing
every passage that changed, and each replaced skill's diff against upstream's in
`fixtures/*.SKILL.md.diff`. The rest is the review above. `UPDATE_GOLDEN=1 bun test` rewrites the
golden files (the docker renders and those diffs) to what the code now produces; review their diff
as the change.

## Handing the pull request over

Open it as a draft, and ask for review only once all of this is done and in its description:

- CI has passed, the install smoke test on docker included.
- Both runtimes' e2e and both smoke scans ran, with their traces read. A run that could not be
  done (Docker Desktop not answering) is listed as not run, with why.
- Each upstream change is explained in plain terms with a small example of what the lead did
  before and does now, in the words of [docs/codex-security-terms.md](codex-security-terms.md).
  Update that file when a release renames or adds a concept (0.12's phase contracts in
  `compact-phases.md`, "the selected writer").
