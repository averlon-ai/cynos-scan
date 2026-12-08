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

## Read upstream's file; copy only what must be inside ours

Read upstream's own file rather than copying it: print it from the staged plugin
(`$CODEX_SECURITY_PLUGIN_ROOT/...`), as each helper's first exec prints the severity rubric. Copy
into `assets/scan-prompt/` only a passage that must sit inside one of our documents, and add it to
`POLICY` in `scan-plugin.test.ts`.

`prompt-template.test.ts` and `scan-plugin.test.ts` pin what a test can: the printed headings, the
draft's schema, every plugin file the workflow names, upstream's policy kept word for word, listing
every passage that changed, and the `security-scan` skill's diff against upstream's in
`fixtures/*.diff`. The rest is the review above. `UPDATE_GOLDEN=1 bun test` rewrites the golden
files (the docker renders and that diff) to what the code now produces; review their diff as the
change.
