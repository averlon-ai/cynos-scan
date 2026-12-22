# The smoke scan

Our workflow files name upstream's plugin directly ([upstream-bump.md](upstream-bump.md) lists
what), and the scan's agents run them with the model. When the two stop fitting together, nothing
fails: a renamed heading prints nothing, a new required draft field rejects every draft, a helper's
save stops working, and the scan recovers from most of it at a few retry turns each.
`scripts/e2e.sh native` cannot see it, because upstream's mock scan never runs the model.

`scripts/e2e-smoke.sh full|diff` does: it scans a two-file fixture with the real model and the
default settings, then `scripts/check-smoke-scan.mjs` reads the agents' traces. It checks that:

- the scan completed with a knowledge base, and upstream ran our workflow files;
- every helper printed its instructions and the severity rubric, and saved its result;
- no call of upstream's scan tools, or of our workflow's scripts, failed, and a draft was accepted;
- every progress line is one upstream's dashboard reads, in order;
- the fixture's vulnerability was found, and the tokens stayed under a ceiling.

It catches the misfits that show in a scan's traces, not a workflow that runs cleanly and says the
wrong thing, nor a lead that passes every check while it works around our workflow: read the traces
with `scripts/trace-summary.mjs` ([upstream-bump.md](upstream-bump.md), "Read the traces").

## When to run it

A scan costs about $1.50 before cynos's judge, at the default model's rates, and takes about 15
minutes (the full scan on gpt-6.1-sol, 2026-12-04; on DeepSeek V4 Pro each kind was $0.40 and 8
to 12 minutes), too slow for every pull request, so CI does not run it. Decide from the change, and
**ask before running it, with that cost**. Run it when the change can alter what the lead or a
helper is told, reads or calls:

| The change touches                                                                                                          | Run                                            |
| --------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------- |
| The upstream pin (`packages/engine/src/upstream-bump.ts`, the upstream workflow's pull request)                             | both                                           |
| `packages/engine/assets/scan-prompt/parts/`, its `scripts/`, `helper-full.md`, `helper-diff.md`                             | both, unless the part is used by one kind only |
| `references/core-scan.md`, `skills/security-scan/SKILL.md`                                                                  | `full`                                         |
| `skills/security-diff-scan/SKILL.md`                                                                                        | `diff`                                         |
| `prompt-template.ts`, `scan-plugin.ts`, the plugin's staging in `pipeline.ts`                                               | both                                           |
| The briefs and the lead's index (`knowledge-base/briefing.ts`, `knowledge-base/diff-briefing.ts`, `knowledge-base/diff.ts`) | the kind it builds                             |
| The flags or environment upstream gets (`scan-command.ts`, `runtime/native.ts`)                                             | `full`                                         |

Skip it for changes the scan's agents never see: reports, the CLI's output, docs, tests, CI, and
the docker runtime's hardening (`scripts/e2e-real.sh docker` covers that).

## Running it

```sh
bun run build
CYNOS_API_KEY=… bash scripts/e2e-smoke.sh full
```

It runs this checkout's build on the native runtime, or `CYNOS_BIN`. Its work dir goes under
`RUNNER_TEMP`, else `.e2e/`; keep it outside `/tmp` on macOS (Codex's sandbox fails there). The
scan's traces stay in the work dir. On a failure, read the check's message and the traces before
changing the workflow, and rerun once before blaming the change: the model misses at times. Report
the result, and the tokens and approximate cost it prints, in the pull request.
