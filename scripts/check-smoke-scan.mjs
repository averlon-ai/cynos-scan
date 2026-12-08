#!/usr/bin/env node
// Checks that a real scan of e2e-smoke.sh's fixture ran the scan's workflow as written: that the
// workflow and upstream's plugin still fit together. e2e-smoke.sh runs it after the scan.
//
// Our workflow files name upstream's plugin directly (its files, skills, tools, schemas and
// progress phases), and upstream rewrites them between releases with nothing failing: a file
// renamed prints nothing, a new required draft field rejects every draft, a phase reordered
// contradicts the plan, a helper's save that stops working leaves the lead without its findings.
// upstream's mock scan never runs the model, so it cannot see any of it, and a scan recovers from
// most of it at a few retry turns each, so a scan's outcome hides it too. What shows it is the
// scan's agents' traces and the files they left, so each property the workflow promises is
// checked there, against upstream's own text and parsers rather than a copy of them:
//
//   1  outcome    the scan completed (upstream's manifest, no warnings), with a knowledge base
//   2  plugin     upstream ran our workflow: the run's plugin has the kind's workflow files ours
//   3  printed    every helper's first exec printed its instructions and the severity rubric whole
//   4  tools      no call of upstream's scan tools failed, and a draft was accepted
//   5  progress   every progress line of the lead's is one upstream's dashboard reads, in its order
//   6  helpers    every helper the lead's index lists saved its result where the lead reads it
//   7  scripts    no exec cell running a script of our workflow failed
//   8  finding    the fixture's known vulnerability was found
//   9  tokens     the scan's tokens stay under a ceiling: an agent looping on the workflow shows
//                 here first; the cost is printed, approximate (routing and the judge are not in
//                 the traces)
//
//   node scripts/check-smoke-scan.mjs <work> --kind full|diff --cynos <dir> \
//     --finding CWE-89:app.py [--finding CWE-78,CWE-77:server.py] --max-tokens <n>
//
// <work> is e2e-smoke.sh's work dir: scan.json (the CLI's --format json result) and the state dir
// the scan ran with (state/), on the native runtime, whose traces name the scan dir as their
// working directory. --cynos is a directory of the cynos install the scan ran, as for
// check-scan-traces.mjs: upstream's plugin and parsers are found from there. Exits 1 when any check
// fails, after printing every check's result.
import { existsSync, readFileSync, realpathSync } from 'node:fs';
import { basename, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { parseArgs } from 'node:util';
import {
  agentName,
  contentText,
  packageDir,
  pluginChanges,
  traceCalls,
  traceFiles,
  traceFolders,
} from './check-scan-traces.mjs';

/**
 * The workflow files of ours each kind of scan runs (REPLACED_WORKFLOW_SHA256 in the engine's
 * constants.ts; the test holds the two the same).
 */
export const WORKFLOW_FILES = {
  full: ['references/core-scan.md', 'skills/security-scan/SKILL.md'],
  diff: ['skills/security-diff-scan/SKILL.md'],
};

/** upstream's scan tools, as the traces name them (server/tool). */
const SCAN_TOOLS = 'codex-security/';
const DRAFT_TOOL = 'codex-security/record_codex_security_scan_draft';

/** The prefix of a progress line, which upstream's dashboard reads from the lead's messages. */
const PROGRESS_PREFIX = 'CODEX_SECURITY_SCAN_PROGRESS ';

/** What a shell prints for a file that is not there: a file the workflow names that upstream moved. */
const MISSING_FILE = /No such file or directory/;
/** The fields of a helper's saved result that the lead's merge reads (save-helper-result.js). */
const RESULT_FIELDS = ['findings', 'resolved_questions', 'fully_reviewed_files'];

/**
 * USD per token, from cynos's model catalog (the openrouter/ rows as of 2026-10-10,
 * openai/gpt-6.1-sol's as of 2026-12-04), for the printed estimate only: upstream prices no cynos
 * model, and routing and the judge spend what the traces do not record.
 */
const USD_PER_TOKEN = {
  'deepseek/deepseek-v4-pro-0813': { input: 1.3e-6, cached: 1e-7, output: 2.6e-6 },
  'deepseek/deepseek-v4.1-flash': { input: 1.4e-7, cached: 4.2e-9, output: 4.2e-7 },
  'openai/gpt-6.1-sol': { input: 2e-6, cached: 1e-7, output: 1e-5 },
};

// 1. The scan

/**
 * The scan the CLI reported in `work`: its result, the run dir it ran in (the state dir's link by
 * upstream's scan id), that run's run.json, and the scan dir upstream wrote.
 */
export function readScan(work) {
  const result = JSON.parse(readFileSync(join(work, 'scan.json'), 'utf8'));
  const runDir = realpathSync(join(work, 'state', 'averlon', 'scans', result.scanId));
  const run = JSON.parse(readFileSync(join(runDir, 'run.json'), 'utf8'));
  return { result, runDir, run, scanDir: run.scan_dir };
}

// 2. The traces

/**
 * The scan's agents' sessions: the traces under `work` whose session started in the scan dir (the
 * preflight's and the knowledge base's architecture agent's start elsewhere). Each with its agent
 * (lead, or a helper's path such as /root/baseline_auditor), its calls (traceCalls), and the
 * text of its messages, which is where the lead writes its progress lines.
 */
export function scanSessions(work, scanDir) {
  return traceFolders(work, undefined).flatMap(folder =>
    traceFiles(folder)
      .map(name => join(folder, name))
      .map(path => ({ path, ...traceCalls(path) }))
      .filter(trace => trace.session?.cwd === scanDir)
      .map(trace => ({
        agent: agentName(trace.session),
        trace: basename(trace.path),
        calls: trace.calls,
        messages: agentMessages(trace.path),
      }))
  );
}

/** The text of each message an agent wrote, as Codex logs its end (an AgentMessage item). */
function agentMessages(path) {
  return readFileSync(path, 'utf8')
    .split('\n')
    .filter(Boolean)
    .map(line => JSON.parse(line).payload ?? {})
    .filter(p => p.type === 'item_completed' && p.item?.type === 'AgentMessage')
    .map(p => contentText(p.item.content));
}

/** A helper's session: the lead starts each at /root/<task name>. */
const isHelper = session => session.agent.startsWith('/root/');

// 3. The checks: each returns its problems, none when it passes.

/** 1. The scan completed, as upstream's rules say (classify()), with a knowledge base built. */
export function outcomeProblems(result) {
  const problems = [];
  if (result.scanStatus !== 'completed')
    problems.push(`the scan is ${result.scanStatus}: ${result.reason ?? 'no reason given'}`);
  if (!result.knowledgeBase)
    problems.push('no knowledge base was built, so upstream ran its own workflow, not ours');
  return problems;
}

/**
 * 2. upstream ran our workflow: the scan was given the run's plugin (--plugin-path), and in it the
 * kind's workflow files are ours, not upstream's. Without a knowledge base cynos gives none.
 */
export function pluginProblems(runDir, run, upstreamPlugin, kind) {
  const command = run.command ?? [];
  const at = command.indexOf('--plugin-path');
  if (at < 0) return ['upstream was not given our plugin (no --plugin-path)'];
  const ours = new Set(
    pluginChanges(command[at + 1], upstreamPlugin)
      .filter(c => c.change === 'replaced')
      .map(c => c.path)
  );
  return WORKFLOW_FILES[kind]
    .filter(path => !ours.has(path))
    .map(path => `the plugin's ${path} is upstream's, not our workflow's`);
}

/**
 * 3. Every helper's first exec printed what the workflow gives it to read first: its instructions
 * (helper-context.md) and the scan's severity rubric. A file the workflow names that upstream
 * moved prints `No such file`, and a script that breaks prints part of them, so each of their `##`
 * headings must be in the output. The smoke scan gives no --rubric, so the rubric is upstream's
 * default, in the plugin the scan ran.
 */
export function printedProblems(sessions, runDir, plugin) {
  const expected = [
    ...headings(readFileSync(join(runDir, 'helper-context.md'), 'utf8')),
    ...headings(readFileSync(join(plugin, 'references', 'default-severity-rubric.md'), 'utf8')),
  ];
  const helpers = sessions.filter(isHelper);
  if (!helpers.length) return ['the lead started no helper'];
  return helpers.flatMap(helper => {
    const first = helper.calls.find(c => c.kind === 'exec cell');
    if (!first) return [`${helper.agent} ran no exec`];
    if (first.error) return [`${helper.agent}'s first exec failed: ${first.error}`];
    const missing = expected.filter(heading => !first.output.includes(heading));
    const problems = missing.length
      ? [`${helper.agent}'s first exec did not print ${missing.map(h => `"${h}"`).join(', ')}`]
      : [];
    if (MISSING_FILE.test(first.output))
      problems.push(`${helper.agent}'s first exec read a file that is not there`);
    return problems;
  });
}

/** A Markdown text's `## ` headings, as lines. */
const headings = text => text.match(/^## .+$/gm) ?? [];

/**
 * 4. upstream's scan tools refused no call (a helper calling one fails: they serve only the lead's
 * thread; a draft the schema rejects fails), and the lead's draft was accepted at least once.
 */
export function toolProblems(sessions) {
  const calls = sessions.flatMap(s =>
    s.calls.filter(c => c.kind === 'tool call').map(c => ({ ...c, agent: s.agent }))
  );
  const problems = calls
    .filter(c => c.name.startsWith(SCAN_TOOLS) && c.error)
    .map(c => `${c.agent}'s ${c.name} failed: ${c.error}`);
  if (!calls.some(c => c.name === DRAFT_TOOL && !c.error))
    problems.push('the lead recorded no draft the tool accepted');
  return problems;
}

/**
 * 5. Every progress line the lead wrote is one upstream's dashboard reads (its own parser, which
 * drops a line with an unknown phase, a bad count, or inside a code fence, without a word), and
 * the phases come in upstream's order. There must be at least one: the workflow writes the first
 * at discovery. That the last phase is reached is not asked: a real lead has submitted its draft
 * without writing the reporting line, and the dashboard then only ends a phase early.
 */
export function progressProblems(sessions, progress) {
  const lead = sessions.find(s => s.agent === 'lead');
  if (!lead) return ['no trace of the lead'];
  const problems = [];
  const updates = [];
  for (const text of lead.messages) {
    const written = text.split('\n').filter(line => line.startsWith(PROGRESS_PREFIX));
    const read = progress.parse(text);
    if (read.length < written.length)
      problems.push(`upstream's dashboard drops a progress line of: ${written.join(' / ')}`);
    updates.push(...read);
  }
  if (!updates.length) problems.push('the lead wrote no progress line upstream reads');
  const order = updates.map(u => progress.phases.indexOf(u.phase));
  const back = order.findIndex((phase, i) => i > 0 && phase < order[i - 1]);
  if (back > 0)
    problems.push(
      `the progress goes back from ${updates[back - 1].phase} to ${updates[back].phase}`
    );
  return problems;
}

/**
 * 6. Every helper the lead's index lists saved its result in the scan dir, where the lead's
 * scripts read it, as the lists the lead's merge reads. The index is the knowledge base's
 * code-graph.md, whose helpers table starts with the task names.
 */
export function helperProblems(runDir, scanDir) {
  const tasks = indexedTasks(
    readFileSync(join(runDir, 'knowledge-base', 'output', 'code-graph.md'), 'utf8')
  );
  if (!tasks.length) return ["the lead's index lists no helper"];
  return tasks.flatMap(task => {
    const path = join(scanDir, 'artifacts', 'helpers', `${task}.json`);
    if (!existsSync(path)) return [`${task} saved no result`];
    let result;
    try {
      result = JSON.parse(readFileSync(path, 'utf8'));
    } catch {
      return [`${task}'s result is not JSON`];
    }
    const missing = RESULT_FIELDS.filter(field => !Array.isArray(result?.[field]));
    return missing.length ? [`${task}'s result has no ${missing.join(', ')} list`] : [];
  });
}

/** The task names of an index's helpers table: the first cell of each row under its header. */
export function indexedTasks(index) {
  const lines = index.split('\n');
  const header = lines.findIndex(line => line.startsWith('| task name |'));
  if (header < 0) return [];
  const rows = [];
  for (const line of lines.slice(header + 2)) {
    if (!line.startsWith('|')) break;
    rows.push(line.split('|')[1].trim());
  }
  return rows;
}

/**
 * 7. No exec cell that ran one of our workflow's scripts failed. The scripts are those the run's
 * workflow files and helper-context.md show the agents (a fenced block whose first line is the
 * `// @exec:` header), and an agent fills in parts of one (a task name), so a cell runs a script
 * when it holds most of the script's code lines. A failing exec of the agent's own is its miss,
 * not the workflow's.
 *
 * A cell can also complete while a shell command inside it failed: the lead's start script prints
 * `cat`'s output of upstream's references without checking it, so a reference upstream removed
 * shows only as `No such file or directory` in a cell that reports success. So a script's cell
 * fails on either.
 */
export function scriptProblems(sessions, documents) {
  const scripts = documents
    .flatMap(execScripts)
    .map(codeLines)
    .filter(lines => lines.length);
  return sessions.flatMap(session =>
    session.calls
      .filter(c => c.kind === 'exec cell')
      .filter(c => scripts.some(script => runs(c.code, script)))
      .flatMap(c => {
        if (c.error) return [`${session.agent}'s exec of a workflow script failed: ${c.error}`];
        if (MISSING_FILE.test(c.output ?? ''))
          return [`${session.agent}'s exec of a workflow script read a file that is not there`];
        return [];
      })
  );
}

/** The scripts a Markdown text shows: each fenced block that starts with the `// @exec:` header. */
export function execScripts(text) {
  const scripts = [];
  let block;
  for (const line of text.split('\n')) {
    if (line.trim().startsWith('```')) {
      if (block && block[0]?.trim().startsWith('// @exec:')) scripts.push(block.join('\n'));
      block = block ? undefined : [];
    } else if (block) block.push(line);
  }
  return scripts;
}

/** A script's code lines, trimmed: the lines long enough to tell one script from another. */
const codeLines = text =>
  text
    .split('\n')
    .map(line => line.trim())
    .filter(line => line.length >= 25 && !line.startsWith('//'));

/** Whether a cell's code runs a script: it holds at least 60% of the script's code lines. */
function runs(code, script) {
  const lines = new Set(codeLines(code));
  return script.filter(line => lines.has(line)).length >= 0.6 * script.length;
}

/**
 * 8. The fixture's known vulnerability is among the findings: one of the CWEs, at a location or
 * code evidence in the file.
 */
export function findingProblems(scanDir, expected) {
  const findings = JSON.parse(readFileSync(join(scanDir, 'findings.json'), 'utf8')).findings ?? [];
  const paths = finding =>
    [...(finding.locations ?? []), ...(finding.codeEvidence ?? [])].map(place => place.path ?? '');
  return expected
    .filter(
      ({ cwes, file }) =>
        !findings.some(
          finding =>
            (finding.taxonomy?.cwe ?? []).some(cwe => cwes.includes(cwe)) &&
            paths(finding).some(path => path === file || path.endsWith(`/${file}`))
        )
    )
    .map(({ cwes, file }) => `no ${cwes.join(' or ')} finding in ${file}`);
}

/** A --finding value, CWE-78,CWE-77:server.py: any of the CWEs, in the file. */
export function parseFinding(value) {
  const at = value.lastIndexOf(':');
  return { cwes: value.slice(0, at).split(','), file: value.slice(at + 1) };
}

/**
 * 9. The scan's tokens (the engine counts its sessions' usage into run.json) stay under the
 * ceiling. Input counts cached input too: a lead looping on a refused call re-sends its whole
 * session every turn, which is what the ceiling is for.
 *
 * The engine's count starts at zero and adds each session's last `token_count` record, so a scan
 * whose records it could not read (upstream changed their shape) records zero tokens, not none.
 * A real scan spends tokens, so zero fails as no usage rather than passing every ceiling.
 */
export function tokenProblems(run, maxTokens) {
  const total = Number(run.tokens?.input_tokens) + Number(run.tokens?.output_tokens);
  if (!(total > 0)) return ['run.json records no token usage'];
  return total > maxTokens
    ? [`the scan used ${total} tokens, more than the ${maxTokens} it is allowed`]
    : [];
}

/**
 * What the scan cost, approximately: the scan's tokens at its model's rates, the knowledge base's
 * architecture agent (timings.json's review usage) at the flash model's, and the knowledge base's
 * own decisions and chat (its cost_usd). Undefined for a model this check has no rates for.
 */
export function approximateUsd(run, timings) {
  const model = modelOf(run);
  const rates = USD_PER_TOKEN[model];
  if (!rates) return undefined;
  const priced = (usage, r) =>
    usage
      ? ((usage.input_tokens ?? 0) - (usage.cached_input_tokens ?? 0)) * r.input +
        (usage.cached_input_tokens ?? 0) * r.cached +
        (usage.output_tokens ?? 0) * r.output
      : 0;
  return (
    priced(run.tokens, rates) +
    priced(timings?.usage?.review, USD_PER_TOKEN['deepseek/deepseek-v4.1-flash']) +
    (run.knowledge_base_build?.cost_usd ?? 0)
  );
}

/** The scan's model, from upstream's command line (--model=<id>). */
const modelOf = run =>
  (run.command ?? []).find(arg => arg.startsWith('--model='))?.slice('--model='.length) ?? '';

// The check

/** upstream's progress parser and phases (dist/worker-progress.js), from the cynos install. */
async function upstreamProgress(upstream) {
  const module = await import(pathToFileURL(join(upstream, 'dist', 'worker-progress.js')).href);
  return { parse: module.scanProgressUpdatesFromText, phases: module.scanPhaseSchema.options };
}

async function main() {
  const { values, positionals } = parseArgs({
    allowPositionals: true,
    options: {
      kind: { type: 'string' },
      cynos: { type: 'string' },
      finding: { type: 'string', multiple: true },
      'max-tokens': { type: 'string' },
    },
  });
  const [dir] = positionals;
  const maxTokens = Number(values['max-tokens']);
  if (!dir || !WORKFLOW_FILES[values.kind] || !values.cynos || !values.finding || !maxTokens) {
    console.error(
      'usage: check-smoke-scan.mjs <work> --kind full|diff --cynos <dir> --finding CWE-n[,CWE-m]:<file> --max-tokens <n>'
    );
    process.exit(2);
  }
  const work = resolve(dir);
  const upstream = packageDir(resolve(values.cynos), '@openai/codex-security');

  // The scan and its agents' sessions. A scan that stopped before upstream ran (the CLI printed no
  // result, or no run dir has it) has nothing else to check.
  let scan;
  try {
    scan = readScan(work);
  } catch (error) {
    console.error(`smoke scan: no scan to check: ${error.message}`);
    process.exit(1);
  }
  const { result, runDir, run, scanDir } = scan;
  const sessions = scanSessions(work, scanDir);
  console.log(`smoke scan: ${result.scanId}, ${sessions.length} sessions in ${scanDir}`);
  const plugin = join(runDir, 'plugin');
  // The documents that show the workflow's scripts, read by the check that needs them: a scan that
  // stopped early has none, which that check reports among the others.
  const documents = () =>
    [
      ...WORKFLOW_FILES[values.kind].map(f => join(plugin, f)),
      join(runDir, 'helper-context.md'),
    ].map(path => readFileSync(path, 'utf8'));

  // Every check, each run whatever the others found, so one run shows every misfit.
  const checks = [
    ['outcome', () => outcomeProblems(result)],
    ['plugin', () => pluginProblems(runDir, run, join(upstream, '_bundled_plugin'), values.kind)],
    ['printed', () => printedProblems(sessions, runDir, plugin)],
    ['tools', () => toolProblems(sessions)],
    ['progress', async () => progressProblems(sessions, await upstreamProgress(upstream))],
    ['helpers', () => helperProblems(runDir, scanDir)],
    ['scripts', () => scriptProblems(sessions, documents())],
    ['finding', () => findingProblems(scanDir, values.finding.map(parseFinding))],
    ['tokens', () => tokenProblems(run, maxTokens)],
  ];
  const results = [];
  for (const [name, check] of checks) {
    let problems;
    try {
      problems = await check();
    } catch (error) {
      problems = [`could not be checked: ${error.message}`];
    }
    results.push({ name, problems });
    console.log(`  ${problems.length ? 'FAIL' : 'ok  '} ${name}`);
    for (const problem of problems) console.log(`       ${problem}`);
  }

  // What the scan spent, printed whatever it found. timings.json is written as the run ends, and
  // without it the architecture agent's tokens are left out.
  let timings;
  try {
    timings = JSON.parse(readFileSync(join(runDir, 'timings.json'), 'utf8'));
  } catch {
    timings = undefined;
  }
  const usd = approximateUsd(run, timings);
  const spent = `${run.tokens?.input_tokens ?? 0} input tokens (${run.tokens?.cached_input_tokens ?? 0} cached), ${run.tokens?.output_tokens ?? 0} output, ${run.elapsed_seconds ?? '?'}s; about ${usd === undefined ? `? (no rates for ${modelOf(run)})` : `$${usd.toFixed(2)}`} before routing and the judge`;
  console.log(`smoke scan: ${spent}`);
  const failed = results.filter(r => r.problems.length);
  if (failed.length) {
    console.error(`smoke scan: ${failed.map(r => r.name).join(', ')} failed`);
    process.exit(1);
  }
  console.log('smoke scan: the workflow and upstream fit');
}

// Run as a script; imported (by its test), it only exports the checks. Not import.meta.main: Node
// 22.13 has none, and the check would then pass without running.
if (
  process.argv[1] &&
  realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url))
)
  await main();
