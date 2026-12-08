import { describe, it, expect, beforeAll, afterAll } from 'bun:test';
import { spawnSync } from 'node:child_process';
import { copyFileSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import {
  WORKFLOW_FILES,
  approximateUsd,
  execScripts,
  findingProblems,
  helperProblems,
  indexedTasks,
  outcomeProblems,
  parseFinding,
  pluginProblems,
  printedProblems,
  progressProblems,
  readScan,
  scanSessions,
  scriptProblems,
  tokenProblems,
  toolProblems,
} from '../check-smoke-scan.mjs';
import { packageDir } from '../check-scan-traces.mjs';
import { REPLACED_WORKFLOW_SHA256 } from '../../packages/engine/src/constants';

const ROOT = join(import.meta.dir, '..', '..');
const UPSTREAM = packageDir(ROOT, '@openai/codex-security');
const UPSTREAM_PLUGIN = join(UPSTREAM, '_bundled_plugin');
const SCAN_ID = 'scan-1';

interface Call {
  kind: string;
  name: string;
  error?: string | undefined;
  code?: string;
  output?: string;
}
interface Session {
  agent: string;
  trace: string;
  calls: Call[];
  messages: string[];
}
interface Progress {
  parse: (text: string) => { phase: string }[];
  phases: string[];
}

// The workflow's scripts, as its documents show them: the lead's, and the helpers' save, whose
// task name each helper fills in.
const LEAD_SCRIPT = [
  '// @exec: {"yield_time_ms": 60000, "max_output_tokens": 90000}',
  "const results = await tools.exec_command({ cmd: 'cat artifacts/helpers/*.json' });",
  "text(results.output.split('\\n').filter(Boolean).join('\\n'));",
].join('\n');
const SAVE_SCRIPT = (task: string) =>
  [
    '// @exec: {"yield_time_ms": 60000, "max_output_tokens": 2000}',
    `const task = '${task}';`,
    'const saved = await tools.exec_command({ cmd: `mv -f partial ${task}.json && echo SAVED` });',
    "if (!saved.output.includes('SAVED')) throw new Error('the result was not saved');",
  ].join('\n');
const HELPER_CONTEXT = `# Your instructions

## Rules

Review only the authorized current source.

## Your result

Save it:

\`\`\`js
${SAVE_SCRIPT('<task name>')}
\`\`\`
`;
const INDEX = `# Knowledge base

## Helpers

| task name | brief id | files | core | listed | perspective |
|---|---|---|---|---|---|
| packet_sql | sql | 1 | 1 | 0 | the query |
| baseline_auditor | baseline | 1 | 1 | 0 | the independent second look |

## Files
`;
const TASKS = ['packet_sql', 'baseline_auditor'];

/** One trace record, as Codex writes it: a type and its payload. */
const record = (type: string, payload: object): string => JSON.stringify({ type, payload });
const completed = (item: object): string => record('event_msg', { type: 'item_completed', item });
const exec = (callId: string, code: string, output: string): string[] => [
  record('response_item', { type: 'custom_tool_call', name: 'exec', call_id: callId, input: code }),
  record('response_item', {
    type: 'custom_tool_call_output',
    call_id: callId,
    output: [{ type: 'input_text', text: output }],
  }),
];
const message = (text: string): string =>
  completed({ type: 'AgentMessage', content: [{ type: 'Text', text }] });
const toolCall = (tool: string, status: string, text: string): string =>
  completed({
    type: 'McpToolCall',
    server: 'codex-security',
    tool,
    status,
    result: { content: [{ type: 'text', text }] },
  });
const progressLine = (phase: string) =>
  `CODEX_SECURITY_SCAN_PROGRESS {"phase":"${phase}","filesCompleted":1,"filesTotal":2}`;

/**
 * A work dir as e2e-smoke.sh leaves it after a full scan that ran the workflow as written: the
 * CLI's result, the run dir (linked by the scan id), the scan dir, and the lead's and helpers'
 * traces, beside a preflight session that started elsewhere.
 */
function smokeWork(root: string): { work: string; runDir: string; scanDir: string } {
  const work = join(root, 'work');
  const runDir = join(work, 'state', 'averlon', 'scans', 'cynos-scan-1');
  const scanDir = join(work, 'state', 'scans', 'fixture', 'codex-security-fixture-1');
  const write = (path: string, text: string) => {
    mkdirSync(join(path, '..'), { recursive: true });
    writeFileSync(path, text);
  };
  write(
    join(work, 'scan.json'),
    JSON.stringify({ scanId: SCAN_ID, scanStatus: 'completed', knowledgeBase: { kind: 'full' } })
  );
  write(
    join(runDir, 'run.json'),
    JSON.stringify({
      scan_dir: scanDir,
      command: [
        'codex-security.mjs',
        'scan',
        '--model=deepseek/deepseek-v4-pro-0813',
        '--plugin-path',
        join(runDir, 'plugin'),
      ],
      tokens: { input_tokens: 1_000_000, cached_input_tokens: 900_000, output_tokens: 40_000 },
      elapsed_seconds: 374,
      knowledge_base_build: { cost_usd: 0.01 },
    })
  );
  write(
    join(runDir, 'timings.json'),
    JSON.stringify({
      usage: { review: { input_tokens: 100_000, cached_input_tokens: 0, output_tokens: 0 } },
    })
  );
  symlinkSync(runDir, join(work, 'state', 'averlon', 'scans', SCAN_ID));
  write(join(runDir, 'helper-context.md'), HELPER_CONTEXT);
  write(join(runDir, 'knowledge-base', 'output', 'code-graph.md'), INDEX);
  // The plugin: ours in place of the full scan's workflow files, upstream's rubric.
  write(join(runDir, 'plugin', 'skills', 'security-scan', 'SKILL.md'), 'ours');
  write(
    join(runDir, 'plugin', 'references', 'core-scan.md'),
    `ours\n\n\`\`\`js\n${LEAD_SCRIPT}\n\`\`\`\n`
  );
  copyFileSync(
    join(UPSTREAM_PLUGIN, 'references', 'default-severity-rubric.md'),
    join(runDir, 'plugin', 'references', 'default-severity-rubric.md')
  );
  // The scan dir: the helpers' results and the findings.
  for (const task of TASKS)
    write(
      join(scanDir, 'artifacts', 'helpers', `${task}.json`),
      JSON.stringify({ findings: [], resolved_questions: [], fully_reviewed_files: ['app.py'] })
    );
  write(
    join(scanDir, 'findings.json'),
    JSON.stringify({
      findings: [{ taxonomy: { cwe: ['CWE-89'] }, locations: [{ path: 'app.py', startLine: 5 }] }],
    })
  );
  // The traces.
  const rubric = 'Severity guidance\n\n## Critical\n## High\n## Medium\n## Low\n## Informational';
  const sessions = join(work, 'state', 'codex-home', 'sessions', '2026', '12', '01');
  const trace = (name: string, lines: string[]) =>
    write(join(sessions, `rollout-2026-12-01T10-00-0${name}.jsonl`), lines.join('\n') + '\n');
  trace('0-preflight', [
    record('session_meta', { thread_source: 'security_scan', cwd: join(runDir, 'preflight') }),
    toolCall('record_codex_security_scan_draft', 'failed', 'the preflight has no model'),
  ]);
  trace('1-lead', [
    record('session_meta', { thread_source: 'security_scan', cwd: scanDir }),
    message(`Starting the helpers.\n\n${progressLine('discovery')}`),
    ...exec('l1', LEAD_SCRIPT, 'Script completed\nOutput:\n{}'),
    message(progressLine('validation')),
    toolCall('record_codex_security_scan_draft', 'completed', '{"findingCount":1}'),
    message(progressLine('reporting')),
  ]);
  TASKS.forEach((task, i) =>
    trace(`${i + 2}-${task}`, [
      record('session_meta', {
        thread_source: 'subagent',
        agent_path: `/root/${task}`,
        cwd: scanDir,
      }),
      ...exec(
        `h${i}a`,
        'cat helper-context.md rubric.md brief.md',
        `Script completed\nOutput:\n${HELPER_CONTEXT}\n${rubric}`
      ),
      ...exec(`h${i}b`, SAVE_SCRIPT(task), 'Script completed\nOutput:\nSAVED'),
    ])
  );
  return { work, runDir, scanDir };
}

let root = '';
let work = '';
let runDir = '';
let scanDir = '';
let sessions: Session[] = [];
let progress: Progress;
beforeAll(async () => {
  root = mkdtempSync(join(tmpdir(), 'smoke-scan-'));
  ({ work, runDir, scanDir } = smokeWork(root));
  sessions = scanSessions(work, scanDir);
  const module = await import(pathToFileURL(join(UPSTREAM, 'dist', 'worker-progress.js')).href);
  progress = { parse: module.scanProgressUpdatesFromText, phases: module.scanPhaseSchema.options };
});
afterAll(() => rmSync(root, { recursive: true, force: true }));

/** The sessions, with one agent's changed. */
const withAgent = (agent: string, change: (s: Session) => Session): Session[] =>
  sessions.map(s => (s.agent === agent ? change(s) : s));

describe('the scan', () => {
  it("reads the CLI's result, its run dir by the scan id, and the scan dir", () => {
    const scan = readScan(work);
    expect(scan.result.scanId).toBe(SCAN_ID);
    expect(scan.runDir.endsWith('cynos-scan-1')).toBe(true);
    expect(scan.scanDir).toBe(scanDir);
  });

  it("reads the sessions that started in the scan dir, not the preflight's", () => {
    expect(sessions.map(s => s.agent)).toEqual([
      'lead',
      '/root/packet_sql',
      '/root/baseline_auditor',
    ]);
    expect(sessions[0]?.messages).toHaveLength(3);
  });

  it('names the workflow files REPLACED_WORKFLOW_SHA256 pins for each kind', () => {
    for (const kind of ['full', 'diff'] as const)
      expect(WORKFLOW_FILES[kind]).toEqual(Object.keys(REPLACED_WORKFLOW_SHA256[kind]).sort());
  });
});

describe('1 outcome', () => {
  it('passes a completed scan with a knowledge base', () => {
    expect(outcomeProblems(readScan(work).result)).toEqual([]);
  });

  it('fails a scan that did not complete, or ran without a knowledge base', () => {
    expect(outcomeProblems({ scanStatus: 'failed', reason: 'upstream exited 2' })).toEqual([
      'the scan is failed: upstream exited 2',
      'no knowledge base was built, so upstream ran its own workflow, not ours',
    ]);
  });
});

describe('2 plugin', () => {
  it("passes a plugin whose kind's workflow files are ours", () => {
    const { run } = readScan(work);
    expect(pluginProblems(runDir, run, UPSTREAM_PLUGIN, 'full')).toEqual([]);
  });

  it("fails a scan given no plugin, or one with upstream's workflow file", () => {
    expect(pluginProblems(runDir, { command: [] }, UPSTREAM_PLUGIN, 'full')).toEqual([
      'upstream was not given our plugin (no --plugin-path)',
    ]);
    const { run } = readScan(work);
    // The diff's workflow file is not in this full scan's plugin.
    expect(pluginProblems(runDir, run, UPSTREAM_PLUGIN, 'diff')).toEqual([
      "the plugin's skills/security-diff-scan/SKILL.md is upstream's, not our workflow's",
    ]);
  });
});

describe('3 printed', () => {
  const plugin = () => join(runDir, 'plugin');

  it('passes helpers whose first exec printed their instructions and the rubric', () => {
    expect(printedProblems(sessions, runDir, plugin())).toEqual([]);
  });

  it('fails a helper whose first exec left a heading out, or read a missing file', () => {
    const cut = withAgent('/root/packet_sql', s => ({
      ...s,
      calls: s.calls.map((c, i) =>
        i === 0
          ? {
              ...c,
              output: `Script completed\ncat: rubric.md: No such file or directory\n${HELPER_CONTEXT}`,
            }
          : c
      ),
    }));
    expect(printedProblems(cut, runDir, plugin())).toEqual([
      `/root/packet_sql's first exec did not print "## Critical", "## High", "## Medium", "## Low", "## Informational"`,
      "/root/packet_sql's first exec read a file that is not there",
    ]);
  });

  it('fails a scan whose lead started no helper', () => {
    expect(printedProblems(sessions.slice(0, 1), runDir, plugin())).toEqual([
      'the lead started no helper',
    ]);
  });
});

describe('4 tools', () => {
  it("passes a scan whose tools refused no call and accepted the lead's draft", () => {
    expect(toolProblems(sessions)).toEqual([]);
  });

  it("fails a helper's refused call, and a scan with no draft accepted", () => {
    const refused = withAgent('/root/baseline_auditor', s => ({
      ...s,
      calls: [
        ...s.calls,
        {
          kind: 'tool call',
          name: 'codex-security/update_codex_security_scan_progress',
          error: 'This scan requires its owning Codex thread',
        },
      ],
    })).map(s =>
      s.agent === 'lead' ? { ...s, calls: s.calls.filter(c => c.kind !== 'tool call') } : s
    );
    expect(toolProblems(refused)).toEqual([
      "/root/baseline_auditor's codex-security/update_codex_security_scan_progress failed: This scan requires its owning Codex thread",
      'the lead recorded no draft the tool accepted',
    ]);
  });
});

describe('5 progress', () => {
  const lead = (...messages: string[]) => withAgent('lead', s => ({ ...s, messages }));

  it("passes progress lines upstream's dashboard reads, in its order", () => {
    expect(progressProblems(sessions, progress)).toEqual([]);
  });

  it('passes a lead that submitted without writing the reporting line', () => {
    expect(
      progressProblems(lead(progressLine('discovery'), progressLine('validation')), progress)
    ).toEqual([]);
  });

  it('fails a line the dashboard drops, and progress that goes back', () => {
    expect(
      progressProblems(
        lead(
          progressLine('validation'),
          progressLine('discovery'),
          'CODEX_SECURITY_SCAN_PROGRESS {"phase":"triage","filesCompleted":0,"filesTotal":1}'
        ),
        progress
      )
    ).toEqual([
      'upstream\'s dashboard drops a progress line of: CODEX_SECURITY_SCAN_PROGRESS {"phase":"triage","filesCompleted":0,"filesTotal":1}',
      'the progress goes back from validation to discovery',
    ]);
  });

  it('fails a lead that wrote no progress line', () => {
    expect(progressProblems(lead('Starting the helpers.'), progress)).toEqual([
      'the lead wrote no progress line upstream reads',
    ]);
  });
});

describe('6 helpers', () => {
  it("reads the task names from the index's helpers table", () => {
    expect(indexedTasks(INDEX)).toEqual(TASKS);
    expect(indexedTasks('# An index with no helpers\n')).toEqual([]);
  });

  it('passes when every indexed helper saved its result', () => {
    expect(helperProblems(runDir, scanDir)).toEqual([]);
  });

  it('fails a helper that saved nothing, or a result without the lists the merge reads', () => {
    const dir = mkdtempSync(join(tmpdir(), 'smoke-helpers-'));
    mkdirSync(join(dir, 'artifacts', 'helpers'), { recursive: true });
    writeFileSync(
      join(dir, 'artifacts', 'helpers', 'baseline_auditor.json'),
      JSON.stringify({ findings: [] })
    );
    expect(helperProblems(runDir, dir)).toEqual([
      'packet_sql saved no result',
      "baseline_auditor's result has no resolved_questions, fully_reviewed_files list",
    ]);
    rmSync(dir, { recursive: true, force: true });
  });
});

describe('7 scripts', () => {
  // The lead's workflow file, and helper-context.md with the save in its own fenced block.
  const documents = () => [`\`\`\`js\n${LEAD_SCRIPT}\n\`\`\``, HELPER_CONTEXT];
  const failing = (agent: string, index: number) =>
    withAgent(agent, s => ({
      ...s,
      calls: s.calls.map((c, i) => (i === index ? { ...c, error: 'Script failed' } : c)),
    }));

  it('finds the scripts a document shows in its fenced blocks', () => {
    expect(execScripts(HELPER_CONTEXT)).toEqual([SAVE_SCRIPT('<task name>')]);
    expect(execScripts('```sh\nls\n```\n')).toEqual([]);
  });

  it('passes a scan whose scripts all ran', () => {
    expect(scriptProblems(sessions, documents())).toEqual([]);
  });

  it("fails a helper's save that failed, with its task name filled in", () => {
    expect(scriptProblems(failing('/root/packet_sql', 1), documents())).toEqual([
      "/root/packet_sql's exec of a workflow script failed: Script failed",
    ]);
  });

  it("passes an agent's own exec that failed", () => {
    expect(scriptProblems(failing('/root/packet_sql', 0), documents())).toEqual([]);
  });

  it("fails a script's cell that completed after a file it reads was not there", () => {
    const missing = withAgent('/root/packet_sql', s => ({
      ...s,
      calls: s.calls.map((c, i) =>
        i === 1 ? { ...c, output: 'mv: partial: No such file or directory' } : c
      ),
    }));
    expect(scriptProblems(missing, documents())).toEqual([
      "/root/packet_sql's exec of a workflow script read a file that is not there",
    ]);
  });
});

describe('8 finding', () => {
  it('passes a finding of one of the CWEs in the file', () => {
    expect(findingProblems(scanDir, [parseFinding('CWE-89:app.py')])).toEqual([]);
  });

  it('fails when no finding has the CWE in the file', () => {
    expect(
      findingProblems(scanDir, [
        parseFinding('CWE-78,CWE-77:server.py'),
        parseFinding('CWE-89:db/app.py'),
      ])
    ).toEqual(['no CWE-78 or CWE-77 finding in server.py', 'no CWE-89 finding in db/app.py']);
  });
});

describe('9 tokens', () => {
  it('passes a scan under the ceiling, and fails one over it', () => {
    const { run } = readScan(work);
    expect(tokenProblems(run, 2_000_000)).toEqual([]);
    expect(tokenProblems(run, 1_000_000)).toEqual([
      'the scan used 1040000 tokens, more than the 1000000 it is allowed',
    ]);
    expect(tokenProblems({}, 1_000_000)).toEqual(['run.json records no token usage']);
  });

  it("fails the engine's zero-filled usage, from token records it could not read", () => {
    const tokens = {
      input_tokens: 0,
      cached_input_tokens: 0,
      output_tokens: 0,
      reasoning_output_tokens: 0,
    };
    expect(tokenProblems({ tokens }, 1_000_000)).toEqual(['run.json records no token usage']);
  });

  it("prices the scan at its model's rates, the review at flash's, and adds the build's", () => {
    const { run } = readScan(work);
    // 100k uncached × $1.30/M + 900k cached × $0.10/M + 40k output × $2.60/M, then 100k review
    // input × $0.14/M and the build's $0.01.
    expect(approximateUsd(run, { usage: { review: { input_tokens: 100_000 } } })).toBeCloseTo(
      0.13 + 0.09 + 0.104 + 0.014 + 0.01,
      6
    );
    expect(approximateUsd({ command: ['--model=unknown/model'] }, {})).toBeUndefined();
  });
});

describe('the check', () => {
  const check = (dir: string) =>
    spawnSync(
      process.execPath,
      [
        join(ROOT, 'scripts', 'check-smoke-scan.mjs'),
        dir,
        '--kind',
        'full',
        '--cynos',
        join(ROOT, 'packages', 'cli'),
        '--finding',
        'CWE-89:app.py',
        '--max-tokens',
        '6000000',
      ],
      { encoding: 'utf8' }
    );

  it('passes a scan that ran the workflow as written, and prints what it spent', () => {
    const run = check(work);
    expect(run.stderr).toBe('');
    expect(run.status).toBe(0);
    expect(run.stdout).toContain('the workflow and upstream fit');
    expect(run.stdout).toContain(
      '1000000 input tokens (900000 cached), 40000 output, 374s; about $'
    );
  });

  it('fails a scan that stopped before upstream ran: the CLI printed no result', () => {
    const dir = mkdtempSync(join(tmpdir(), 'smoke-none-'));
    writeFileSync(join(dir, 'scan.json'), '');
    const run = check(dir);
    expect(run.status).toBe(1);
    expect(run.stderr).toContain('smoke scan: no scan to check');
    rmSync(dir, { recursive: true, force: true });
  });

  it("fails, after running every check, a scan that missed its finding and a helper's result", () => {
    const dir = mkdtempSync(join(tmpdir(), 'smoke-failing-'));
    const failing = smokeWork(dir);
    writeFileSync(join(failing.scanDir, 'findings.json'), JSON.stringify({ findings: [] }));
    rmSync(join(failing.scanDir, 'artifacts', 'helpers', 'packet_sql.json'));
    const run = check(failing.work);
    expect(run.status).toBe(1);
    expect(run.stdout).toContain('FAIL helpers');
    expect(run.stdout).toContain('FAIL finding');
    expect(run.stdout).toContain('ok   tokens');
    expect(run.stderr).toContain('helpers, finding failed');
    rmSync(dir, { recursive: true, force: true });
  });
});
