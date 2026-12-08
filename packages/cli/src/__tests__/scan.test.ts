import { describe, expect, test } from 'bun:test';
import { spawnSync } from 'node:child_process';
import {
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, dirname, join } from 'node:path';
import { hasUncommittedChanges, readScanInputs } from '@averlon-ai/cynos-scan-engine';
import type {
  KnowledgeBaseStore,
  RunFinish,
  ScanConfig,
  ScanEvent,
  ScanIO,
  ScanResult,
  TelemetryOptions,
} from '../engine';
import { captureOutput, mockEngine, setEngine } from './engine-mock';

mockEngine();
const { run } = await import('../cli');
const {
  interactiveScan,
  parseTimeout,
  parseHostPaths,
  linkScanId,
  newRunName,
  failedRunFinish,
  scannedRunFinish,
} = await import('../commands/scan');
const { CliError } = await import('../exit-codes');
const { maxHypothesisPackets, scanSwitches, sessionSwitches } = await import('../settings');

/** A committed git repository, as scripts/e2e.sh makes one. */
function fixture(): { project: string; head: string } {
  const project = mkdtempSync(join(tmpdir(), 'cynos-scan-fixture-'));
  writeFileSync(join(project, 'app.py'), 'print(1)\n');
  const git = (...args: string[]) =>
    spawnSync(
      'git',
      ['-C', project, '-c', 'user.name=t', '-c', 'user.email=t@example.invalid', ...args],
      { encoding: 'utf8' }
    );
  git('init', '-q');
  git('add', '.');
  git('commit', '-q', '-m', 'fixture');
  return { project, head: git('rev-parse', 'HEAD').stdout.trim() };
}

/** What one run told its telemetry: the CLI's fake of the engine's ScanTelemetry, which sends nothing. */
interface TelemetryRecord {
  options: TelemetryOptions;
  started: boolean;
  phases: string[];
  cacheFailures: string[];
  finished?: RunFinish;
}
const telemetryRuns: TelemetryRecord[] = [];
/** Run when the fake telemetry is told the run finished: what a test checks at that moment. */
let onTelemetryFinished: (() => void) | undefined;

class RecordingTelemetry {
  readonly enabled = true;
  private readonly record: TelemetryRecord;
  constructor(options: TelemetryOptions) {
    this.record = { options, started: false, phases: [], cacheFailures: [] };
    telemetryRuns.push(this.record);
  }
  progress(event: ScanEvent): void {
    if (event.type === 'phase' && event.status !== 'start')
      this.record.phases.push(`${event.phase}:${event.status}`);
  }
  measureStore(store: KnowledgeBaseStore): KnowledgeBaseStore {
    return store;
  }
  cacheFailed(step: string): void {
    this.record.cacheFailures.push(step);
  }
  async started(): Promise<void> {
    this.record.started = true;
  }
  async finished(finish: RunFinish): Promise<void> {
    onTelemetryFinished?.();
    this.record.finished ??= finish;
  }
}

/** The engine's constants every fake engine needs: the CLI keeps no copies of its own. */
const ENGINE_CONSTANTS = {
  ScanTelemetry: RecordingTelemetry,
  repositoryIdentity: (remote: string) => (remote ? 'github.com/acme/api' : undefined),
  DEFAULT_MODEL: 'deepseek/deepseek-v4.1-flash',
  BASE_URL: 'https://cynos.example/v1',
  SEVERITIES: ['critical', 'high', 'medium', 'low', 'informational'],
  // The engine's plain(), as far as these tests need it: no control characters.
  plain: (value: string) => value.replace(/[\x00-\x1f\x7f-\x9f]/g, ''),
};

/** A fake scanCheckout: records its config, emits a phase and a step, returns a mock result. */
function fakeScan(stateDir: string, result: Partial<ScanResult> = {}) {
  const seen: { config?: ScanConfig; io?: ScanIO } = {};
  setEngine({
    ...ENGINE_CONSTANTS,
    // The engine's own checks of --rubric and --false-positives, and of a dirty checkout.
    readScanInputs,
    hasUncommittedChanges,
    resolveStateDir: () => stateDir,
    LocalKnowledgeBaseStore: class {
      async restore() {
        return undefined;
      }
      async save() {}
    },
    scanCheckout: async (config: ScanConfig, io: ScanIO): Promise<ScanResult> => {
      seen.config = config;
      seen.io = io;
      io.progress?.({ type: 'phase', phase: 'stage', status: 'start' });
      io.progress?.({
        type: 'step',
        phase: 'preflight',
        step: 'key',
        message: 'cynos accepted the key',
      });
      io.log('a log line');
      io.progress?.({ type: 'phase', phase: 'stage', status: 'end', seconds: 0.3 });
      // The SARIF goes into the stage, the run dir, as the engine's report phase writes it.
      const sarif = join(config.stage, 'reports', 'results.sarif');
      mkdirSync(dirname(sarif), { recursive: true });
      writeFileSync(sarif, '{}');
      return {
        scanId: 'scan-0123456789',
        scanDir: join(stateDir, 'scans', 'fixture', 'codex-security-fixture-abc'),
        exitCode: 0,
        outcome: { scanStatus: 'completed', policyStatus: 'passed', reason: '', skipReason: '' },
        counts: { critical: 0, high: 1, medium: 0, low: 0, informational: 0 },
        sarif,
        knowledgeBase: undefined,
        diffThreatModel: undefined,
        usage: {
          input_tokens: 0,
          cached_input_tokens: 0,
          output_tokens: 0,
          reasoning_output_tokens: 0,
        },
        seconds: 1,
        cost: { scan_usd: null, knowledge_base_usd: null },
        versions: {},
        ...result,
      };
    },
  });
  return seen;
}

const baseEnv = (): NodeJS.ProcessEnv => ({
  CI: '1',
  NO_COLOR: '1',
  CYNOS_CREDENTIAL_STORE: 'file',
  XDG_CONFIG_HOME: mkdtempSync(join(tmpdir(), 'cynos-scan-config-')),
});
/** upstream's mock scan, which the CLI runs only when CYNOS_SCAN_MOCK=1 asks for it. */
const mockEnv = (): NodeJS.ProcessEnv => ({ ...baseEnv(), CYNOS_SCAN_MOCK: '1' });

describe('the pretty result', () => {
  test('lists what a completed scan found, most severe first, and where its report is', async () => {
    const { project } = fixture();
    const stateDir = mkdtempSync(join(tmpdir(), 'cynos-scan-state-'));
    fakeScan(stateDir);
    const scanDir = join(stateDir, 'scans', 'fixture', 'codex-security-fixture-abc');
    mkdirSync(scanDir, { recursive: true });
    writeFileSync(join(scanDir, 'report.md'), '# Security Review\n');
    const finding = (title: string, level: string, locations: unknown[]) => ({
      title,
      severity: { level },
      locations,
    });
    writeFileSync(
      join(scanDir, 'findings.json'),
      JSON.stringify({
        findings: [
          finding('Debug endpoint left on', 'low', [{ path: 'app/debug.py', startLine: 3 }]),
          finding('Command injection in the export job', 'high', [
            { path: 'app/routes.py', startLine: 10, role: 'source' },
            { path: 'app/jobs.py', startLine: 42, role: 'sink' },
          ]),
        ],
      })
    );
    const { value, stdout } = await captureOutput(() =>
      run(['scan', project, '--headless'], mockEnv())
    );
    expect(value).toBe(0);
    expect(stdout).toContain(`report    ${join(scanDir, 'report.md')}`);
    const high = stdout.indexOf(
      'HIGH          Command injection in the export job  app/jobs.py:42'
    );
    const low = stdout.indexOf('LOW           Debug endpoint left on  app/debug.py:3');
    expect(high).toBeGreaterThan(0);
    expect(low).toBeGreaterThan(high);
    // What comes next works on either runtime: both read the run dir.
    expect(stdout).toContain('cynos scans findings scan-0123456789');
    expect(stdout).toContain('cynos scans export scan-0123456789 --format sarif');
  });

  test('reads severities in any case, skips null findings and locations, and prints no control characters', async () => {
    const { project } = fixture();
    const stateDir = mkdtempSync(join(tmpdir(), 'cynos-scan-state-'));
    fakeScan(stateDir);
    const scanDir = join(stateDir, 'scans', 'fixture', 'codex-security-fixture-abc');
    mkdirSync(scanDir, { recursive: true });
    const findings = [
      { title: 'Verbose errors', severity: { level: 'low' }, locations: [{ path: 'a.py' }] },
      null,
      {
        title: 'SQL injection\u001b[2J in search',
        severity: { level: 'CRITICAL' },
        locations: [null, { path: 'app/\u001b[31msearch.py', startLine: 7, role: 'sink' }],
      },
      { title: 'Open redirect', severity: { level: 'High' }, locations: null },
    ];
    writeFileSync(join(scanDir, 'findings.json'), JSON.stringify({ findings }));
    const { value, stdout } = await captureOutput(() =>
      run(['scan', project, '--headless'], mockEnv())
    );
    expect(value).toBe(0);
    expect(stdout).not.toContain('\u001b');
    const critical = stdout.indexOf(
      'CRITICAL      SQL injection[2J in search  app/[31msearch.py:7'
    );
    const high = stdout.indexOf('HIGH          Open redirect');
    const low = stdout.indexOf('LOW           Verbose errors  a.py');
    expect(critical).toBeGreaterThan(0);
    expect(high).toBeGreaterThan(critical);
    expect(low).toBeGreaterThan(high);
  });

  test('a scan dir with no readable findings.json lists none, and still prints the result', async () => {
    const { project } = fixture();
    fakeScan(mkdtempSync(join(tmpdir(), 'cynos-scan-state-')));
    const { value, stdout } = await captureOutput(() =>
      run(['scan', project, '--headless'], mockEnv())
    );
    expect(value).toBe(0);
    expect(stdout).toContain('Scan completed: 1 finding (1 high)');
    expect(stdout).not.toContain('Findings:');
  });
});

describe('CYNOS_SCAN_MOCK=1 scan --headless --format json (the e2e contract)', () => {
  test('stdout is one JSON object with scanId, scanStatus, scanDir, exitCode and counts', async () => {
    const { project, head } = fixture();
    const stateDir = mkdtempSync(join(tmpdir(), 'cynos-scan-state-'));
    const seen = fakeScan(stateDir);
    const { value, stdout, stderr } = await captureOutput(() =>
      run(['scan', project, '--runtime', 'native', '--headless', '--format', 'json'], mockEnv())
    );
    expect(value).toBe(0);
    const result = JSON.parse(stdout) as Record<string, unknown>;
    expect(result).toMatchObject({
      scanId: 'scan-0123456789',
      scanStatus: 'completed',
      exitCode: 0,
      counts: { high: 1 },
      kind: 'full',
      runtime: 'native',
      scannedSha: head,
    });
    expect(typeof result['scanDir']).toBe('string');
    // What a knowledge base gave the scan, a full scan's or a diff's in one field: a mock builds
    // none, so both fields are null.
    expect(result).toMatchObject({ knowledgeBase: null, diffThreatModel: null });
    expect(result).not.toHaveProperty('diffKnowledgeBase');
    // Progress went to stderr, not stdout.
    expect(stderr).toContain('cynos accepted the key');

    // The config the engine got: no key for a mock, never publishing, and a scan history of its
    // own in the run dir, so its synthetic findings never reach the repository's.
    expect(seen.config).toMatchObject({
      runtime: 'native',
      stateDir: join(seen.config!.stage, 'mock-state'),
      interactive: false,
      publishes: false,
      kind: 'full',
      mock: true,
      scannedSha: head,
      assets: '/assets',
      judge: true,
      taskRouting: true,
    });
    expect(seen.config?.cynosKey).toBeUndefined();
    expect(seen.config?.promptAddendum).toBeUndefined();
    expect(seen.config?.hostPaths).toBeUndefined();
    expect(result).toMatchObject({
      judge: true,
      routing: true,
      timeout: null,
      scanPromptFile: null,
      stopped: null,
    });
    expect(seen.config?.stage.startsWith(join(stateDir, 'averlon', 'scans', 'cynos-scan-'))).toBe(
      true
    );

    // The run dir keeps its run name, so every path into it stays good: the result's SARIF and
    // run dir are where the scan wrote them.
    expect(result['runDir']).toBe(seen.config?.stage);
    expect(existsSync(String(result['sarif']))).toBe(true);
    // The scan id is a link to it, with the CLI's log, events, timings and result in it.
    const byId = join(stateDir, 'averlon', 'scans', 'scan-0123456789');
    expect(lstatSync(byId).isSymbolicLink()).toBe(true);
    expect(realpathSync(byId)).toBe(realpathSync(String(seen.config?.stage)));
    for (const file of ['cli.log', 'events.jsonl', 'timings.json', 'cli-result.json'])
      expect(existsSync(join(byId, file))).toBe(true);
    expect(readFileSync(join(byId, 'cli.log'), 'utf8')).toContain('a log line');
  });

  test('a scan that calls the model without a cynos key fails before the engine, as JSON', async () => {
    const { project } = fixture();
    const seen = fakeScan(mkdtempSync(join(tmpdir(), 'cynos-scan-state-')));
    const { value, stdout } = await captureOutput(() =>
      run(['scan', project, '--headless', '--format', 'json'], baseEnv())
    );
    expect(value).toBe(2);
    expect(JSON.parse(stdout)).toMatchObject({
      scanId: null,
      scanStatus: 'failed',
      exitCode: 2,
      error: { kind: 'auth' },
    });
    expect(seen.config).toBeUndefined();
  });

  test('a scan runs in standard mode at xhigh effort; --mode, --effort, --model, --max-time and the cynos switches are no flags, nor is --load-apparmor', async () => {
    const { project } = fixture();
    const seen = fakeScan(mkdtempSync(join(tmpdir(), 'cynos-scan-state-')));
    for (const flag of [
      '--mode',
      '--effort',
      '--model',
      '--max-time',
      '--no-judge',
      '--no-routing',
      '--no-knowledge-base',
      '--load-apparmor',
    ]) {
      const { value, stderr } = await captureOutput(() =>
        run(['scan', project, flag, '--headless'], mockEnv())
      );
      expect(value).toBe(2);
      expect(stderr).toContain(`unknown option '${flag}'`);
    }
    expect(seen.config).toBeUndefined();
    const { value } = await captureOutput(() =>
      run(['scan', project, '--headless', '--format', 'json'], mockEnv())
    );
    expect(value).toBe(0);
    expect(seen.config).toMatchObject({
      mode: 'standard',
      effort: 'xhigh',
      maxTimeHours: undefined,
    });
  });

  test('a mock scan is not a scan option: --mock is refused, and only CYNOS_SCAN_MOCK=1 asks for one', async () => {
    const { project } = fixture();
    const seen = fakeScan(mkdtempSync(join(tmpdir(), 'cynos-scan-state-')));
    const flag = await captureOutput(() =>
      run(['scan', project, '--mock', '--headless'], baseEnv())
    );
    expect(flag.value).toBe(2);
    expect(flag.stderr).toContain("unknown option '--mock'");
    // Any other value is not a mock scan, so it calls the model and needs the key.
    const other = await captureOutput(() =>
      run(['scan', project, '--headless', '--format', 'json'], {
        ...baseEnv(),
        CYNOS_SCAN_MOCK: 'true',
      })
    );
    expect(JSON.parse(other.stdout)).toMatchObject({ error: { kind: 'auth' } });
    expect(seen.config).toBeUndefined();
  });

  test('a full scan builds its knowledge base with the cynos key alone', async () => {
    const { project } = fixture();
    const seen = fakeScan(mkdtempSync(join(tmpdir(), 'cynos-scan-state-')));
    const key = 'cynos-0123456789abcdef';
    const env = { ...baseEnv(), CYNOS_API_KEY: key };
    const { value, stdout, stderr } = await captureOutput(() =>
      run(['scan', project, '--headless', '--format', 'json'], env)
    );
    expect(value).toBe(0);
    expect(seen.config).toMatchObject({
      kind: 'full',
      cynosKey: key,
      buildKnowledgeBase: true,
      // A real scan goes into the repository's history, upstream's own state dir.
      stateDir: 'upstream-default',
    });
    expect(stdout + stderr).not.toContain(key);
  });

  test('CYNOS_SCAN_NO_KNOWLEDGE_BASE=1 scans with the cynos key alone; the key is never printed', async () => {
    const { project } = fixture();
    const seen = fakeScan(mkdtempSync(join(tmpdir(), 'cynos-scan-state-')));
    const key = 'cynos-0123456789abcdef';
    const env = { ...baseEnv(), CYNOS_API_KEY: key, CYNOS_SCAN_NO_KNOWLEDGE_BASE: '1' };
    const { value, stdout, stderr } = await captureOutput(() =>
      run(['scan', project, '--headless', '--format', 'json'], env)
    );
    expect(value).toBe(0);
    expect(seen.config).toMatchObject({ cynosKey: key, buildKnowledgeBase: false });
    expect(stdout + stderr).not.toContain(key);
  });

  test('--diff resolves the revision; --diff HEAD is refused', async () => {
    const { project, head } = fixture();
    fakeScan(mkdtempSync(join(tmpdir(), 'cynos-scan-state-')));
    const { value, stderr } = await captureOutput(() =>
      run(['scan', project, '--diff', 'HEAD', '--headless'], mockEnv())
    );
    expect(value).toBe(2);
    expect(stderr).toContain('HEAD itself');
    const missing = await captureOutput(() =>
      run(['scan', project, '--diff', 'no-such-rev', '--headless'], mockEnv())
    );
    expect(missing.value).toBe(2);
    expect(missing.stderr).toContain('not a commit');
    expect(head).toHaveLength(40);
  });
});

describe('scan options for a harness: prompt addendum, cynos switches, time limit, Docker host', () => {
  test('--scan-prompt-file, CYNOS_SCAN_NO_JUDGE, CYNOS_SCAN_NO_ROUTING, --timeout and --host-path reach the engine', async () => {
    const { project } = fixture();
    const seen = fakeScan(mkdtempSync(join(tmpdir(), 'cynos-scan-state-')));
    const addendum = join(mkdtempSync(join(tmpdir(), 'cynos-scan-prompt-')), 'addendum.md');
    writeFileSync(addendum, '## Benchmark rules\n');
    const { value, stdout } = await captureOutput(() =>
      run(
        [
          'scan',
          project,
          '--runtime',
          'docker',
          '--headless',
          '--format',
          'json',
          '--scan-prompt-file',
          addendum,
          '--timeout',
          '2h',
          '--host-path',
          '/srv/out=/out/',
          '--host-path',
          '/stage=/host/stage',
        ],
        { ...mockEnv(), CYNOS_SCAN_NO_JUDGE: '1', CYNOS_SCAN_NO_ROUTING: '1' }
      )
    );
    expect(value).toBe(0);
    expect(seen.config).toMatchObject({
      runtime: 'docker',
      promptAddendum: '## Benchmark rules\n',
      judge: false,
      taskRouting: false,
      hostPaths: [
        ['/srv/out', '/out'],
        ['/stage', '/host/stage'],
      ],
    });
    expect(JSON.parse(stdout)).toMatchObject({
      judge: false,
      routing: false,
      timeout: 7200,
      scanPromptFile: addendum,
      stopped: null,
    });
  });

  test('--rubric and --false-positives reach the engine and the json result', async () => {
    const { project } = fixture();
    const seen = fakeScan(mkdtempSync(join(tmpdir(), 'cynos-scan-state-')));
    const inputs = mkdtempSync(join(tmpdir(), 'cynos-scan-inputs-'));
    const rubric = join(inputs, 'severity.md');
    writeFileSync(rubric, '# Our rubric\n');
    const dismissed = join(inputs, 'dismissed.json');
    writeFileSync(
      dismissed,
      JSON.stringify([{ title: 'T', locations: [{ path: 'a.py' }], reason: 'internal only' }])
    );
    const { value, stdout } = await captureOutput(() =>
      run(
        [
          'scan',
          project,
          '--headless',
          '--format',
          'json',
          '--rubric',
          rubric,
          '--false-positives',
          dismissed,
        ],
        mockEnv()
      )
    );
    expect(value).toBe(0);
    expect(seen.config).toMatchObject({
      rubricFile: rubric,
      falsePositivesFile: dismissed,
    });
    expect(JSON.parse(stdout)).toMatchObject({
      rubric: { file: rubric, sha256: expect.stringMatching(/^[0-9a-f]{64}$/) },
      falsePositives: { file: dismissed, count: 1 },
    });
  });

  test('a scan without them passes none to the engine', async () => {
    const { project } = fixture();
    const seen = fakeScan(mkdtempSync(join(tmpdir(), 'cynos-scan-state-')));
    const { stdout } = await captureOutput(() =>
      run(['scan', project, '--headless', '--format', 'json'], mockEnv())
    );
    expect(seen.config?.rubricFile).toBeUndefined();
    expect(seen.config?.falsePositivesFile).toBeUndefined();
    expect(JSON.parse(stdout)).toMatchObject({ rubric: null, falsePositives: null });
  });

  test('what cannot apply is refused before the engine starts', async () => {
    const { project } = fixture();
    const seen = fakeScan(mkdtempSync(join(tmpdir(), 'cynos-scan-state-')));
    const empty = join(mkdtempSync(join(tmpdir(), 'cynos-scan-prompt-')), 'empty.md');
    writeFileSync(empty, '\n');
    const reasonless = join(mkdtempSync(join(tmpdir(), 'cynos-scan-inputs-')), 'fp.json');
    writeFileSync(reasonless, JSON.stringify([{ title: 'T', locations: [{ path: 'a.py' }] }]));
    const refusals: [string[], string][] = [
      [['--runtime', 'native', '--host-path', '/a=/b'], 'needs --runtime docker'],
      [['--runtime', 'docker', '--host-path', 'a=/b'], '/path/here=/path/on/host'],
      [['--scan-prompt-file', join(project, 'missing.md')], 'not a readable file'],
      [['--scan-prompt-file', empty], 'is empty'],
      [['--timeout', '0'], '--timeout takes'],
      [['--rubric', join(project, 'missing.md')], 'not a readable file'],
      [['--rubric', empty], 'is empty'],
      [['--false-positives', empty], 'is not JSON'],
      [['--false-positives', reasonless], 'needs a reason'],
    ];
    for (const [args, message] of refusals) {
      const { value, stderr } = await captureOutput(() =>
        run(['scan', project, '--headless', ...args], mockEnv())
      );
      expect(value).toBe(2);
      expect(stderr).toContain(message);
    }
    expect(seen.config).toBeUndefined();
  });

  test('--timeout stops the run, kills every container it may have started, and exits 2', async () => {
    const { project } = fixture();
    const stateDir = mkdtempSync(join(tmpdir(), 'cynos-scan-state-'));
    const killed: string[] = [];
    setEngine({
      ...ENGINE_CONSTANTS,
      resolveStateDir: () => stateDir,
      killContainer: (name: string) => killed.push(name),
      // The engine names the run's containers, then scans until the signal stops it.
      scanCheckout: async (config: ScanConfig, io: ScanIO): Promise<ScanResult> => {
        io.containers?.([`${config.runName}-knowledge-base`, config.runName]);
        await new Promise(done => io.signal?.addEventListener('abort', done));
        return {
          scanId: null,
          scanDir: null,
          exitCode: 130,
          outcome: {
            scanStatus: 'failed',
            policyStatus: 'failed',
            reason: String(io.signal?.reason),
            skipReason: '',
          },
          counts: undefined,
          sarif: '',
          knowledgeBase: undefined,
          diffThreatModel: undefined,
          usage: {
            input_tokens: 0,
            cached_input_tokens: 0,
            output_tokens: 0,
            reasoning_output_tokens: 0,
          },
          seconds: 1,
          cost: { scan_usd: null, knowledge_base_usd: null },
          versions: {},
        };
      },
    });
    const { value, stdout, stderr } = await captureOutput(() =>
      run(
        [
          'scan',
          project,
          '--runtime',
          'docker',
          '--headless',
          '--format',
          'json',
          '--timeout',
          '1s',
        ],
        mockEnv()
      )
    );
    expect(value).toBe(2);
    // run() reads a finished scan's code from process.exitCode; left at 2, it would be bun's own.
    process.exitCode = 0;
    const result = JSON.parse(stdout) as Record<string, unknown>;
    expect(result).toMatchObject({
      scanStatus: 'failed',
      exitCode: 2,
      timeout: 1,
      stopped: 'timed out after 1s',
    });
    const runName = basename(String(result['runDir']));
    expect(killed).toEqual([`${runName}-knowledge-base`, runName]);
    expect(stderr).toContain('--timeout 1s');
  });

  test('a run --timeout cuts short in a step that then fails is reported as timed out', async () => {
    const { project } = fixture();
    const stateDir = mkdtempSync(join(tmpdir(), 'cynos-scan-state-'));
    setEngine({
      ...ENGINE_CONSTANTS,
      resolveStateDir: () => stateDir,
      killContainer: () => {},
      // The stop kills the code graph's container, so the knowledge base fails with its own error.
      scanCheckout: async (config: ScanConfig, io: ScanIO): Promise<ScanResult> => {
        io.containers?.([`${config.runName}-knowledge-base`]);
        await new Promise(done => io.signal?.addEventListener('abort', done));
        throw new Error(
          'The knowledge base could not be built, so no scan was started: graph exited'
        );
      },
    });
    const { value, stdout } = await captureOutput(() =>
      run(
        ['scan', project, '--runtime', 'docker', '--headless', '--format', 'json'].concat([
          '--timeout',
          '1s',
        ]),
        mockEnv()
      )
    );
    expect(value).toBe(2);
    expect(JSON.parse(stdout)).toMatchObject({
      scanStatus: 'failed',
      exitCode: 2,
      stopped: 'timed out after 1s',
      error: {
        kind: 'timed-out',
        message:
          'The scan was stopped: timed out after 1s. The knowledge base could not be built, so no scan was started: graph exited',
      },
    });
  });
});

describe('scan telemetry', () => {
  test("a scan that calls the model reports its start, its phases and its finish, as its repository's", async () => {
    const { project } = fixture();
    spawnSync('git', ['-C', project, 'remote', 'add', 'origin', 'git@github.com:acme/api.git']);
    fakeScan(mkdtempSync(join(tmpdir(), 'cynos-scan-state-')));
    const key = 'cynos-0123456789abcdef';
    const { value } = await captureOutput(() =>
      run(['scan', project, '--headless', '--format', 'json'], { ...baseEnv(), CYNOS_API_KEY: key })
    );
    expect(value).toBe(0);
    const telemetry = telemetryRuns.at(-1)!;
    expect(telemetry.options).toMatchObject({
      key,
      client: 'cli',
      kind: 'full',
      enabled: true,
      repository: 'github.com/acme/api',
      checkout: realpathSync(project),
    });
    expect(telemetry.started).toBe(true);
    expect(telemetry.phases).toEqual(['stage:end']);
    expect(telemetry.finished).toEqual({ outcome: 'completed' });
  });

  // The finish is sent once the signal handlers are gone; a Ctrl-C while it waits must find the
  // scan's result already saved.
  test("a scan's result is saved before its finish is reported", async () => {
    const { project } = fixture();
    const state = mkdtempSync(join(tmpdir(), 'cynos-scan-state-'));
    fakeScan(state);
    // The run dirs holding a result; the scan-id link beside each is not counted again.
    const scans = join(state, 'averlon', 'scans');
    const results = (): string[] =>
      existsSync(scans)
        ? readdirSync(scans).filter(
            run =>
              !lstatSync(join(scans, run)).isSymbolicLink() &&
              existsSync(join(scans, run, 'cli-result.json'))
          )
        : [];
    let savedWhenFinished: string[] | undefined;
    onTelemetryFinished = () => {
      savedWhenFinished = results();
    };
    try {
      const { value } = await captureOutput(() =>
        run(['scan', project, '--headless', '--format', 'json'], {
          ...baseEnv(),
          CYNOS_API_KEY: 'cynos-0123456789abcdef',
        })
      );
      expect(value).toBe(0);
    } finally {
      onTelemetryFinished = undefined;
    }
    expect(savedWhenFinished).toHaveLength(1);
  });

  test('a mock scan makes no model calls and reports nothing', async () => {
    const { project } = fixture();
    fakeScan(mkdtempSync(join(tmpdir(), 'cynos-scan-state-')));
    await captureOutput(() => run(['scan', project, '--headless', '--format', 'json'], mockEnv()));
    expect(telemetryRuns.at(-1)!.options.enabled).toBe(false);
  });

  test("a scan that fails reports the failure's kind", async () => {
    const { project } = fixture();
    const failure = new Error('The knowledge base could not be built, so no scan was started');
    setEngine({
      ...ENGINE_CONSTANTS,
      readScanInputs,
      resolveStateDir: () => mkdtempSync(join(tmpdir(), 'cynos-scan-state-')),
      LocalKnowledgeBaseStore: class {
        async restore() {
          return undefined;
        }
        async save() {}
      },
      scanCheckout: async () => {
        throw failure;
      },
    });
    const { value } = await captureOutput(() =>
      run(['scan', project, '--headless', '--format', 'json'], {
        ...baseEnv(),
        CYNOS_API_KEY: 'cynos-0123456789abcdef',
      })
    );
    expect(value).toBe(2);
    process.exitCode = 0;
    expect(telemetryRuns.at(-1)!.finished).toEqual({
      outcome: 'failed',
      errorKind: 'knowledge-base',
      error: failure,
    });
  });

  test('Ctrl-C and SIGTERM cancel a run; --timeout fails it', () => {
    expect(failedRunFinish(new CliError('interrupted', 'stopped'))).toEqual({
      outcome: 'cancelled',
    });
    expect(failedRunFinish(new CliError('terminated', 'stopped'))).toEqual({
      outcome: 'cancelled',
    });
    expect(failedRunFinish(new CliError('timed-out', 'stopped'))).toMatchObject({
      outcome: 'failed',
      errorKind: 'timed-out',
    });
    const stopped = {
      outcome: { scanStatus: 'failed', policyStatus: 'failed', reason: 'killed', skipReason: '' },
      knowledgeBase: { kind: 'diff', changed_files: 3 },
    } as unknown as ScanResult;
    expect(scannedRunFinish(stopped, 'SIGINT')).toEqual({ outcome: 'cancelled', changedFiles: 3 });
    expect(scannedRunFinish(stopped, 'timeout')).toEqual({
      outcome: 'failed',
      errorKind: 'timed-out',
      error: 'killed',
      changedFiles: 3,
    });
    expect(scannedRunFinish(stopped, undefined)).toMatchObject({ errorKind: 'upstream' });
  });

  test("reports the threat model's size and the review's rounds, from a full scan's review or a diff's update, and the helpers", () => {
    const agent = {
      rounds: 6,
      roundsStopped: "the review's time was up",
      refusedChanges: 2,
      sessions: 7,
    };
    const review = { trustBoundaries: 41, attackers: 8, agent };
    const completed = {
      scanStatus: 'completed',
      policyStatus: 'passed',
      reason: '',
      skipReason: '',
    };
    const full = {
      outcome: completed,
      scannerRun: { helpers: 16 },
      knowledgeBase: {
        kind: 'full',
        product_files: 900,
        architecture_review: review,
      },
    } as unknown as ScanResult;
    expect(scannedRunFinish(full, undefined)).toEqual({
      outcome: 'completed',
      productFiles: 900,
      review: {
        trustBoundaries: 41,
        attackers: 8,
        rounds: 6,
        stopped: "the review's time was up",
        refusedChanges: 2,
      },
      helpers: 16,
    });
    const diff = {
      outcome: completed,
      knowledgeBase: { kind: 'diff', changed_files: 3, threat_model: { review } },
    } as unknown as ScanResult;
    expect(scannedRunFinish(diff, undefined)).toMatchObject({ review: { rounds: 6 } });
    // A review that fell back to a model call has its size and no rounds; with no knowledge base
    // there is no review, and the helpers are still counted.
    const fallback = {
      outcome: completed,
      knowledgeBase: {
        kind: 'full',
        product_files: 900,
        architecture_review: { trustBoundaries: 12, attackers: 4, agent: null },
      },
    } as unknown as ScanResult;
    expect(scannedRunFinish(fallback, undefined)).toMatchObject({
      review: { trustBoundaries: 12, attackers: 4 },
    });
    expect(scannedRunFinish(fallback, undefined).review).not.toHaveProperty('rounds');
    const bare = {
      outcome: completed,
      scannerRun: { helpers: 3 },
      knowledgeBase: undefined,
    } as unknown as ScanResult;
    expect(scannedRunFinish(bare, undefined)).toEqual({
      outcome: 'completed',
      helpers: 3,
    });
  });

  // The dashboard's Ctrl-C is a keypress to upstream, not a signal to the CLI: upstream stops
  // itself and exits 130 or 143, as scanExitCode already counts it.
  test("upstream's own interrupt cancels a run; the CLI's --timeout still fails it", () => {
    const interrupted = (exitCode: number) =>
      ({
        exitCode,
        outcome: {
          scanStatus: 'failed',
          policyStatus: 'not-evaluated',
          reason: `upstream was interrupted (exit ${exitCode})`,
          skipReason: '',
        },
        knowledgeBase: undefined,
      }) as unknown as ScanResult;
    expect(scannedRunFinish(interrupted(130), undefined)).toEqual({ outcome: 'cancelled' });
    expect(scannedRunFinish(interrupted(143), undefined)).toEqual({ outcome: 'cancelled' });
    expect(scannedRunFinish(interrupted(130), 'timeout')).toMatchObject({
      outcome: 'failed',
      errorKind: 'timed-out',
    });
    expect(scannedRunFinish(interrupted(2), undefined)).toMatchObject({
      outcome: 'failed',
      errorKind: 'upstream',
    });
  });
});

describe('scan helpers', () => {
  const tty = {
    stdinTTY: true,
    stderrTTY: true,
    headless: false,
    verbose: false,
    ci: false,
    format: 'pretty' as const,
  };

  test('interactive only at a terminal, without --headless, --verbose, CI or JSON', () => {
    expect(interactiveScan(tty)).toBe(true);
    expect(interactiveScan({ ...tty, stdinTTY: false })).toBe(false);
    expect(interactiveScan({ ...tty, stderrTTY: false })).toBe(false);
    expect(interactiveScan({ ...tty, headless: true })).toBe(false);
    expect(interactiveScan({ ...tty, verbose: true })).toBe(false);
    expect(interactiveScan({ ...tty, ci: true })).toBe(false);
    expect(interactiveScan({ ...tty, format: 'json' })).toBe(false);
    expect(interactiveScan({ ...tty, format: 'jsonl' })).toBe(false);
  });

  test('--timeout takes hours or a duration, in whole seconds, up to 96h', () => {
    expect(parseTimeout('2')).toBe(7200);
    expect(parseTimeout('90m')).toBe(5400);
    expect(parseTimeout('45s')).toBe(45);
    expect(parseTimeout(undefined)).toBeUndefined();
    expect(() => parseTimeout('0')).toThrow(/--timeout/);
    expect(() => parseTimeout('97h')).toThrow(/96h/);
    expect(() => parseTimeout('soon')).toThrow();
  });

  test('--host-path takes absolute HERE=HOST pairs, without trailing slashes', () => {
    expect(parseHostPaths(['/srv/out/=/out'])).toEqual([['/srv/out', '/out']]);
    // The root stays the root: `/out=/` must not become an empty host path.
    expect(parseHostPaths(['/out=/', '/=/host/'])).toEqual([
      ['/out', '/'],
      ['/', '/host'],
    ]);
    expect(() => parseHostPaths(['/a'])).toThrow(/here=/);
    expect(() => parseHostPaths(['/a=/b=/c'])).toThrow(/here=/);
    expect(() => parseHostPaths(['relative=/b'])).toThrow(/here=/);
  });

  test('CYNOS_SCAN_NO_<SWITCH>=1 turns a switch off; another value is refused, not ignored', () => {
    expect(scanSwitches({})).toEqual({ judge: true, routing: true, knowledgeBase: true });
    expect(
      scanSwitches({
        CYNOS_SCAN_NO_JUDGE: '1',
        CYNOS_SCAN_NO_ROUTING: '1',
        CYNOS_SCAN_NO_KNOWLEDGE_BASE: '1',
      })
    ).toEqual({ judge: false, routing: false, knowledgeBase: false });
    // Empty is unset: a workflow's optional input that was not given.
    expect(scanSwitches({ CYNOS_SCAN_NO_JUDGE: '' })).toMatchObject({ judge: true });
    expect(() => scanSwitches({ CYNOS_SCAN_NO_JUDGE: 'true' })).toThrow(
      /CYNOS_SCAN_NO_JUDGE takes 1/
    );
  });

  test('CYNOS_SCAN_HYPOTHESES takes a whole number of hypothesis packets, else the engine default', () => {
    expect(maxHypothesisPackets({ CYNOS_SCAN_HYPOTHESES: '0' })).toBe(0);
    expect(maxHypothesisPackets({ CYNOS_SCAN_HYPOTHESES: '6' })).toBe(6);
    expect(maxHypothesisPackets({})).toBeUndefined();
    expect(() => maxHypothesisPackets({ CYNOS_SCAN_HYPOTHESES: '1.5' })).toThrow(
      /CYNOS_SCAN_HYPOTHESES/
    );
  });

  test('the session switches each turn a default back with 1, and are unset when neither is given', () => {
    expect(sessionSwitches({})).toBeUndefined();
    expect(sessionSwitches({ CYNOS_SCAN_NO_FORWARD_REASONING: '' })).toBeUndefined();
    expect(sessionSwitches({ CYNOS_SCAN_NO_FORWARD_REASONING: '1' })).toEqual({
      forwardReasoning: false,
    });
    expect(sessionSwitches({ CYNOS_SCAN_WEB_SEARCH: '1' })).toEqual({ webSearch: true });
    expect(
      sessionSwitches({ CYNOS_SCAN_NO_FORWARD_REASONING: '1', CYNOS_SCAN_WEB_SEARCH: '1' })
    ).toEqual({ forwardReasoning: false, webSearch: true });
    expect(() => sessionSwitches({ CYNOS_SCAN_WEB_SEARCH: 'on' })).toThrow(
      /CYNOS_SCAN_WEB_SEARCH takes 1/
    );
  });

  test('run names sort by time and are valid container names', () => {
    expect(newRunName(new Date('2026-10-27T11:22:33Z'))).toMatch(
      /^cynos-scan-20261027112233-[0-9a-f]{6}$/
    );
  });

  test('the scan-id link refuses a path-like id and a missing run dir', () => {
    const root = mkdtempSync(join(tmpdir(), 'cynos-scan-runs-'));
    mkdirSync(join(root, 'cynos-scan-run'));
    linkScanId(join(root, 'cynos-scan-run'), '../escape');
    linkScanId(join(root, 'cynos-scan-run'), null);
    linkScanId(join(root, 'missing'), 'scan-1');
    expect(readdirSync(root)).toEqual(['cynos-scan-run']);
  });
});

describe('a checkout with uncommitted changes', () => {
  // upstream scans the working tree and records it by a snapshot digest; the CLI keeps the results
  // on this machine, so it takes that scan, and names it by the snapshot rather than the commit.
  test('is scanned as its working tree, and the result names the snapshot', async () => {
    const { project, head } = fixture();
    writeFileSync(join(project, 'new.py'), 'print(2)\n');
    const snapshotDigest = `codex-security-snapshot/v1:sha256:${'0'.repeat(64)}`;
    const seen = fakeScan(mkdtempSync(join(tmpdir(), 'cynos-scan-state-')), {
      target: { revision: head, snapshotDigest },
    });
    const { value, stdout, stderr } = await captureOutput(() =>
      run(['scan', project, '--headless', '--format', 'json'], {
        ...baseEnv(),
        CYNOS_API_KEY: 'cynos-0123456789abcdef',
      })
    );
    expect(value).toBe(0);
    expect(seen.config).toMatchObject({ scannedSha: head, acceptsWorkingTree: true });
    expect(stderr).toContain(
      `The checkout has uncommitted changes, so the scan reviews the working tree: its results belong to that snapshot, not to ${head.slice(0, 12)}`
    );
    expect(JSON.parse(stdout)).toMatchObject({ scannedSha: null, snapshotDigest });
  });
});

describe('a checkout with no commit', () => {
  // The knowledge-base cache keeps a snapshot per commit; a `git init` with nothing committed
  // (or a plain directory) is scanned as files, with no cache, and the user is told why.
  test('is scanned with scannedSha empty, and the note says the cache is not kept', async () => {
    const project = mkdtempSync(join(tmpdir(), 'cynos-scan-fixture-'));
    writeFileSync(join(project, 'app.py'), 'print(1)\n');
    spawnSync('git', ['-C', project, 'init', '-q']);
    const seen = fakeScan(mkdtempSync(join(tmpdir(), 'cynos-scan-state-')));
    const { value, stderr } = await captureOutput(() =>
      run(['scan', project, '--headless', '--format', 'json'], {
        ...baseEnv(),
        CYNOS_API_KEY: 'cynos-0123456789abcdef',
      })
    );
    expect(value).toBe(0);
    expect(seen.config?.scannedSha).toBe('');
    expect(stderr).toContain('The checkout has no commit, so the knowledge-base cache is not kept');
  });
});
