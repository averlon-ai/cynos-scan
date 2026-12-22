import { describe, it, expect } from 'bun:test';
import { spawnSync, type ChildProcess } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { EventEmitter } from 'node:events';
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  cutInvalid,
  coreEvidence,
  evidenceCandidates,
  invalidCitations,
  normalise,
  packParts,
  printedLines,
  redactSecretLiterals,
  secretValues,
  wholeFiles,
  renderPack,
  reviewArchitecture,
  REVIEWER_TASK,
  type Evidence,
  type ReviewInput,
} from '../knowledge-base/architecture';
import {
  AGENT_TIMEOUT_MS,
  agentEvents,
  answerJson,
  applyChanges,
  changeSetOf,
  identifiedThreatModel,
  EXEC_HEADER,
  indexFiles,
  kbScript,
  linesRead,
  linesToRead,
  readsLabelled,
  agentReview,
  filesToList,
  lowRound,
  OUTBOUND_CLIENT_SHARE,
  PARTIAL_ROLE_FILES,
  roleCoverage,
  READ_COMMAND_LINES,
  REVIEW_TIMEOUT_MS,
  reviewTimeout,
  roleFilesToRead,
  roundsOver,
  type AgentInput,
  type AgentPlan,
  type Round,
} from '../knowledge-base/architecture-agent';
import { BASE_URL } from '../constants';
import { bundledPluginRoot } from '../upstream';
import type { ScanRuntime } from '../runtime';
import { CynosChat, type ReviewModel } from '../knowledge-base/cynos';
import { agentCommand, type DockerAgentPlan } from '../runtime/docker';
import type { FileRow } from '../knowledge-base/inventory';
import type { Answers } from '../knowledge-base/jev';
import { expectGolden } from './golden';

/** A review model for inputs the test never reviews. */
const unasked: ReviewModel = {
  chatJson: () => Promise.reject(new Error('the review model was not to be asked')),
};
const numbered = (n: number, prefix = 'line') =>
  Array.from({ length: n }, (_, i) => `${prefix} ${i + 1}`).join('\n');
const row = (path: string, text: string, kind = 'code'): FileRow => ({
  path,
  lines: text.split('\n').length,
  kind,
  reason: '',
  text,
});
const piece = (path: string, tokens: number): Evidence => ({ path, why: 'test', tokens });
/** One code-mode exec's result as the session's rollout keeps it: what the model was shown. */
const shownOutput = (text: string): string =>
  JSON.stringify({
    type: 'response_item',
    payload: {
      type: 'custom_tool_call_output',
      call_id: 'call_1',
      output: [
        { type: 'input_text', text: 'Script completed\nWall time 0.1 seconds\nOutput:\n' },
        { type: 'input_text', text },
      ],
    },
  });
/**
 * A Codex session as the build reads it: the thread its event stream starts, and that thread's
 * rollout in the agent's home, holding each exec's result as the model was shown it. Returns the
 * event stream's line.
 */
const codexSession = (work: string, outputs: string[]): string => {
  const thread = randomUUID();
  const dir = join(work, 'home', 'sessions', '2026', '12', '03');
  mkdirSync(dir, { recursive: true });
  writeFileSync(
    join(dir, `rollout-2026-12-03T00-00-00-${thread}.jsonl`),
    outputs.map(shownOutput).join('\n') + '\n'
  );
  return JSON.stringify({ type: 'thread.started', thread_id: thread });
};

describe('packParts', () => {
  it('keeps everything in one part when it fits', () => {
    const { parts, leftOut } = packParts([piece('README.md', 10)], [piece('src/a.ts', 20)], 100, 4);
    expect(parts).toHaveLength(1);
    expect(leftOut).toBe(0);
  });

  it('splits a large pack by component, shares the head, and leaves out what does not fit', () => {
    const shared = [piece('README.md', 10)];
    const component = [
      piece('core/a/x.ts', 40),
      piece('core/a/y.ts', 40),
      piece('ui/b/z.ts', 40),
      piece('ui/b/w.ts', 40),
      piece('more/c.ts', 40),
    ];
    const { parts, leftOut } = packParts(shared, component, 90, 2);
    expect(parts).toHaveLength(2);
    for (const part of parts) expect(part[0]?.path).toBe('README.md');
    const paths = parts.map(p =>
      p
        .slice(1)
        .map(e => e.path)
        .sort()
    );
    expect(paths).toContainEqual(['core/a/x.ts', 'core/a/y.ts']);
    expect(paths).toContainEqual(['ui/b/w.ts', 'ui/b/z.ts']);
    expect(leftOut).toBe(40);
  });
});

describe('citations', () => {
  const byPath = new Map([
    ['src/auth.ts', row('src/auth.ts', numbered(50))],
    ['src/big.ts', row('src/big.ts', numbered(500))],
  ]);
  const printed = printedLines(
    [
      { path: 'src/auth.ts', why: '', tokens: 1 },
      { path: 'src/big.ts', start: 100, end: 160, why: '', tokens: 1 },
    ],
    byPath
  );
  const review = () =>
    normalise({
      threatModel: {
        summary: 'Gateway (src/auth.ts:3)',
        trustBoundaries: [
          'Browser -> API: JWT (src/auth.ts:10-12), roles (src/big.ts:120)',
          'Admin (src/big.ts:20)',
        ],
        assumptions: ['Unknown file (src/nowhere.ts:4)'],
      },
      effectiveResources: [{ consumer: 'JWT key', evidence: 'src/auth.ts:99' }],
    });

  it('accepts only lines the pack printed', () => {
    const { invalid, total } = invalidCitations(review(), printed);
    expect(total).toBe(6);
    expect(invalid.sort()).toEqual(['src/auth.ts:99', 'src/big.ts:20', 'src/nowhere.ts:4']);
  });

  it('cuts an invalid citation to its file, or marks it unverified when the pack never showed the file', () => {
    const r = review();
    const { invalid } = invalidCitations(r, printed);
    expect(cutInvalid(r, invalid, printed)).toBe(3);
    expect(r.threatModel.trustBoundaries[1]).toBe('Admin (src/big.ts)');
    expect(r.threatModel.assumptions[0]).toBe('Unknown file ((unverified))');
    expect(r.effectiveResources[0]?.['evidence']).toBe('src/auth.ts');
    expect(invalidCitations(r, printed).invalid).toEqual([]);
  });

  it('renders the pack with each file numbered from its own lines', () => {
    const text = renderPack(
      [{ path: 'src/big.ts', start: 100, end: 101, why: '', tokens: 1 }],
      byPath
    );
    expect(text).toContain('==> src/big.ts (lines 100-101) <==');
    expect(text).toMatch(/\s+100\tline 100\n\s+101\tline 101/);
  });
});

/** The file sweep's answer that a file holds role `r` with probability `p`; none for `none`. */
const role = (r: string, p: number): Answers =>
  r === 'none' ? {} : { [r]: { type: 'noul', noul: p } };

describe('evidence by architecture role', () => {
  const rows = [
    row('README.md', '# App', 'docs'),
    row('package.json', '{}', 'config'),
    row('Dockerfile', 'FROM node', 'other'),
    row('src/main.ts', numbered(20)),
    row('src/auth/guard.ts', numbered(20)),
    row('src/db/query.ts', numbered(20)),
    row('src/util/format.ts', numbered(20)),
    row('tests/README.md', 'x', 'test'),
  ];
  const input: ReviewInput = {
    rows,
    product: rows.filter(r => r.kind === 'code' || r.kind === 'config'),
    functions: [{ qn: 'db.query', name: 'query', path: 'src/db/query.ts', start: 2, end: 9 }],
    fileLabels: new Map(),
    functionLabels: new Map<string, Answers>([
      ['db.query', { sink: { type: 'choice', choice: 'database' } }],
    ]),
    roles: new Map([
      ['README.md', role('architecture_docs', 0.9)],
      ['package.json', role('none', 0.9)],
      ['Dockerfile', role('deployment', 0.8)],
      ['src/main.ts', role('startup', 0.95)],
      ['src/auth/guard.ts', role('identity_check', 0.9)],
      ['src/db/query.ts', role('data_store', 0.7)],
      ['src/util/format.ts', role('none', 0.8)],
      ['tests/README.md', role('architecture_docs', 0.3)],
    ]),
    entryFiles: new Map(),
    cynos: unasked,
  };

  it('takes files by their role, not their name, and leaves out role none and weak answers', () => {
    const { shared, component } = evidenceCandidates(input);
    expect(shared.map(e => [e.path, e.why])).toEqual([
      ['Dockerfile', 'deployment'],
      ['README.md', 'architecture_docs'],
    ]);
    expect(component.map(e => [e.path, e.why])).toEqual([
      ['src/main.ts', 'startup'],
      ['src/auth/guard.ts', 'identity_check'],
      ['src/db/query.ts', 'data_store'],
    ]);
  });

  it('holds the documentation and no code: the agent opens the code itself', () => {
    expect(coreEvidence(input).map(e => e.path)).toEqual(['README.md']);
  });
});

describe('the reviewer task', () => {
  it("keeps upstream's threat-model sentences that cover extensions, libraries and releases", () => {
    // REVIEWER_TASK follows upstream's references/threat-model.md; a pin move that rewords these
    // sentences fails here, so the copy is reviewed against the new wording.
    const upstream = readFileSync(
      join(bundledPluginRoot(), 'references', 'threat-model.md'),
      'utf8'
    );
    for (const sentence of [
      'Separate production, privileged administration/build/release workflows, and tests/examples; include each only within the authorized scope.',
      'For workers, extensions, native bindings, and tool APIs, distinguish available operations from enforced caller authority. Trace inherited permissions, brokered writes, ownership claims, and the component enforcing a restriction. Do not invent isolation between actors with the same authority.',
      'For authorized mutations or publication, trace how the target, account, revision, audience, and payload stay bound through review and application. Do not infer permission from discovering that workflow.',
      'A caller-controlled library or parser input can establish a boundary without evidence of an observed production deployment.',
      'Do not assume control of trusted operator configuration or invent remote exposure, tenants, missing controls, or accepted risks.',
      'Self-only effects and authority the attacker already has are not new security impact.',
    ]) {
      expect(upstream).toContain(sentence);
      expect(REVIEWER_TASK).toContain(sentence);
    }
  });
});

describe('reviewArchitecture', () => {
  it('reviews in one call, repairs invalid citations once, and reports its numbers', async () => {
    const rows = [row('README.md', 'An app', 'docs'), row('src/auth/guard.ts', numbered(30))];
    const replies = [
      {
        threatModel: { summary: 'App', trustBoundaries: ['Browser -> API (src/auth/guard.ts:40)'] },
      },
      {
        threatModel: { summary: 'App', trustBoundaries: ['Browser -> API (src/auth/guard.ts:12)'] },
      },
    ];
    const systems: string[] = [];
    const cynos = new CynosChat(
      'k',
      async (_url, init) => {
        const body = JSON.parse(String(init.body)) as { messages: { content: string }[] };
        systems.push(body.messages[0]?.content ?? '');
        return new Response(
          JSON.stringify({ choices: [{ message: { content: JSON.stringify(replies.shift()) } }] })
        );
      },
      async () => {}
    );
    const input: ReviewInput = {
      rows,
      product: rows.slice(1),
      functions: [],
      fileLabels: new Map(),
      functionLabels: new Map(),
      roles: new Map([['src/auth/guard.ts', role('identity_check', 0.9)]]),
      entryFiles: new Map(),
      cynos,
    };
    const { review, stats } = await reviewArchitecture(input, () => {});
    expect(review.threatModel.trustBoundaries).toEqual(['Browser -> API (src/auth/guard.ts:12)']);
    expect(stats).toMatchObject({
      calls: 2,
      parts: 1,
      citations: 1,
      invalidBeforeRepair: 1,
      repaired: true,
      cutToFile: 0,
    });
    expect(systems[1]).toContain('not lines printed in the evidence pack');
  });
});

describe('secretValues', () => {
  it('finds values assigned to credential names, and not plain words or names', () => {
    const values = secretValues([
      row(
        'src/a.ts',
        [
          "secret: process.env.JWT_SECRET || 'crm-jwt-secret-key-change-in-production',",
          "const ADMIN_PASSWORD = 'Password123!';",
          '"password": "password",',
          "apiKeyHeader: 'provider',",
          "tokenUrl = 'https://auth.example.com/token'",
          "type: 'credentials',",
          '"admin_password": "env.BIFROST_ADMIN_PASSWORD",',
          "passwordField: 'admin_password',",
          "tokenHeader: 'x-api-key',",
        ].join('\n')
      ),
    ]);
    expect([...values].sort()).toEqual(['Password123!', 'crm-jwt-secret-key-change-in-production']);
  });

  // A minified line (a long `a.b.c…` chain) and a long run of spaces after `=` each made the
  // pattern take quadratic time: seconds at these sizes, past the test's timeout.
  it('reads a minified line and a long run of spaces in linear time', () => {
    const minified = 'a.'.repeat(50_000);
    const spaces = `token=${' '.repeat(100_000)}`;
    const values = secretValues([
      row('dist/app.min.js', `${minified}\n${spaces}\nconst API_KEY = 'k3y-0123456789';`),
    ]);

    expect([...values]).toEqual(['k3y-0123456789']);
  });
});

describe('redactSecretLiterals', () => {
  it('replaces a quoted value that sits on a secret-bearing line, and keeps names and other quotes', () => {
    const rows = [
      row(
        'src/auth.module.ts',
        "secret: process.env.JWT_SECRET || 'crm-jwt-secret-key-change-in-production',"
      ),
      row('src/app.ts', "app.setGlobalPrefix('api/v1/public');"),
    ];
    const review = normalise({
      effectiveResources: [
        {
          consumer: 'JWT',
          effectiveValue:
            "env JWT_SECRET, else the literal 'crm-jwt-secret-key-change-in-production'",
        },
      ],
      threatModel: {
        summary: "Routes under 'api/v1/public' (src/app.ts:1); key from 'JWT_SECRET'",
      },
    });
    expect(redactSecretLiterals(review, rows)).toBe(1);
    expect(review.effectiveResources[0]?.['effectiveValue']).toBe(
      "env JWT_SECRET, else the literal '<redacted literal>'"
    );
    expect(review.threatModel.summary).toBe(
      "Routes under 'api/v1/public' (src/app.ts:1); key from 'JWT_SECRET'"
    );
  });
});

describe('architecture review agent', () => {
  const plan: DockerAgentPlan = {
    name: 'cs-test-knowledge-base-review',
    image: 'cynos-scan-scanner:0.12.1',
    actionRoot: '/action',
    project: '/workspace/repository',
    work: '/stage/knowledge-base/review',
    apparmor: true,
    uid: 1001,
    gid: 1001,
    cynosKey: 'sk-test-value',
  };

  it('runs read-only through cynos with the router and judge off, and takes the key by name only', () => {
    const args = agentCommand(plan);
    const joined = args.join(' ');
    expect(args[args.indexOf('--sandbox') + 1]).toBe('read-only');
    expect(args).toContain('/workspace/repository:/scan/project:ro');
    expect(args[args.indexOf('-e', args.indexOf('-e') + 1) + 1]).toBe('CODEX_API_KEY');
    expect(joined).not.toContain('sk-test-value');
    expect(joined).toContain('"x-cy-eh-task-route"="off"');
    expect(joined).toContain('"x-cy-eh-domain-expert-judge"="off"');
    expect(joined).toContain('model_reasoning_effort="xhigh"');
    expect(args).not.toContain('--network');
  });

  it("downloads no plugin marketplace into the run dir: Codex's plugins and apps are off", () => {
    const args = agentCommand(plan);
    expect(args).toContain('features.plugins=false');
    expect(args).toContain('features.apps=false');
  });

  it('writes no shell snapshot, which would hold the key and outlive a stopped review', () => {
    expect(agentCommand(plan)).toContain('features.shell_snapshot=false');
  });

  it("keeps the key out of every command's environment, where the agent could print it", () => {
    expect(agentCommand(plan)).toContain('shell_environment_policy.ignore_default_excludes=false');
  });

  it("reads in code mode, where an exec's header lifts the output Codex shows to 60,000 tokens", () => {
    const args = agentCommand(plan);
    expect(args).toContain('features.code_mode=true');
    expect(args).toContain('features.code_mode_only=true');
    expect(args).toContain('tool_output_token_limit=60000');
    expect(EXEC_HEADER).toBe('// @exec: {"yield_time_ms": 60000, "max_output_tokens": 60000}');
  });

  it('counts turns, commands and tokens from the event stream', () => {
    const events = [
      { type: 'item.completed', item: { type: 'command_execution' } },
      { type: 'item.completed', item: { type: 'agent_message' } },
      {
        type: 'turn.completed',
        usage: { input_tokens: 1000, cached_input_tokens: 800, output_tokens: 50 },
      },
      'not json',
    ].map(e => (typeof e === 'string' ? e : JSON.stringify(e)));
    expect(agentEvents(events.join('\n'))).toEqual({
      turns: 1,
      commands: 1,
      inputTokens: 1000,
      cachedInputTokens: 800,
      outputTokens: 50,
    });
  });

  it('reads the JSON object from the final message, and nothing from a message without one', () => {
    expect(
      answerJson('Done.\n```json\n{"threatModel": {"summary": "App"}}\n```')?.threatModel.summary
    ).toBe('App');
    expect(answerJson('I could not finish.')).toBeUndefined();
    expect(answerJson('{"threatModel": {}}')).toBeUndefined();
    expect(
      answerJson('{"threatModel": {"summary": ["A {braced}", "app"]}}}')?.threatModel.summary
    ).toBe('A {braced} app');
  });

  it('accepts an agent citation anywhere in a real file, and not past its end', () => {
    const files = wholeFiles([row('src/a.ts', numbered(10))]);
    const review = normalise({
      threatModel: { summary: 'x', assets: ['a (src/a.ts:9)', 'b (src/a.ts:11)'] },
    });
    expect(invalidCitations(review, files).invalid).toEqual(['src/a.ts:11']);
  });
});

describe("a round's change set", () => {
  const b = (who: string, file: string): string =>
    `${who} -> check. Crosses: a token. Expected: only its holder is served. Depends on: nothing found. ${file}:3`;
  const a = (who: string): string =>
    `${who}. Holds: a token. Lacks: the admin role. Enters at: the check. Gains if a boundary fails: admin rights.`;
  /** A review given to a round: two boundaries, an attacker, an asset, an assumption, a resource. */
  const given = normalise({
    threatModel: {
      summary: 'A service (README.md:1).',
      trustBoundaries: [b('Client', 'src/a.py'), b('Peer', 'src/b.py')],
      attackerCapabilities: [a('Client')],
      assets: ['Stored documents.'],
      assumptions: ['Runs behind a proxy (deploy/proxy.conf:4).'],
    },
    effectiveResources: [{ consumer: 'database', evidence: 'src/db.py:9' }],
  });
  const opened = new Set(['src/a.py']);
  const apply = (changes: unknown, files = opened) =>
    applyChanges(given, changes as Record<string, unknown>, files);

  it('shows the threat model with an identifier on every entry, and "(none)" for an empty list', () => {
    const shown = identifiedThreatModel(given);
    expect(shown).toContain(
      `summary: A service (README.md:1).\n\ntrustBoundaries:\nB1. ${b('Client', 'src/a.py')}\nB2. ${b('Peer', 'src/b.py')}\n`
    );
    expect(shown).toContain(`attackerCapabilities:\nA1. ${a('Client')}`);
    expect(shown).toContain('assets:\nS1. Stored documents.');
    expect(shown).toContain('securityObjectives:\n(none)');
    expect(shown).toContain('assumptions:\nU1. Runs behind a proxy');
    expect(shown).toContain(
      'effectiveResources:\nR1. {"consumer":"database","evidence":"src/db.py:9"}'
    );
  });

  it('adds at the end of a list, replaces and removes by identifier, and replaces the summary', () => {
    const applied = apply({
      summary: 'A document service (README.md:1).',
      add: {
        trustBoundaries: [b('Admin', 'src/c.py')],
        securityObjectives: ['Documents stay with their owner.'],
        effectiveResources: [{ consumer: 'cache', evidence: 'src/c.py:2' }],
      },
      replace: { B1: b('Signed-in client', 'src/a.py'), A1: a('Signed-in client') },
      remove: ['S1'],
    });
    expect(applied.refused).toEqual([]);
    expect([applied.added, applied.replaced, applied.removed]).toEqual([3, 3, 1]);
    const tm = applied.review.threatModel;
    expect(tm.summary).toBe('A document service (README.md:1).');
    expect(tm.trustBoundaries).toEqual([
      b('Signed-in client', 'src/a.py'),
      b('Peer', 'src/b.py'),
      b('Admin', 'src/c.py'),
    ]);
    expect(tm.attackerCapabilities).toEqual([a('Signed-in client')]);
    expect(tm.assets).toEqual([]);
    expect(tm.securityObjectives).toEqual(['Documents stay with their owner.']);
    expect(applied.review.effectiveResources).toHaveLength(2);
    // The review given is left as it was.
    expect(given.threatModel.trustBoundaries[0]).toBe(b('Client', 'src/a.py'));
  });

  it('takes an empty change set as a complete answer that changes nothing', () => {
    expect(apply({})).toEqual({ review: given, added: 0, replaced: 0, removed: 0, refused: [] });
  });

  it('refuses each malformed item alone, with its reason, and applies the rest', () => {
    const applied = apply({
      add: {
        trustBoundaries: [
          'Client -> check. Crosses: a token. Expected: nothing.',
          7,
          b('Peer', 'src/b.py'),
          b('Admin', 'src/c.py'),
        ],
        attackerCapabilities: ['Anyone who can reach it.'],
        threats: ['a list the review has not'],
        assets: 'Stored documents.',
        effectiveResources: ['database'],
      },
      replace: {
        B9: b('Client', 'src/a.py'),
        A1: 'Client holds a token.',
        U1: 5,
        B1: b('Client', 'src/a.py') + ' ',
      },
      remove: ['Z1', 'B1', 'S1', 'S1'],
      notes: 'more prose',
    });
    expect(applied.refused).toEqual([
      'notes: not a part of a change set',
      'add trustBoundaries: not in the form of a trust boundary',
      'add trustBoundaries: not a non-empty string',
      'add trustBoundaries: already an entry',
      'add attackerCapabilities: not in the form of an attacker',
      'add threats: no such list',
      'add assets: not a list',
      'add effectiveResources: not an object',
      'replace B9: no such entry',
      'replace A1: not in the form of an attacker',
      'replace U1: not a non-empty string',
      'replace B1: also removed',
      'remove Z1: no such entry',
      'remove B1: also replaced',
    ]);
    // Taken: the new boundary and one removal of the asset, named twice.
    expect([applied.added, applied.replaced, applied.removed]).toEqual([1, 0, 1]);
    expect(applied.review.threatModel.trustBoundaries).toHaveLength(3);
    expect(applied.review.threatModel.assets).toEqual([]);
  });

  it('refuses a removal or a replacement that leaves a file the session did not open cited nowhere', () => {
    const applied = apply({
      // B2 cites src/b.py, which the session did not open; the summary's citation, README.md, too.
      remove: ['B2', 'U1'],
      replace: { B1: b('Client', 'src/c.py'), summary: undefined },
      summary: 'A service.',
    });
    expect(applied.refused).toEqual([
      'replace summary: no such entry',
      'summary: drops README.md, which the session did not open',
      'remove B2: drops src/b.py, which the session did not open',
      'remove U1: drops deploy/proxy.conf, which the session did not open',
    ]);
    // B1 cites src/a.py, which the session opened: its citation is the session's to change.
    expect(applied.review.threatModel.trustBoundaries).toEqual([
      b('Client', 'src/c.py'),
      b('Peer', 'src/b.py'),
    ]);
    expect(applied.review.threatModel.summary).toBe('A service (README.md:1).');
  });

  it('takes a merge that carries the citation of a file the session did not open into another entry', () => {
    const merged = `${b('Client or peer', 'src/a.py')}, src/b.py:3`;
    const applied = apply({ replace: { B1: merged }, remove: ['B2'] });
    expect(applied.refused).toEqual([]);
    expect(applied.review.threatModel.trustBoundaries).toEqual([merged]);
    // Opened, a file's citation may go.
    expect(apply({ remove: ['B2'] }, new Set(['src/b.py'])).removed).toBe(1);
  });

  it("refuses dropping a file the session did not open that an entry names by its bare path, as a diff's stored threat model does", () => {
    // A full scan cut B1's citation of a line no session was shown to the bare path src/b.py.
    const stored = normalise({
      threatModel: {
        summary: 'A service.',
        trustBoundaries: [
          b('Client', 'src/a.py'),
          b('Peer', 'src/c.py').replace('src/c.py:3', 'src/b.py'),
        ],
      },
    });
    const repository = ['src/a.py', 'src/b.py', 'src/c.py'];
    const applied = applyChanges(stored, { remove: ['B2'] }, opened, repository);
    expect(applied.refused).toEqual(['remove B2: drops src/b.py, which the session did not open']);
    expect(applied.review.threatModel.trustBoundaries).toHaveLength(2);
    // Carried into another entry by its bare path, the file is still named, so the merge is taken.
    const merged = `${b('Client or peer', 'src/a.py')}, src/b.py`;
    expect(
      applyChanges(stored, { replace: { B1: merged }, remove: ['B2'] }, opened, repository).refused
    ).toEqual([]);
  });

  it('reads a change set from the final message, and says why when there is none', () => {
    expect(changeSetOf('{}')).toEqual({ changes: {} });
    expect(changeSetOf('Done.\n```json\n{"remove": ["B2"]}\n```')).toEqual({
      changes: { remove: ['B2'] },
    });
    expect(changeSetOf('{"threatModel": {"summary": "A service"}}')).toEqual({
      problem: 'it holds the whole threat model, not a change set',
    });
    expect(changeSetOf('{"notes": "x"}')).toEqual({
      problem: 'it holds none of "add", "replace", "remove", "summary"',
    });
    expect(changeSetOf('no changes')).toEqual({ problem: 'it holds no JSON object' });
    expect('problem' in changeSetOf('{"add": {"assets": ["a "b" c"]}}')).toBe(true);
  });
});

describe('the agent index and reader', () => {
  const rows = [
    row('src/app.ts', numbered(30)),
    row('src/auth/guard.ts', numbered(12)),
    row('src/db/query.ts', numbered(8)),
    row('README.md', 'An app', 'docs'),
  ];
  const input: AgentInput = {
    core: '',
    corePrinted: new Map([['README.md', [[1, 1]]]]),
    rows,
    functions: [
      { qn: 'app.listen', name: 'listen', path: 'src/app.ts', start: 10, end: 14 },
      { qn: 'db.query', name: 'query', path: 'src/db/query.ts', start: 2, end: 6 },
    ],
    fileLabels: new Map<string, Answers>([
      ['src/auth/guard.ts', { access_control: { type: 'noul', noul: 0.9 } }],
    ]),
    functionLabels: new Map<string, Answers>([
      ['app.listen', { entry_point: { type: 'noul', noul: 0.8 } }],
      ['db.query', { sink: { type: 'choice', choice: 'database' } }],
    ]),
    roles: new Map([['src/app.ts', role('startup', 0.9)]]),
    entryFiles: new Map([['src/app.ts', 1]]),
    maintained: '',
  };

  it('stops the session when the run is stopped, and starts none after', async () => {
    const controller = new AbortController();
    const spawned: string[] = [];
    const stopped: string[] = [];
    // A session that is still running when the stop comes: it ends only when stopped.
    const child = Object.assign(new EventEmitter(), {
      stdout: new EventEmitter(),
      stderr: new EventEmitter(),
      stdin: { end: () => controller.abort('timed out after 1s') },
    });
    const runtime = {
      reviewAgentCommand: (agent: AgentPlan) => ({ name: agent.name, argv: ['true'] }),
      spawn: (command: { name: string }) => {
        spawned.push(command.name);
        return child as unknown as ChildProcess;
      },
      stop: async (name: string) => {
        stopped.push(name);
        child.emit('close', 137);
      },
    } as unknown as ScanRuntime;
    const plan: AgentPlan = {
      name: 'cs-run-knowledge-base-review',
      project: '/project',
      work: mkdtempSync(join(tmpdir(), 'agent-stopped-')),
      cynosKey: 'k',
      runtime,
      paths: { project: '/scan/project', review: '/scan/review' },
      signal: controller.signal,
    };
    expect((await agentReview(plan, input)).review).toBeUndefined();
    expect(stopped).toEqual([plan.name]);
    // The run is stopped now: another review starts no session at all.
    expect((await agentReview(plan, input)).review).toBeUndefined();
    expect(spawned).toEqual([plan.name]);
  });

  it('asks a session that answered with invalid JSON for the review once more', async () => {
    // A final message with a quote left unescaped inside a string, as a model wrote one.
    const answers = [
      '```json\n{"threatModel":{"summary":["the "admin" role decides access"]}}\n```',
      '{"threatModel":{"summary":["the \\"admin\\" role decides access"]}}',
    ];
    const work = mkdtempSync(join(tmpdir(), 'agent-invalid-json-'));
    const sessions: { resume: boolean; prompt: string }[] = [];
    let resume = false;
    const runtime = {
      reviewAgentCommand: (agent: AgentPlan, again: boolean) => {
        resume = again;
        return { name: agent.name, argv: ['true'] };
      },
      spawn: () => {
        const child = Object.assign(new EventEmitter(), {
          stdout: new EventEmitter(),
          stderr: new EventEmitter(),
          stdin: {
            end: (prompt: string) => {
              writeFileSync(join(work, 'answer.txt'), answers[Math.min(sessions.length, 1)]!);
              sessions.push({ resume, prompt });
              queueMicrotask(() => child.emit('close', 0));
            },
          },
        });
        return child as unknown as ChildProcess;
      },
      stop: async () => {},
    } as unknown as ScanRuntime;
    const plan: AgentPlan = {
      name: 'cs-run-knowledge-base-review',
      project: '/project',
      work,
      cynosKey: 'k',
      runtime,
      paths: { project: '/scan/project', review: '/scan/review' },
    };
    const { review } = await agentReview(plan, input);
    expect(review?.threatModel.summary).toBe('the "admin" role decides access');
    expect(sessions[1]?.resume).toBe(true);
    expect(sessions[1]?.prompt).toContain('its JSON object does not parse');
  });

  it('labels every file and function in the index', () => {
    const { files, functions } = indexFiles(input);
    expect(files).toContain('src/app.ts\tcode\t30\trole:startup,entry:1');
    expect(files).toContain('src/auth/guard.ts\tcode\t12\taccess-control');
    expect(files).toContain('src/db/query.ts\tcode\t8\tsink:database');
    expect(functions).toContain('app.listen\tsrc/app.ts\t10\t14\tentry');
    expect(functions).toContain('db.query\tsrc/db/query.ts\t2\t6\tsink:database');
  });

  it('reads a long file by its strongest labelled functions, and a single line of it is no read', () => {
    const long = row('src/proxy/handler.ts', numbered(1000));
    const functions = [
      { qn: 'h.init', name: 'init', path: long.path, start: 20, end: 60 },
      { qn: 'h.access', name: 'access', path: long.path, start: 100, end: 250 },
      { qn: 'h.forward', name: 'forward', path: long.path, start: 400, end: 600 },
      { qn: 'h.log', name: 'log', path: long.path, start: 700, end: 900 },
    ];
    const labels = {
      fileLabels: new Map<string, Answers>(),
      roles: new Map<string, Answers>(),
      functionLabels: new Map<string, Answers>([
        ['h.access', { entry_point: { type: 'noul', noul: 0.9 } }],
        ['h.forward', { sink: { type: 'choice', choice: 'network' } }],
        ['h.log', { entry_point: { type: 'noul', noul: 0.4 } }],
      ]),
    };
    // The sensitive operation first, then the likeliest entry point: 352 lines, enough.
    const toRead = linesToRead(labels, long, functions);
    expect(toRead).toEqual({
      path: long.path,
      lines: [
        [100, 250],
        [400, 600],
      ],
      whole: false,
    });
    // One line of it (a search hit, a slice of the core) does not read it; one function does.
    expect(readsLabelled(toRead, [[79, 79]])).toBe(false);
    expect(readsLabelled(toRead, undefined)).toBe(false);
    expect(readsLabelled(toRead, [[400, 600]])).toBe(true);
    // An access control is read whole: its label is the file's, not a function's.
    const guard = { ...labels, roles: new Map([[long.path, role('identity_check', 0.9)]]) };
    expect(linesToRead(guard, long, functions)).toEqual({
      path: long.path,
      lines: [[1, 1000]],
      whole: true,
    });
  });

  it('reads a file longer than the reader prints by half of all its lines, wherever they are', () => {
    const long = row('src/core/gateway.go', numbered(4000));
    const labels = {
      fileLabels: new Map<string, Answers>(),
      roles: new Map([[long.path, role('server_routes', 0.9)]]),
      functionLabels: new Map<string, Answers>(),
    };
    const toRead = linesToRead(labels, long, []);
    expect(toRead).toEqual({ path: long.path, lines: [[1, 4000]], whole: true });
    // The 1,500 lines the reader prints of it without a range are not half; 2,000 further down are,
    // however they were read: by function, and again over lines already read.
    expect(readsLabelled(toRead, [[1, 1500]])).toBe(false);
    expect(
      readsLabelled(toRead, [
        [2001, 4000],
        [1602, 1856],
        [2500, 2600],
      ])
    ).toBe(true);
    expect(readsLabelled(toRead, [[2002, 4000]])).toBe(false);
  });

  /** Forty-five access controls, each with the role, and a runtime that plays the sessions given. */
  const plugins = Array.from({ length: 45 }, (_, i) => `plugins/p${i}/handler.lua`);
  const pluginInput: AgentInput = {
    ...input,
    rows: plugins.map(p => row(p, numbered(5))),
    functions: [],
    functionLabels: new Map(),
    fileLabels: new Map(plugins.map(p => [p, { access_control: { type: 'noul', noul: 0.9 } }])),
    roles: new Map(plugins.map(p => [p, role('identity_check', 0.9)])),
    entryFiles: new Map(),
    corePrinted: new Map(),
  };
  const printed = (path: string) =>
    `==> ${path} (lines 1-5) <==\n${[1, 2, 3, 4, 5].map(n => `     ${n}\tline ${n}`).join('\n')}\n`;
  /** A trust boundary, in its five parts, citing the plugin numbered. */
  const boundary = (n: number): string =>
    `Client -> p${n} key check. Crosses: the key header. Expected: only the key's holder is served. Depends on: nothing found. plugins/p${n}/handler.lua:2`;
  /** A review whose boundaries cite the plugins numbered: the first session's answer. */
  const citing = (...numbers: number[]): string =>
    JSON.stringify({ threatModel: { summary: 'Gateway', trustBoundaries: numbers.map(boundary) } });
  /** A round's change set that adds a boundary citing each plugin numbered. */
  const adding = (...numbers: number[]): string =>
    JSON.stringify({ add: { trustBoundaries: numbers.map(boundary) } });
  /** Runs the agent against sessions that each open some plugins and answer with a review. */
  const play = async (
    sessions: { opens: number[]; answer: string; status?: number }[],
    agentInput = pluginInput
  ) => {
    const work = mkdtempSync(join(tmpdir(), 'agent-rounds-'));
    const prompts: string[] = [];
    const runtime = {
      reviewAgentCommand: (agent: AgentPlan) => ({ name: agent.name, argv: ['true'] }),
      spawn: () => {
        const child = Object.assign(new EventEmitter(), {
          stdout: new EventEmitter(),
          stderr: new EventEmitter(),
          stdin: {
            end: (prompt: string) => {
              const now = sessions[prompts.length] ?? { opens: [], answer: '', status: 1 };
              prompts.push(prompt);
              writeFileSync(join(work, 'answer.txt'), now.answer);
              const opened = codexSession(
                work,
                now.opens.length ? [now.opens.map(n => printed(plugins[n] ?? '')).join('')] : []
              );
              queueMicrotask(() => {
                child.stdout.emit('data', `${opened}\n`);
                child.emit('close', now.status ?? 0);
              });
            },
          },
        });
        return child as unknown as ChildProcess;
      },
      stop: async () => {},
    } as unknown as ScanRuntime;
    const plan: AgentPlan = {
      name: 'cs-run-knowledge-base-review',
      project: '/project',
      work,
      cynosKey: 'k',
      runtime,
      paths: { project: '/scan/project', review: '/scan/review' },
    };
    return { ran: await agentReview(plan, agentInput), prompts, work };
  };

  it('gives the first session the file map, then lists the unopened role files to a new session each round, while a role is uncovered, however little a round changes the review', async () => {
    const { ran, prompts, work } = await play([
      // The first session opens p0 and p1 and cites p0.
      { opens: [0, 1], answer: citing(0) },
      // Round 1 reads eight files and cites six of them: progress 6.
      { opens: [2, 3, 4, 5, 6, 7, 8, 9], answer: adding(2, 3, 4, 5, 6, 7) },
      // Round 2 reads two and cites one, round 3 reads one and changes nothing: both low. Access
      // control is uncovered (13 of 45 read), so the rounds go on.
      { opens: [10, 11], answer: adding(10) },
      { opens: [12], answer: '{}' },
      // Rounds 4 and 5 read none of their list, which ends them: round 6 would get the same list.
      { opens: [], answer: '{}' },
      { opens: [], answer: '{}' },
      { opens: [13], answer: adding(13) },
    ]);
    // The first prompt holds the map, which says which files there are, and no list to work through.
    expect(prompts[0]).toContain(
      'File map:\nplugins/p0/\n- handler.lua (5 lines; role:identity_check,access-control)'
    );
    expect(prompts[0]).not.toContain('No session has read');
    // A round lists every role file still unopened, under its role, and not the ones read.
    expect(prompts[1]).toContain('No session has read the 43 files below.');
    expect(prompts[1]).toContain('role:identity_check\n- plugins/p10/handler.lua\n');
    expect(prompts[1]).toContain(
      `The threat model so far:\n${identifiedThreatModel(answerJson(citing(0))!)}`
    );
    expect(prompts[1]).toContain(`trustBoundaries:\nB1. ${boundary(0)}\n`);
    expect(prompts[1]).not.toContain('File map:');
    expect(prompts[1]).not.toContain('- plugins/p1/handler.lua\n');
    expect(prompts[2]).toContain('No session has read the 35 files below.');
    expect(prompts[2]).not.toContain('- plugins/p9/handler.lua\n');
    // Two low rounds in a row do not end the rounds here; two that read nothing do.
    expect(prompts).toHaveLength(6);
    expect(prompts[4]).toContain('No session has read the 32 files below.');
    expect(prompts[5]).toContain('No session has read the 32 files below.');
    expect(ran.review?.threatModel.trustBoundaries).toHaveLength(8);
    expect(ran.stats).toMatchObject({
      roleFiles: 45,
      unopened: 32,
      rounds: 5,
      roundsStopped: '2 rounds in a row read none of the files listed',
      refusedChanges: 0,
      roles: [{ role: 'identity_check', files: 45, read: 13, needed: 45 }],
    });
    const rounds = JSON.parse(readFileSync(join(work, 'rounds.json'), 'utf8')) as Round[];
    expect(
      rounds.map(r => [r.listed, r.read, r.newlyCited, r.entriesChanged, r.added, r.low])
    ).toEqual([
      [43, 8, 6, 6, 6, false],
      [35, 2, 1, 1, 1, true],
      [33, 1, 0, 0, 0, true],
      [32, 0, 0, 0, 0, true],
      [32, 0, 0, 0, 0, true],
    ]);
    expect(JSON.parse(readFileSync(join(work, 'unopened.json'), 'utf8'))).toEqual({
      files: 45,
      roles: [{ role: 'identity_check', files: 45, read: 13, needed: 45 }],
      unopened: plugins.slice(13).sort(),
    });
  });

  it('goes on after one round that reads none of the files listed, and ends the rounds after two in a row', async () => {
    const { ran, prompts } = await play([
      { opens: [0, 1], answer: citing(0) },
      // Round 1 reads nothing listed; round 2, a new session, reads p2.
      { opens: [], answer: '{}' },
      { opens: [2], answer: adding(2) },
      // Rounds 3 and 4 read nothing, which ends the rounds: p3 is never asked for.
      { opens: [], answer: '{}' },
      { opens: [], answer: '{}' },
      { opens: [3], answer: adding(3) },
    ]);
    expect(prompts).toHaveLength(5);
    expect(ran.stats).toMatchObject({
      rounds: 4,
      unopened: 42,
      roundsStopped: '2 rounds in a row read none of the files listed',
    });
  });

  it("refuses a round's removal of what the review said of a file it did not open, records why, and takes the rest", async () => {
    const { ran, prompts, work } = await play([
      { opens: [0, 1], answer: citing(0) },
      // The round reads p2 to p5, adds their boundaries and removes p0's, which it did not open.
      {
        opens: [2, 3, 4, 5],
        answer: JSON.stringify({ ...JSON.parse(adding(2, 3, 4, 5)), remove: ['B1'] }),
      },
      { opens: [], answer: '{}' },
      { opens: [], answer: '{}' },
    ]);
    // No follow-up: the refusal is the build's, item by item. Two rounds that read none end them.
    expect(prompts).toHaveLength(4);
    expect(ran.review?.threatModel.trustBoundaries).toEqual([0, 2, 3, 4, 5].map(boundary));
    const rounds = JSON.parse(readFileSync(join(work, 'rounds.json'), 'utf8')) as Round[];
    expect(rounds[0]).toMatchObject({
      added: 4,
      removed: 0,
      refused: ['remove B1: drops plugins/p0/handler.lua, which the session did not open'],
    });
    expect(rounds[0]?.rejected).toBeUndefined();
    // The run's stats count the refusal, for the scan's telemetry.
    expect(ran.stats.refusedChanges).toBe(1);
  });

  it('ends the rounds at a session that fails and reports the role files left unopened', async () => {
    // The first session answers; the second, the first round's, exits 1 as when the provider refuses it.
    const { ran, prompts } = await play([
      { opens: [], answer: citing() },
      { opens: [], answer: citing(), status: 1 },
    ]);
    expect(prompts).toHaveLength(2);
    expect(prompts[1]).toContain('No session has read the 45 files below.');
    // The first session's review stands, with every role file reported unopened and why.
    expect(ran.review?.threatModel.summary).toBe('Gateway');
    expect(ran.stats).toMatchObject({
      roleFiles: 45,
      unopened: 45,
      rounds: 0,
      roundsStopped: "a round's session exited 1",
    });
  });

  it('calls a round low under three files or a quarter of the best, and ends the rounds on two low ones in a row once every role is covered', () => {
    expect(lowRound(2, 0)).toBe(true);
    expect(lowRound(3, 0)).toBe(false);
    expect(lowRound(4, 20)).toBe(true);
    expect(lowRound(5, 20)).toBe(false);
    const round = (read: number, low: boolean): Round => ({
      listed: 10,
      read,
      newlyCited: low ? 0 : 5,
      citedElsewhere: 0,
      entriesChanged: 0,
      added: 0,
      replaced: 0,
      removed: 0,
      refused: [],
      seconds: 1,
      low,
    });
    expect(roundsOver([])).toBeUndefined();
    expect(roundsOver([round(4, true)])).toBeUndefined();
    expect(roundsOver([round(4, true), round(4, false), round(4, true)])).toBeUndefined();
    expect(roundsOver([round(4, false), round(4, true), round(4, true)])).toBe(
      '2 rounds in a row changed the review little'
    );
    // One round that read nothing does not end the rounds; two in a row do.
    expect(roundsOver([round(0, false)])).toBeUndefined();
    expect(roundsOver([round(0, true), round(4, true), round(0, false)])).toBeUndefined();
    expect(roundsOver([round(4, false), round(0, true), round(0, true)])).toBe(
      '2 rounds in a row read none of the files listed'
    );
    // While a role is uncovered, low rounds do not end the rounds; two that read nothing do.
    const uncovered = true;
    expect(
      roundsOver([round(4, false), round(4, true), round(4, true)], uncovered)
    ).toBeUndefined();
    expect(roundsOver([round(4, true), round(0, true)], uncovered)).toBeUndefined();
    expect(roundsOver([round(4, true), round(0, true), round(0, true)], uncovered)).toBe(
      '2 rounds in a row read none of the files listed'
    );
    // A round whose revision was not taken is passed over: it neither counts as low nor breaks a run of low rounds.
    const lost: Round = { ...round(4, false), rejected: 'no readable review' };
    expect(roundsOver([round(4, true), lost])).toBeUndefined();
    expect(roundsOver([round(4, true), lost, round(4, true)])).toBe(
      '2 rounds in a row changed the review little'
    );
  });

  it("counts as a round's progress only the files newly cited in a trust boundary or an attacker", async () => {
    // Round 1 reads six files, cites two of them in a boundary and hangs the other four on the
    // assumptions; round 2 reads three and cites them only in the assumptions.
    const answer = (boundaries: number[], assumed: number[]): string =>
      JSON.stringify({
        add: {
          trustBoundaries: boundaries.map(boundary),
          assumptions: assumed.map(n => `p${n} is deployed (plugins/p${n}/handler.lua:1)`),
        },
      });
    const { ran, work } = await play([
      { opens: [0, 1], answer: citing(0) },
      { opens: [2, 3, 4, 5, 6, 7], answer: answer([2, 3], [4, 5, 6, 7]) },
      { opens: [8, 9, 10], answer: answer([], [8, 9, 10]) },
      { opens: [], answer: '{}' },
      { opens: [], answer: '{}' },
    ]);
    const rounds = JSON.parse(readFileSync(join(work, 'rounds.json'), 'utf8')) as Round[];
    expect(
      rounds.map(r => [r.read, r.newlyCited, r.citedElsewhere, r.entriesChanged, r.low])
    ).toEqual([
      [6, 2, 4, 2, true],
      [3, 0, 3, 0, true],
      [0, 0, 0, 0, true],
      [0, 0, 0, 0, true],
    ]);
    expect(ran.stats.roundsStopped).toBe('2 rounds in a row read none of the files listed');
    // Each round's review is kept beside the record.
    const kept = JSON.parse(readFileSync(join(work, 'review-after-round-1.json'), 'utf8')) as {
      threatModel: { trustBoundaries: string[] };
    };
    expect(kept.threatModel.trustBoundaries).toHaveLength(3);
  });

  it("asks a round's session for its change set once more when the answer cannot be read, and takes it then", async () => {
    // Round 1 reads four files and answers with a change set that lacks its last brace; asked
    // again, it answers whole.
    const changes = adding(2, 3, 4, 5);
    const { ran, prompts, work } = await play([
      { opens: [0, 1], answer: citing(0) },
      { opens: [2, 3, 4, 5], answer: changes.slice(0, -1) },
      { opens: [], answer: changes },
      { opens: [], answer: '{}' },
    ]);
    expect(prompts[2]).toContain('holds no change set this run can read');
    expect(ran.review?.threatModel.trustBoundaries).toHaveLength(5);
    const rounds = JSON.parse(readFileSync(join(work, 'rounds.json'), 'utf8')) as Round[];
    expect(rounds[0]).toMatchObject({ read: 4, newlyCited: 4, added: 4, low: false });
    expect(rounds[0]?.rejected).toBeUndefined();
  });

  it('asks a round that answers with the whole threat model for its change set, and does not take the whole one', async () => {
    const { ran, prompts, work } = await play([
      { opens: [0, 1], answer: citing(0) },
      // Round 1 sends the whole threat model, as the first session does, then its change set.
      { opens: [2, 3], answer: citing(2, 3) },
      { opens: [], answer: adding(2, 3) },
      { opens: [], answer: '{}' },
    ]);
    expect(prompts[2]).toContain('it holds the whole threat model, not a change set');
    expect(ran.review?.threatModel.trustBoundaries).toEqual([0, 2, 3].map(boundary));
    const rounds = JSON.parse(readFileSync(join(work, 'rounds.json'), 'utf8')) as Round[];
    expect(rounds[0]).toMatchObject({ read: 2, added: 2 });
  });

  it("takes an update's round, over the changed files, as a change set too", async () => {
    // A diff that changed p3 and p4: the rounds list only those.
    const { ran, prompts } = await play(
      [
        { opens: [], answer: citing(0) },
        { opens: [3], answer: adding(3) },
        { opens: [], answer: '{}' },
      ],
      { ...pluginInput, scope: new Set([plugins[3] as string, plugins[4] as string]) }
    );
    expect(prompts[1]).toContain('No session has read the 2 files below.');
    expect(prompts[1]).toContain('Then answer with the changes the code you read requires');
    expect(ran.review?.threatModel.trustBoundaries).toEqual([0, 3].map(boundary));
  });

  it('does not count a round whose answer stays unreadable as a low round, and goes on to the next', async () => {
    const { ran, prompts, work } = await play([
      { opens: [0, 1], answer: citing(0) },
      // Round 1: four files read, the answer unreadable twice. Not taken, and not low.
      { opens: [2, 3, 4, 5], answer: 'not a review' },
      { opens: [], answer: 'still not a review' },
      // Round 2 reads four more and its change set is taken.
      { opens: [6, 7, 8, 9], answer: adding(6, 7, 8, 9) },
      // Round 3 reads one file and changes nothing; rounds 4 and 5 read none, which ends the rounds.
      { opens: [10], answer: '{}' },
      { opens: [], answer: '{}' },
      { opens: [], answer: '{}' },
      { opens: [12], answer: '{}' },
    ]);
    const rounds = JSON.parse(readFileSync(join(work, 'rounds.json'), 'utf8')) as Round[];
    expect(rounds.map(r => [r.read, r.low, r.rejected])).toEqual([
      [4, false, 'no readable change set: it holds no JSON object'],
      [4, false, undefined],
      [1, true, undefined],
      [0, true, undefined],
      [0, true, undefined],
    ]);
    expect(prompts).toHaveLength(7);
    expect(ran.stats.roundsStopped).toBe('2 rounds in a row read none of the files listed');
  });

  it("gives the review a session's time, a minute more for every 25 role files unread, and 45 minutes at most", () => {
    expect(reviewTimeout(0)).toBe(AGENT_TIMEOUT_MS);
    expect(reviewTimeout(30)).toBe(AGENT_TIMEOUT_MS + 2 * 60_000);
    expect(reviewTimeout(700)).toBe(REVIEW_TIMEOUT_MS);
    expect(REVIEW_TIMEOUT_MS).toBe(45 * 60_000);
  });

  it('lists the role files by role, how the product starts first, and leaves out files with a label but no role', () => {
    const rows = ['src/db.py', 'src/guard.py', 'src/handler.py', 'src/main.py', 'src/urls.py'].map(
      p => row(p, numbered(5))
    );
    const files = roleFilesToRead({
      ...pluginInput,
      rows,
      fileLabels: new Map([['src/handler.py', { access_control: { type: 'noul', noul: 0.9 } }]]),
      roles: new Map([
        ['src/db.py', role('data_store', 0.9)],
        ['src/guard.py', role('identity_check', 0.9)],
        ['src/main.py', role('startup', 0.9)],
        ['src/urls.py', role('server_routes', 0.9)],
      ]),
    });
    expect(files.map(f => [f.role, f.path])).toEqual([
      ['startup', 'src/main.py'],
      ['server_routes', 'src/urls.py'],
      ['identity_check', 'src/guard.py'],
      ['data_store', 'src/db.py'],
    ]);
  });

  it("gives the review's boundaries to a check session and takes each answer only where that session read the code", async () => {
    const plugins = ['plugins/p0/handler.lua', 'plugins/p1/handler.lua'];
    const mapInput: AgentInput = {
      ...input,
      rows: plugins.map(p => row(p, numbered(5))),
      functions: [],
      functionLabels: new Map(),
      fileLabels: new Map(plugins.map(p => [p, { access_control: { type: 'noul', noul: 0.9 } }])),
      roles: new Map(),
      entryFiles: new Map(),
      corePrinted: new Map(),
      check: true,
    };
    const boundary = (n: number, expected: string, depends: string): string =>
      `Client -> p${n} key check. Crosses: the key header. Expected: ${expected}. Depends on: ${depends}. plugins/p${n}/handler.lua:2`;
    const written = [
      boundary(0, 'a key within the window is accepted', 'nothing found'),
      boundary(1, "only the key's owner is served", 'nothing found'),
      boundary(1, 'a second flow', 'nothing found'),
    ];
    const printed = (path: string) =>
      `==> ${path} (lines 1-5) <==\n${[1, 2, 3, 4, 5].map(n => `     ${n}\tline ${n}`).join('\n')}\n`;
    const work = mkdtempSync(join(tmpdir(), 'agent-check-'));
    const opens = (...paths: string[]) => codexSession(work, [paths.map(printed).join('')]);
    // The first session opens both files, so no batch follows. The check session opens only p0:
    // it corrects p0's boundary, removes one of p1's and drops the other's citation.
    const corrected = boundary(0, "only the key's owner is served", 'window (default 300)');
    const sessions = [
      {
        answer: JSON.stringify({ threatModel: { summary: 'Gateway', trustBoundaries: written } }),
        events: opens(...plugins),
      },
      {
        answer: JSON.stringify({
          boundaries: [
            { n: 1, entry: corrected, changed: 'the window is a setting' },
            { n: 2, entry: null, changed: 'unreachable' },
            {
              n: 3,
              entry: 'Client -> p1. Crosses: a. Expected: b. Depends on: c.',
              changed: 'shorter',
            },
          ],
        }),
        events: opens(plugins[0] as string),
      },
    ];
    let started = 0;
    const checkPrompts: string[] = [];
    const runtime = {
      reviewAgentCommand: (agent: AgentPlan) => ({ name: agent.name, argv: ['true'] }),
      spawn: () => {
        const child = Object.assign(new EventEmitter(), {
          stdout: new EventEmitter(),
          stderr: new EventEmitter(),
          stdin: {
            end: (prompt: string) => {
              if (started > 0) checkPrompts.push(prompt);
              const now = sessions[started++] as { answer: string; events: string };
              writeFileSync(join(work, 'answer.txt'), now.answer);
              queueMicrotask(() => {
                child.stdout.emit('data', `${now.events}\n`);
                child.emit('close', 0);
              });
            },
          },
        });
        return child as unknown as ChildProcess;
      },
      stop: async () => {},
    } as unknown as ScanRuntime;
    const plan: AgentPlan = {
      name: 'cs-run-knowledge-base-review',
      project: '/project',
      work,
      cynosKey: 'k',
      runtime,
      paths: { project: '/scan/project', review: '/scan/review' },
    };
    const ran = await agentReview(plan, mapInput);
    expect(started).toBe(2);
    // The check session is given the boundaries and how one is written, not the rest of the task.
    expect(checkPrompts[0]).toContain('Check trust boundaries');
    expect(checkPrompts[0]).toContain(`1. ${written[0]}`);
    expect(checkPrompts[0]).not.toContain('- attackerCapabilities:');
    // p0's correction is taken. p1's removal and its lost citation are refused: p1 was not opened.
    expect(ran.review?.threatModel.trustBoundaries).toEqual([corrected, written[1], written[2]]);
    expect(ran.stats).toMatchObject({
      boundariesChecked: 3,
      boundariesChanged: 1,
      boundariesRemoved: 0,
    });
    const record = JSON.parse(readFileSync(join(work, 'checked.json'), 'utf8')) as {
      checks: { n: number; refusal?: string }[];
    };
    expect(record.checks.map(c => [c.n, c.refusal])).toEqual([
      [1, undefined],
      [2, 'removed without opening every file it cites'],
      [3, 'dropped plugins/p1/handler.lua, which it did not open'],
    ]);
  });

  it('lists outbound-client files only until half of them are read', () => {
    const paths = Array.from({ length: 9 }, (_, i) => `clients/c${i}.py`);
    const files = roleFilesToRead({
      ...pluginInput,
      rows: paths.map(p => row(p, numbered(5))),
      fileLabels: new Map(),
      roles: new Map(paths.map(p => [p, role('outbound_client', 0.9)] as const)),
    });
    const listed = (n: number): number =>
      filesToList(files, f => paths.slice(0, n).includes(f.path)).length;
    expect(OUTBOUND_CLIENT_SHARE).toBe(0.5);
    // Four of nine read is under half: the other five stay listed. Five of nine covers the role.
    expect(listed(4)).toBe(5);
    expect(listed(5)).toBe(0);
  });

  it('lists a file of several roles once, under its most central role, and counts it toward each', () => {
    const rows = ['src/auth.py', 'src/routes.py'].map(p => row(p, numbered(5)));
    const files = roleFilesToRead({
      ...pluginInput,
      rows,
      fileLabels: new Map(),
      roles: new Map([
        // Registers routes and checks the caller's session: one file, two roles.
        ['src/routes.py', { ...role('server_routes', 0.9), ...role('identity_check', 0.9) }],
        ['src/auth.py', role('identity_check', 0.9)],
      ]),
    });
    expect(files.map(f => [f.role, f.path])).toEqual([
      ['server_routes', 'src/routes.py'],
      ['identity_check', 'src/auth.py'],
    ]);
    const read = (f: { path: string }): boolean => f.path === 'src/routes.py';
    expect(roleCoverage(files, read)).toEqual([
      { role: 'server_routes', files: 1, read: 1, needed: 1 },
      { role: 'identity_check', files: 2, read: 1, needed: 2 },
    ]);
    // Once one of its roles is covered (half of the outbound clients are read), an unread file of
    // both is listed under the role still open.
    const other = roleFilesToRead({
      ...pluginInput,
      rows: ['src/a.py', 'src/b.py', 'src/c.py'].map(p => row(p, numbered(5))),
      fileLabels: new Map(),
      roles: new Map([
        ['src/a.py', { ...role('outbound_client', 0.9), ...role('data_store', 0.9) }],
        ['src/b.py', role('outbound_client', 0.9)],
        ['src/c.py', role('data_store', 0.9)],
      ]),
    });
    expect(filesToList(other, f => f.path === 'src/b.py').map(f => [f.role, f.path])).toEqual([
      ['data_store', 'src/a.py'],
      ['data_store', 'src/c.py'],
    ]);
  });

  it('leaves out code that runs in a browser or only at build time, and roles with no covering number', () => {
    const paths = ['ui/router.tsx', 'build/gen.py', 'src/log.py', 'src/routes.py'];
    const runsIn = (where: string): Answers => ({
      runs_in: { type: 'choice', choice: where, probabilities: { [where]: 0.9 } },
    });
    const files = roleFilesToRead({
      ...pluginInput,
      rows: paths.map(p => row(p, numbered(5))),
      fileLabels: new Map(),
      roles: new Map([
        ['ui/router.tsx', { ...role('server_routes', 0.9), ...runsIn('client') }],
        ['build/gen.py', { ...role('code_execution_host', 0.9), ...runsIn('build') }],
        ['src/log.py', { ...role('observability', 0.9), ...runsIn('server') }],
        ['src/routes.py', { ...role('server_routes', 0.9), ...runsIn('server') }],
      ]),
    });
    expect(files.map(f => f.path)).toEqual(['src/routes.py']);
    expect(roleCoverage(files, () => false)).toEqual([
      { role: 'server_routes', files: 1, read: 0, needed: 1 },
    ]);
  });

  it('lists configuration and deployment files only until five of each are read, and every other role in full', () => {
    const paths = (prefix: string, n: number): string[] =>
      Array.from({ length: n }, (_, i) => `${prefix}/f${i}.py`);
    const groups: [string, string[]][] = [
      ['server_routes', paths('routes', 8)],
      ['configuration', paths('config', 8)],
      ['deployment', paths('deploy', 3)],
    ];
    const files = roleFilesToRead({
      ...pluginInput,
      rows: groups.flatMap(([, ps]) => ps.map(p => row(p, numbered(5)))),
      fileLabels: new Map(),
      roles: new Map(groups.flatMap(([r, ps]) => ps.map(p => [p, role(r, 0.9)] as const))),
    });
    const listed = (read: string[]): string[] =>
      filesToList(files, f => read.includes(f.path)).map(f => f.path);
    // Nothing read: every file is listed.
    expect(listed([])).toHaveLength(19);
    // Four configuration files read: the role is not covered, its other four stay listed.
    const four = paths('config', 4);
    expect(listed(four).filter(p => p.startsWith('config/'))).toEqual(paths('config', 8).slice(4));
    // Five read: covered, so the other three leave the list. Routes are listed however many are read.
    const five = paths('config', PARTIAL_ROLE_FILES);
    expect(listed([...five, ...paths('routes', 6)])).toEqual([
      'routes/f6.py',
      'routes/f7.py',
      ...paths('deploy', 3),
    ]);
    // A role with fewer than five files is covered only when all of them are read.
    expect(listed([...five, 'deploy/f0.py', 'deploy/f1.py'])).toContain('deploy/f2.py');
    expect(roleCoverage(files, f => five.includes(f.path))).toEqual([
      { role: 'server_routes', files: 8, read: 0, needed: 8 },
      { role: 'configuration', files: 8, read: 5, needed: 5 },
      { role: 'deployment', files: 3, read: 0, needed: 3 },
    ]);
  });

  it('lists a file to a round as one shell word, whatever its name', async () => {
    const odd = ['app/(auth)/actions.ts', 'app/my page.ts', "app/it's.ts", 'app/$(id).ts'];
    const { prompts } = await play(
      [
        { opens: [], answer: citing() },
        { opens: [], answer: citing() },
      ],
      {
        ...pluginInput,
        rows: odd.map(p => row(p, numbered(5))),
        fileLabels: new Map(),
        roles: new Map(odd.map(p => [p, role('server_routes', 0.9)])),
      }
    );
    expect(prompts[1]).toContain(
      "role:server_routes\n- 'app/$(id).ts'\n- 'app/(auth)/actions.ts'\n"
    );
    expect(prompts[1]).toContain("- 'app/it'\\''s.ts'\n- 'app/my page.ts'\n");
  });

  it('lists a file longer than the reader prints in ranges one command prints', async () => {
    const path = 'src/core/gateway.go';
    const { prompts } = await play(
      [
        { opens: [], answer: citing() },
        { opens: [], answer: citing() },
      ],
      {
        ...pluginInput,
        rows: [row(path, numbered(4000))],
        fileLabels: new Map(),
        roles: new Map([[path, role('server_routes', 0.9)]]),
      }
    );
    expect(prompts[1]).toContain(
      `role:server_routes\n- ${path}:1-1500 ${path}:1501-3000 ${path}:3001-4000\n`
    );
  });

  it("stops a read at the command's output limit and names the files it did not print", () => {
    const root = mkdtempSync(join(tmpdir(), 'kb-limit-'));
    mkdirSync(join(root, 'project'), { recursive: true });
    mkdirSync(join(root, 'review'));
    for (const name of ['a.ts', 'b.ts', 'c.ts', 'd.ts'])
      writeFileSync(join(root, 'project', name), numbered(4) + '\n');
    const run = (script: string, ...args: string[]) =>
      spawnSync('sh', ['-c', script, 'kb', ...args], { encoding: 'utf8' });
    // With a limit of six lines, the third file is not started: two files printed eight.
    const limited = run(
      kbScript(join(root, 'project'), join(root, 'review'), 6),
      'read',
      'a.ts',
      'b.ts:1-4',
      'c.ts',
      'd.ts:2-3'
    );
    expect(limited.status).toBe(0);
    expect(limited.stdout).toContain('==> b.ts (lines 1-4) <==');
    expect(limited.stdout).not.toContain('==> c.ts');
    expect(limited.stdout).toMatch(
      /kb: this command's output is full; not printed, ask for these next: c\.ts d\.ts:2-3\n$/
    );
    // Under the limit nothing is held back, and the command still succeeds.
    const whole = run(
      kbScript(join(root, 'project'), join(root, 'review'), READ_COMMAND_LINES),
      'read',
      'a.ts',
      'b.ts'
    );
    expect(whole.status).toBe(0);
    expect(whole.stdout).not.toContain('output is full');
    // A helper's reader, built without a limit, is the script it was.
    expect(kbScript('/p', '/i')).not.toContain('output is full');
  });

  it('prints files, ranges and functions with their own line numbers', () => {
    const root = mkdtempSync(join(tmpdir(), 'kb-'));
    mkdirSync(join(root, 'project', 'src'), { recursive: true });
    mkdirSync(join(root, 'review'));
    writeFileSync(join(root, 'project', 'src', 'app.ts'), numbered(30) + '\n');
    const { files, functions } = indexFiles(input);
    writeFileSync(join(root, 'review', 'files.tsv'), files);
    writeFileSync(join(root, 'review', 'functions.tsv'), functions);
    const script = kbScript(join(root, 'project'), join(root, 'review'));
    const kb = (...args: string[]) =>
      spawnSync('sh', ['-c', script, 'kb', ...args], { encoding: 'utf8' }).stdout;
    expect(kb('read', 'src/app.ts:3-4')).toMatch(
      /==> src\/app.ts \(lines 3-4\) <==\n\s+3\tline 3\n\s+4\tline 4\n$/
    );
    expect(kb('read', 'src/app.ts')).toContain('==> src/app.ts (lines 1-30) <==');
    expect(kb('fn', 'app.listen')).toMatch(/==> src\/app.ts \(lines 10-14\) <==\n\s+10\tline 10/);
    expect(kb('fn', 'nothing')).toContain('kb: no function matches nothing');
    expect(kb('find', 'guard')).toContain('src/auth/guard.ts');
    expect(kb('read', 'src/none.ts')).toContain('kb: no such file: src/none.ts');
  });

  it('counts only the numbered lines the reader printed, and rg hits, plus the core', () => {
    const log = [
      // a read cut short by a pipe: the header names 3-9, only 3-4 were printed
      shownOutput('==> src/app.ts (lines 3-9) <==\n     3\tx\n     4\ty'),
      shownOutput('src/db/query.ts:4:  return db.run(q)'),
    ].join('\n');
    const read = linesRead(log, new Map([['README.md', [[1, 1]]]]), '/scan/project');
    expect([...read]).toEqual([
      ['README.md', [[1, 1]]],
      ['src/app.ts', [[3, 4]]],
      ['src/db/query.ts', [[4, 4]]],
    ]);
  });

  it('counts the lines Codex showed the model, not what the command printed', () => {
    const lines = (from: number, to: number): string =>
      Array.from({ length: to - from + 1 }, (_, i) => `${String(from + i).padStart(6)}\tx`).join(
        '\n'
      );
    // The command printed a.ts 1-900 and b.ts 1-300 in full: the event stream holds all of it.
    const printed = `==> a.ts (lines 1-900) <==\n${lines(1, 900)}\n==> b.ts (lines 1-300) <==\n${lines(1, 300)}`;
    const events = JSON.stringify({
      type: 'item.completed',
      item: { type: 'command_execution', aggregated_output: printed },
    });
    // Codex cut its middle, from inside line 200 of a.ts to inside line 100 of b.ts, whose header
    // went with it; then c.ts in a later exec, in full.
    const shown = [
      shownOutput(
        `Warning: truncated output (original token count: 15431)\nTotal output lines: 1202\n\n==> a.ts (lines 1-900) <==\n${lines(1, 199)}\n   200\tx…9000 tokens truncated…x\n${lines(101, 300)}`
      ),
      shownOutput(`==> c.ts (lines 1-2) <==\n${lines(1, 2)}`),
    ].join('\n');
    expect(linesRead(events, new Map(), '/scan/project').size).toBe(0);
    // a.ts up to the cut, the cut line's start included; b.ts's lines after the cut name no file.
    expect([...linesRead(shown, new Map(), '/scan/project')]).toEqual([
      ['a.ts', [[1, 200]]],
      ['c.ts', [[1, 2]]],
    ]);
  });
});

describe('CynosChat', () => {
  it('sends the review to cynos with the router and judge off, retrying a gateway error', async () => {
    const seen: { url: string; headers: Record<string, string>; body: string }[] = [];
    let calls = 0;
    const chat = new CynosChat(
      'sk-test-value',
      async (url, init) => {
        seen.push({
          url,
          headers: init.headers as Record<string, string>,
          body: String(init.body),
        });
        if (calls++ === 0) return new Response('busy', { status: 502 });
        return new Response(
          JSON.stringify({
            choices: [{ message: { content: '{"ok":true}' } }],
            usage: { prompt_tokens: 10, completion_tokens: 2 },
          })
        );
      },
      async () => {}
    );
    expect(await chat.chatJson('deepseek/deepseek-v4.1-flash', 'system', 'user')).toBe(
      '{"ok":true}'
    );
    expect(seen).toHaveLength(2);
    expect(seen[1]?.url).toBe(`${BASE_URL}/chat/completions`);
    expect(seen[1]?.headers).toMatchObject({
      Authorization: 'Bearer sk-test-value',
      'x-cy-eh-task-route': 'off',
      'x-cy-eh-domain-expert-judge': 'off',
    });
    expect(seen[1]?.body).not.toContain('sk-test-value');
    expect([chat.calls, chat.inputTokens, chat.outputTokens]).toEqual([1, 10, 2]);
  });
});

/**
 * The prompts the architecture agent's sessions get, as golden files. Each prompt is assembled from
 * the reviewer's task, the reader's instructions, the map or a round's list, and the review so far, in
 * several functions; only the assembled text shows what a session actually reads, so a change to
 * any part of it shows in review as a diff of the fixture (golden.ts).
 *
 * The repository is a small document-sharing service, made up for this test: one file per
 * architecture role, a handler that checks access itself, a job that runs a command, and files the
 * map must leave out (a helper without a label, a test).
 */
describe("the architecture agent's prompts", () => {
  const FIXTURES = join(import.meta.dir, 'fixtures');
  const readme = [
    '# Sharebox',
    '',
    'A service where signed-in users upload documents and share them by link.',
    'It runs as one container behind a reverse proxy; documents are stored on a volume.',
  ].join('\n');
  const rows = [
    row('README.md', readme, 'docs'),
    row('src/server.py', numbered(40, 'server'), 'code'),
    row('src/routes.py', numbered(60, 'routes'), 'code'),
    row('src/config.py', numbered(30, 'config'), 'code'),
    row('src/auth/session.py', numbered(80, 'session'), 'code'),
    row('src/handlers/download.py', numbered(50, 'download'), 'code'),
    row('src/handlers/share.py', numbered(70, 'share'), 'code'),
    row('src/jobs/convert.py', numbered(400, 'convert'), 'code'),
    row('src/db/store.py', numbered(90, 'store'), 'code'),
    row('src/util/text.py', numbered(20, 'text'), 'code'),
    row('deploy/compose.yml', numbered(25, 'compose'), 'config'),
    row('tests/test_session.py', numbered(30, 'test'), 'test'),
  ];
  const yes = (name: string, p = 0.9): Answers => ({ [name]: { type: 'noul', noul: p } });
  const sink = (kind: string): Answers => ({ sink: { type: 'choice', choice: kind } });
  const repository = {
    rows,
    product: rows.filter(r => r.kind === 'code' || r.kind === 'config'),
    functions: [
      { qn: 'server.main', name: 'main', path: 'src/server.py', start: 10, end: 30 },
      { qn: 'routes.register', name: 'register', path: 'src/routes.py', start: 5, end: 50 },
      { qn: 'download.get', name: 'get', path: 'src/handlers/download.py', start: 8, end: 40 },
      { qn: 'share.create', name: 'create', path: 'src/handlers/share.py', start: 12, end: 60 },
      { qn: 'convert.run', name: 'run', path: 'src/jobs/convert.py', start: 120, end: 180 },
      { qn: 'store.query', name: 'query', path: 'src/db/store.py', start: 20, end: 45 },
    ],
    fileLabels: new Map<string, Answers>([
      ['src/auth/session.py', yes('access_control')],
      ['src/handlers/share.py', { ...yes('access_control'), ...yes('untrusted_input') }],
      ['src/handlers/download.py', yes('untrusted_input')],
    ]),
    functionLabels: new Map<string, Answers>([
      ['server.main', yes('entry_point', 0.6)],
      ['routes.register', yes('entry_point')],
      ['download.get', { ...yes('entry_point'), ...sink('filesystem') }],
      ['share.create', yes('entry_point')],
      ['convert.run', sink('execution')],
      ['store.query', sink('database')],
    ]),
    roles: new Map([
      ['README.md', role('architecture_docs', 0.9)],
      ['src/server.py', role('startup', 0.9)],
      ['src/routes.py', role('server_routes', 0.9)],
      ['src/config.py', role('configuration', 0.8)],
      ['src/auth/session.py', role('identity_check', 0.9)],
      ['src/db/store.py', role('data_store', 0.8)],
      ['deploy/compose.yml', role('deployment', 0.8)],
    ]),
    entryFiles: new Map([
      ['src/server.py', 1],
      ['src/routes.py', 1],
      ['src/handlers/download.py', 1],
      ['src/handlers/share.py', 1],
    ]),
  };
  // The first session's draft, after it opened the startup, routes and session files.
  const draft = JSON.stringify({
    threatModel: {
      summary: 'Sharebox stores documents and serves them to signed-in users (README.md:3).',
      trustBoundaries: [
        'Signed-in user -> session check. Crosses: the session cookie. Expected: a request acts only as the user who signed in. Depends on: nothing found. src/auth/session.py:12',
      ],
      attackerCapabilities: [
        "Anonymous internet client. Holds: any request to the listener. Lacks: a session. Enters at: the session check. Gains if a boundary fails: a user's documents.",
      ],
    },
  });
  const printed = (path: string, lines: number): string =>
    `==> ${path} (lines 1-${lines}) <==\n${Array.from({ length: lines }, (_, i) => `     ${i + 1}\tx`).join('\n')}\n`;
  const opened = (work: string): string =>
    codexSession(work, [
      printed('src/server.py', 40) +
        printed('src/routes.py', 60) +
        printed('src/auth/session.py', 80),
    ]);

  /** Runs the review with sessions that answer the draft, the first having opened three files. */
  const sessions = async (input: Partial<ReviewInput>): Promise<string[]> => {
    const work = mkdtempSync(join(tmpdir(), 'agent-prompts-'));
    const prompts: string[] = [];
    const runtime = {
      reviewAgentCommand: (agent: AgentPlan) => ({ name: agent.name, argv: ['true'] }),
      spawn: () => {
        const child = Object.assign(new EventEmitter(), {
          stdout: new EventEmitter(),
          stderr: new EventEmitter(),
          stdin: {
            end: (prompt: string) => {
              // The first session answers with the draft; a round, with a change set that changes nothing.
              writeFileSync(join(work, 'answer.txt'), prompts.length ? '{}' : draft);
              prompts.push(prompt);
              queueMicrotask(() => {
                if (prompts.length === 1) child.stdout.emit('data', `${opened(work)}\n`);
                child.emit('close', 0);
              });
            },
          },
        });
        return child as unknown as ChildProcess;
      },
      stop: async () => {},
    } as unknown as ScanRuntime;
    const agent: AgentPlan = {
      name: 'cs-run-knowledge-base-review',
      project: '/project',
      work,
      cynosKey: 'k',
      runtime,
      paths: { project: '/scan/project', review: '/scan/review' },
    };
    await reviewArchitecture({ ...repository, ...input, agent, cynos: unasked }, () => {});
    return prompts;
  };

  it("are the first session's and a round's, as the golden files hold them", async () => {
    const prompts = await sessions({});
    // The first session, then the rounds: the three role files the first session left unopened.
    // No round's session reads one of them here, so two rounds get the same list and end them.
    expect(prompts).toHaveLength(3);
    expect(prompts[2]).toBe(prompts[1] ?? '');
    expectGolden(join(FIXTURES, 'architecture-agent.first-session.golden.md'), prompts[0] ?? '');
    expectGolden(join(FIXTURES, 'architecture-agent.round.golden.md'), prompts[1] ?? '');
  });

  it("is an update's first session, for a diff scan, as the golden file holds it", async () => {
    // A change to the share handler and the configuration: the core is the changed code, and the
    // map holds only the changed files.
    const prompts = await sessions({
      update: {
        previous: normalise(JSON.parse(draft)),
        change:
          'Changed files:\n- src/handlers/share.py (modified): share.create\n- src/config.py (modified)',
        changedFiles: ['src/handlers/share.py', 'src/config.py'],
        changedFunctions: new Set(['share.create']),
      },
    });
    expect(prompts[0]).toContain('the changed code and what the starting review cites around it');
    expect(prompts[0]).not.toContain("the repository's own documentation");
    expectGolden(join(FIXTURES, 'architecture-agent.update.golden.md'), prompts[0] ?? '');
  });
});
