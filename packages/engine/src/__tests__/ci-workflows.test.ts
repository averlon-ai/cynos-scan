import { describe, it, expect } from 'bun:test';
import { evidenceCandidates, type ReviewInput } from '../knowledge-base/architecture';
import { roleFilesToRead, type AgentInput } from '../knowledge-base/architecture-agent';
import { classify, type FileRow } from '../knowledge-base/inventory';
import { productRows } from '../knowledge-base/briefing';
import type { Answers } from '../knowledge-base/jev';
import { labelledFiles } from '../knowledge-base/labels';
import { FILE_SWEEP_QUESTIONS, withRoleFiles } from '../knowledge-base/plan';
import { CI_WORKFLOW_ROLE, inArchitecture, NON_PRODUCT, rolesOf } from '../knowledge-base/roles';

const yes = (p: number): Answers[string] => ({ type: 'noul', noul: p });
const runsIn = (where: string): Answers => ({
  runs_in: { type: 'choice', choice: where, probabilities: { [where]: 0.9 } },
});
const numbered = (n: number) => Array.from({ length: n }, (_, i) => `line ${i + 1}`).join('\n');
const row = (path: string, text: string, kind = 'config'): FileRow => ({
  path,
  lines: text.split('\n').length,
  kind,
  reason: '',
  text,
});

describe('the CI workflow role', () => {
  it('is asked of every file, naming the CI systems the decision model judges by', () => {
    const question = FILE_SWEEP_QUESTIONS[CI_WORKFLOW_ROLE];
    expect(question?.type).toBe('noul');
    for (const system of ['GitHub', 'GitLab', 'Jenkinsfile', 'Azure Pipelines', 'Buildkite'])
      expect(question?.instructions).toContain(system);
  });

  it('takes a workflow into the review though it runs at build time; other build code stays out', () => {
    const workflow: Answers = {
      ci_workflow: yes(0.9),
      outbound_client: yes(0.9),
      ...runsIn('build'),
    };
    expect(rolesOf(workflow)).toEqual([CI_WORKFLOW_ROLE, 'outbound_client']);
    expect(inArchitecture(workflow)).toBe(true);
    expect(inArchitecture({ build_release: yes(0.9), ...runsIn('build') })).toBe(false);
    // A weak yes does not count: the role counts from 0.6.
    expect(inArchitecture({ ci_workflow: yes(0.5), ...runsIn('build') })).toBe(false);
  });

  it('leaves CI directories in the product: their workflows are a boundary', () => {
    for (const path of ['.github/workflows/build.yml', '.circleci/config.yml', '.ci/Jenkinsfile'])
      expect(NON_PRODUCT.test(path)).toBe(false);
    expect(NON_PRODUCT.test('docs/ci.md')).toBe(true);
    expect(NON_PRODUCT.test('.devcontainer/devcontainer.json')).toBe(true);
  });
});

/**
 * The architecture review's inputs for a repository with a server route and three GitHub workflows,
 * each answered `runs:build` with the incidental roles the sweep gave a real repository's
 * workflows besides the CI workflow role: one with no other role.
 */
function reviewInputs(): { review: ReviewInput; agent: AgentInput } {
  const rows = [
    row('src/routes.go', numbered(20), 'code'),
    row('.github/workflows/build.yml', numbered(30)),
    row('.github/workflows/base-image.yaml', numbered(30)),
    row('.github/workflows/cleanup.yaml', numbered(30)),
    row('.github/CODEOWNERS', '* @team', 'docs'),
    row('Makefile', numbered(10), 'code'),
  ];
  const ci = (other: Answers): Answers => ({ ci_workflow: yes(0.9), ...other, ...runsIn('build') });
  const roles = new Map<string, Answers>([
    ['src/routes.go', { server_routes: yes(0.9), ...runsIn('server') }],
    ['.github/workflows/build.yml', ci({ permission_policy: yes(0.9), build_release: yes(0.9) })],
    ['.github/workflows/base-image.yaml', ci({ messaging: yes(0.9) })],
    ['.github/workflows/cleanup.yaml', ci({})],
    ['.github/CODEOWNERS', runsIn('build')],
    ['Makefile', { build_release: yes(0.9), ...runsIn('build') }],
  ]);
  const review: ReviewInput = {
    rows,
    product: rows.filter(r => r.kind === 'code' || r.kind === 'config'),
    functions: [],
    fileLabels: new Map(),
    functionLabels: new Map(),
    roles,
    entryFiles: new Map(),
    cynos: { chatJson: () => Promise.reject(new Error('not asked')) },
  };
  const agent = {
    ...review,
    corePrinted: new Map(),
    maintained: '',
    seconds: 60,
  } as unknown as AgentInput;
  return { review, agent };
}

describe('CI workflows in the architecture review', () => {
  it('are evidence under their own role, whole, though they run only at build time', () => {
    const { component } = evidenceCandidates(reviewInputs().review);
    expect(component.map(e => [e.path, e.why, e.start])).toEqual([
      ['src/routes.go', 'server_routes', undefined],
      ['.github/workflows/build.yml', 'ci_workflow', undefined],
      ['.github/workflows/base-image.yaml', 'ci_workflow', undefined],
      ['.github/workflows/cleanup.yaml', 'ci_workflow', undefined],
    ]);
  });

  it('keep every line of a long workflow, in pieces a pack part can hold', () => {
    const { review } = reviewInputs();
    const long = row('.github/workflows/build.yml', numbered(5000));
    const rows = review.rows.map(r => (r.path === long.path ? long : r));
    const pieces = evidenceCandidates({ ...review, rows }).component.filter(
      e => e.path === long.path
    );
    expect(pieces.length).toBeGreaterThan(1);
    // Consecutive, from the first line to the last, each no larger than a document's opening.
    expect(pieces[0]?.start).toBe(1);
    expect(pieces.at(-1)?.end).toBe(5000);
    for (const [i, p] of pieces.entries()) {
      if (i) expect(p.start).toBe((pieces[i - 1]?.end ?? 0) + 1);
      expect(p.tokens).toBeLessThanOrEqual(8_000);
    }
  });

  it('are labelled files, and the rounds list every one of them under their role', () => {
    const { agent } = reviewInputs();
    expect(labelledFiles(agent)).toContain('.github/workflows/cleanup.yaml');
    expect(labelledFiles(agent)).not.toContain('.github/CODEOWNERS');
    expect(roleFilesToRead(agent).map(f => [f.role, f.path])).toEqual([
      ['server_routes', 'src/routes.go'],
      ['ci_workflow', '.github/workflows/base-image.yaml'],
      ['ci_workflow', '.github/workflows/build.yml'],
      ['ci_workflow', '.github/workflows/cleanup.yaml'],
    ]);
  });
});

/** A row classified as the inventory classifies it. */
const inventoried = (path: string, text: string): FileRow => {
  const [kind, reason] = classify(path, text);
  return { path, lines: text.split('\n').length, kind, reason, text };
};

describe('a long data file the sweep gives a role', () => {
  // A 1,200-line workflow is a dump by length; the sweep says what it is.
  const sweep = new Map<string, Answers>([
    ['.github/workflows/release.yml', { ci_workflow: yes(0.99), ...runsIn('build') }],
    ['helm/values.yaml', { deployment: yes(0.9) }],
    ['locales/en.json', {}],
    ['data/prices.csv', { configuration: yes(0.9) }],
    ['docs/guide.yaml', { architecture_docs: yes(0.9) }],
    ['tools/lint-rules.yaml', { configuration: yes(0.9), ...runsIn('build') }],
  ]);
  const rows = (): FileRow[] => [
    ...[...sweep.keys()].map(path => inventoried(path, numbered(1200))),
    inventoried('src/server.go', numbered(20)),
  ];
  const asked: string[] = [];
  const client = {
    decide: (state: unknown): Promise<Answers> => {
      const { path } = state as { path: string };
      asked.push(path);
      return Promise.resolve(sweep.get(path) ?? {});
    },
  };

  it('is a product file of the kind its name makes it; a dump, a CSV or a build tool stays data', async () => {
    expect(rows().filter(r => r.kind === 'data')).toHaveLength(sweep.size);
    asked.length = 0;
    const kinds = Object.fromEntries(
      (await withRoleFiles(client, rows(), () => {})).map(r => [r.path, r.kind])
    );
    expect(kinds).toEqual({
      '.github/workflows/release.yml': 'config',
      'helm/values.yaml': 'config',
      'locales/en.json': 'data',
      'data/prices.csv': 'data',
      'docs/guide.yaml': 'data',
      'tools/lint-rules.yaml': 'data',
      'src/server.go': 'code',
    });
    // Only the data files are swept here; the full sweep asks the rest.
    expect(asked.sort()).toEqual([...sweep.keys()].sort());
  });

  it('reaches the packets and the review rounds', async () => {
    const promoted = await withRoleFiles(client, rows(), () => {});
    const workflow = '.github/workflows/release.yml';
    expect(productRows(promoted).map(r => r.path)).toContain(workflow);
    const { agent } = reviewInputs();
    const input = { ...agent, rows: promoted, roles: sweep } as AgentInput;
    expect(labelledFiles(input)).toContain(workflow);
    expect(roleFilesToRead(input).map(f => [f.role, f.path])).toContainEqual([
      'ci_workflow',
      workflow,
    ]);
    // Classified alone, the same file is a dump that neither reaches.
    const before = { ...input, rows: rows() } as AgentInput;
    expect(labelledFiles(before)).not.toContain(workflow);
  });
});
