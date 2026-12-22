import { describe, it, expect } from 'bun:test';
import type { ChildProcess } from 'node:child_process';
import { EventEmitter } from 'node:events';
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import {
  BASE_URL,
  C_HELPER_CONTEXT,
  C_OUT,
  C_PROJECT,
  REASONING_EFFORTS,
  type SessionSwitches,
} from '../constants';
import { checkKey } from '../key-check';
import { readScanPrompt, runPrompt } from '../prompt-template';
import {
  agentCommand,
  bind,
  dockerScanCommand,
  graphContainerCommand,
  hostPath,
  type ContainerPlan,
  type DockerAgentPlan,
  type HostPaths,
} from '../runtime/docker';
import { providerOverrides, scanArguments, type ScanOptions } from '../scan-command';
import { agentExecArguments } from '../knowledge-base/architecture-agent';
import { CynosChat } from '../knowledge-base/cynos';
import {
  containerNames,
  hasUncommittedChanges,
  knowledgeBaseCache,
  knowledgePhase,
  requireCommittedCheckout,
  redact,
  requireEffort,
  requireKeys,
  scanCheckout,
  scanOptions,
} from '../pipeline';
import type { ScanEvent } from '../progress';
import type { RuntimeCommand } from '../runtime';
import { scanReachesScanning } from '../sandbox';
import { DockerRuntime as Docker } from '../runtime/docker';
import type { KnowledgeBaseStore } from '../knowledge-base/store';
import { runCommand } from '../processes';
import { resolveUpstream } from '../upstream';
import { gitCheckout, gitCommit, gitHead } from './knowledge-base-fakes';

const ASSETS = resolve(import.meta.dir, '../../assets');
/** The harness sees its output mount at /srv/out; the Docker host has it at /data/arm/out. */
const HOST_PATHS: HostPaths = [['/srv/out', '/data/arm/out']];
const GATEWAY = 'https://gateway.example/openai/v1';

const PLAN: ContainerPlan = {
  name: 'rv-test',
  image: 'cynos-scan-scanner:0.12.1',
  actionRoot: '/opt/actions/assets',
  project: '/srv/out/stage/project',
  workspace: '/srv/out/stage/out',
  apparmor: false,
  uid: 10001,
  gid: 10001,
  hostPaths: HOST_PATHS,
};
const OPTIONS: ScanOptions = {
  paths: [],
  diffBase: '',
  knowledgeBase: '',
  model: 'deepseek/deepseek-v4.1-flash',
  effort: 'xhigh',
  mode: 'standard',
  cyberAccessProgram: '',
  maxTimeHours: undefined,
  failOnSeverity: 'none',
  verbose: false,
  dryRun: false,
  mock: false,
  knowledgeBaseBuilt: true,
  helperContext: true,
  plugin: true,
  rubric: false,
  falsePositives: false,
  judge: false,
  taskRouting: false,
  baseUrl: GATEWAY,
};

/** The source of every bind mount in a docker command. */
function mountSources(args: string[]): string[] {
  return args.flatMap((arg, i) => (args[i - 1] === '-v' ? [arg.split(':')[0] ?? ''] : []));
}

describe('the preflight scan', () => {
  it('is stopped when the run is, as its own deadline would stop it', async () => {
    const controller = new AbortController();
    const stopped: string[] = [];
    const child = Object.assign(new EventEmitter(), { stderr: new EventEmitter() });
    const runtime = {
      spawn: () => {
        setTimeout(() => controller.abort('timed out after 1s'), 10);
        return child as unknown as ChildProcess;
      },
      stop: async (name: string) => {
        stopped.push(name);
        child.emit('close', 137);
      },
    };
    const command = { name: 'cs-run-preflight', argv: ['true'] } as RuntimeCommand;
    const result = await scanReachesScanning(command, runtime, controller.signal);
    expect(result.reached).toBe(false);
    expect(stopped).toEqual(['cs-run-preflight']);
  });
});

describe('mounts through the host', () => {
  it('rewrites a path under a mapped directory, and leaves any other path alone', () => {
    expect(hostPath('/srv/out/stage/project', HOST_PATHS)).toBe('/data/arm/out/stage/project');
    expect(hostPath('/srv/out', HOST_PATHS)).toBe('/data/arm/out');
    expect(hostPath('/srv/outside/x', HOST_PATHS)).toBe('/srv/outside/x');
    expect(hostPath('/srv/out/x')).toBe('/srv/out/x');
    // Either side may be the root.
    expect(hostPath('/out', [['/out', '/']])).toBe('/');
    expect(hostPath('/out/stage/project', [['/out', '/']])).toBe('/stage/project');
    expect(hostPath('/stage/project', [['/', '/host/root']])).toBe('/host/root/stage/project');
    expect(bind('/srv/out/a', '/scan/a', HOST_PATHS)).toEqual(['-v', '/data/arm/out/a:/scan/a:ro']);
    expect(bind('/srv/out/a', '/scan/a', HOST_PATHS, true)).toEqual([
      '-v',
      '/data/arm/out/a:/scan/a',
    ]);
  });

  it('mounts every source of the scan, the code graph and the review agent at its host path', () => {
    const scan = dockerScanCommand(PLAN, OPTIONS, 'scan');
    expect(scan).toContain(`/data/arm/out/stage/project:${C_PROJECT}:ro`);
    expect(scan).toContain(`/data/arm/out/stage/out/out:${C_OUT}`);
    expect(scan).toContain(`/data/arm/out/stage/out/helper-context.md:${C_HELPER_CONTEXT}:ro`);
    const graph = graphContainerCommand({ ...PLAN, home: '/srv/out/stage/out/kb/graph' });
    const agent: DockerAgentPlan = {
      ...PLAN,
      work: '/srv/out/stage/out/kb/review',
      cynosKey: 'sk-test-value',
      modelCatalog: '/srv/out/stage/out/model-catalog.json',
    };
    for (const args of [scan, graph, agentCommand(agent)]) {
      expect(mountSources(args).length).toBeGreaterThan(1);
      for (const source of mountSources(args))
        expect(source.startsWith('/data/arm/out/')).toBe(true);
    }
  });

  it('keeps the seccomp profile at its own path: the Docker CLI reads it, not the daemon', () => {
    const scan = dockerScanCommand(PLAN, OPTIONS, 'scan');
    expect(scan).toContain('seccomp=/opt/actions/assets/codex-security-seccomp.json');
  });

  it("gives the action's commands unchanged when nothing is mapped", () => {
    const { hostPaths: _, ...onHost } = PLAN;
    expect(dockerScanCommand(onHost, OPTIONS, 'scan')).toContain(
      `/srv/out/stage/project:${C_PROJECT}:ro`
    );
  });
});

describe("a benchmark's gateway", () => {
  it('reaches the scan, the review agent, the review calls and the key check', async () => {
    expect(providerOverrides(OPTIONS).join(' ')).toContain(`base_url="${GATEWAY}"`);
    expect(providerOverrides({ judge: true, taskRouting: true }).join(' ')).toContain(
      `base_url="${BASE_URL}"`
    );
    const agent: DockerAgentPlan = { ...PLAN, work: '/w', cynosKey: 'k', baseUrl: GATEWAY };
    expect(agentCommand(agent).join(' ')).toContain(`base_url="${GATEWAY}"`);
    const urls: string[] = [];
    const fetcher = async (url: string) => {
      urls.push(url);
      return new Response(JSON.stringify({ choices: [{ message: { content: '{}' } }] }));
    };
    await new CynosChat('k', fetcher, async () => {}, GATEWAY).chatJson('m', 's', 'u');
    await checkKey('k', 'm', fetcher, GATEWAY);
    expect(urls).toEqual([`${GATEWAY}/chat/completions`, `${GATEWAY}/responses`]);
  });

  it('forwards thinking and leaves out web search in the scan and the review agent by default, and turns each back on its own', () => {
    const agent: DockerAgentPlan = { ...PLAN, work: '/w', cynosKey: 'k' };
    const paths = {
      project: '/p',
      knowledgeBase: '/kb',
      scanDir: '/out',
      prompt: '/prompt.md',
      plugin: '/plugin',
      modelCatalog: '/catalog.json',
      rubric: '/rubric.md',
    };
    const header = '"x-cy-eh-forward-reasoning"="on"';
    const setting = 'web_search="disabled"';
    const scan = (session?: SessionSwitches) =>
      scanArguments({ ...OPTIONS, ...(session ? { session } : {}) }, paths).join(' ');
    const review = (session?: SessionSwitches) =>
      agentCommand({ ...agent, ...(session ? { session } : {}) }).join(' ');
    for (const command of [scan, review]) {
      // By default a session's thinking is forwarded and its web search tool is left out.
      expect(command()).toContain(header);
      expect(command()).toContain(setting);
      expect(command({ forwardReasoning: false })).not.toContain('forward-reasoning');
      expect(command({ forwardReasoning: false })).toContain(setting);
      expect(command({ webSearch: true })).not.toContain(setting);
      expect(command({ webSearch: true })).toContain(header);
    }
    // The native runtime's agent, and a resumed session, take them the same way.
    const resumed = (session?: SessionSwitches) =>
      agentExecArguments({ project: '/p', review: '/r' }, undefined, true, session).join(' ');
    expect(resumed()).toContain(header);
    expect(resumed()).toContain(setting);
    expect(resumed({ forwardReasoning: false, webSearch: true })).not.toContain(header);
    expect(resumed({ forwardReasoning: false, webSearch: true })).not.toContain(setting);
  });

  it('switches the judge and task routing off as the benchmark asks', () => {
    const joined = providerOverrides(OPTIONS).join(' ');
    expect(joined).toContain('"x-cy-eh-domain-expert-judge"="off"');
    expect(joined).toContain('"x-cy-eh-task-route"="off"');
  });
});

describe('the run prompt', () => {
  const parts = readScanPrompt(ASSETS, 'full');
  // A benchmark's addendum: one section for the lead alone, two marked for every helper.
  const addendum = [
    '## Benchmark scan: the lead only',
    '',
    'Submit every merged finding.',
    '',
    '<!-- helper-context -->',
    '',
    '## Benchmark scan: what to report',
    '',
    '- Every vulnerable operation.',
    '',
    '<!-- helper-context -->',
    '',
    '## Benchmark scan: locate every affected line',
    '',
    '- A `sink` location at each dangerous call.',
    '',
  ].join('\n');

  it('is the full-scan plan alone without an addendum', () => {
    expect(runPrompt(parts).text).not.toContain('Benchmark scan');
  });

  it('ends with the addendum, whose marked section reaches every helper', () => {
    const prompt = runPrompt(parts, addendum);
    expect(prompt.text.endsWith(`${addendum.trim()}\n`)).toBe(true);
    expect(prompt.helperContext.startsWith(parts.helper.trimEnd())).toBe(true);
    expect(prompt.helperContext).toContain('## Benchmark scan: what to report');
    expect(prompt.helperContext).toContain('## Benchmark scan: locate every affected line');
    expect(prompt.helperContext).not.toContain('the lead only');
    expect(runPrompt(parts).helperContext).not.toContain('Benchmark scan');
  });
});

describe('scanCheckout', () => {
  const io = { log: () => {}, warn: () => {}, error: () => {} };
  const config = {
    ...OPTIONS,
    kind: 'full' as const,
    diffBase: '',
    project: '/nonexistent/project',
    stage: '/nonexistent/stage',
    runtime: 'docker' as const,
    stateDir: 'upstream-default',
    interactive: false,
    publishes: true,
    assets: ASSETS,
    runName: 'rv-test',
    scannedSha: 'c'.repeat(40),
    knowledgeBase: '',
    buildImage: false,
    loadAppArmor: false,
  };

  it('refuses a scan that calls the model without the cynos key, before touching anything', async () => {
    await expect(scanCheckout(config, io)).rejects.toThrow('needs the cynos key');
  });

  it('refuses an effort nothing downstream would reject, before touching anything', async () => {
    await expect(scanCheckout({ ...config, cynosKey: 'k', effort: 'bogus' }, io)).rejects.toThrow(
      'The reasoning effort must be one of none, minimal, low, medium, high, xhigh, max, not "bogus".'
    );
    for (const effort of REASONING_EFFORTS) expect(() => requireEffort(effort)).not.toThrow();
  });

  it("builds a full scan's knowledge base with the cynos key alone", () => {
    expect(requireKeys({ ...config, cynosKey: 'k' })).toEqual({
      cynos: 'k',
      callsModel: true,
      buildsBase: true,
      all: ['k'],
    });
  });

  it('runs a full scan without a knowledge base when asked', async () => {
    const off = { ...config, cynosKey: 'k', buildKnowledgeBase: false };
    expect(requireKeys(off)).toMatchObject({ callsModel: true, buildsBase: false });
    const events: ScanEvent[] = [];
    const runtime = new Docker({ assets: ASSETS });
    const knowledge = await knowledgePhase(
      off,
      runtime.layout(off.stage, off.project, 'scan'),
      runtime,
      requireKeys(off),
      { ...io, progress: event => events.push(event) }
    );
    expect(knowledge).toEqual({ summary: undefined, diffThreatModel: undefined });
    expect(events).toEqual([
      { type: 'phase', phase: 'knowledge', status: 'skipped', detail: 'disabled' },
    ]);
    // Our workflow reads the knowledge base's index and briefs: without one, upstream runs its own.
    expect(scanOptions(off, knowledge, true).plugin).toBe(false);
    expect(scanOptions(off, { ...knowledge, summary: {} as never }, true).plugin).toBe(true);
  });

  it("builds a diff's knowledge base too, and fails the run when the build fails", async () => {
    const diff = { ...config, kind: 'diff' as const, diffBase: 'a'.repeat(40), cynosKey: 'k' };
    expect(requireKeys(diff)).toMatchObject({ callsModel: true, buildsBase: true });
    const warnings: string[] = [];
    const runtime = new Docker({ assets: ASSETS });
    // No store, so no stored review: the build would review the whole repository, and fails on a
    // stage it cannot write.
    await expect(
      knowledgePhase(
        diff,
        runtime.layout(diff.stage, diff.project, 'scan'),
        runtime,
        requireKeys(diff),
        { ...io, warn: m => warnings.push(m) }
      )
    ).rejects.toThrow('The knowledge base could not be built, so no scan was started: ');
    expect(warnings).toEqual([]);
  });

  it("prefers a diff base's snapshot only when the base is in HEAD's history", async () => {
    // main at m1, the branch's base; the branch at head; main moved on to m2, outside its history.
    const project = gitCheckout({ 'a.py': 'a = 1\n' });
    const m1 = gitHead(project);
    const head = gitCommit(project, { 'a.py': 'a = 2\n' });
    const runtime = new Docker({ assets: ASSETS });
    const preferredFor = async (diffBase: string): Promise<string[]> => {
      const preferred: string[][] = [];
      const store: KnowledgeBaseStore = {
        restore: async (_dir, _sha, wanted) => {
          preferred.push(wanted);
          return undefined;
        },
        save: async () => {},
      };
      const diff = {
        ...config,
        kind: 'diff' as const,
        project,
        scannedSha: head,
        diffBase,
        cynosKey: 'k',
      };
      // The build then fails on the stage it cannot write; only the restore is checked.
      await knowledgePhase(
        diff,
        runtime.layout(diff.stage, diff.project, 'scan'),
        runtime,
        requireKeys(diff),
        { ...io, knowledgeBaseStore: store }
      ).catch(() => {});
      return preferred.flat();
    };
    expect(await preferredFor(m1)).toEqual([m1]);
    expect(await preferredFor('f'.repeat(40))).toEqual([]);
  });

  // Snapshots are keyed by commit; a checkout with none (scannedSha '') is scanned as files.
  it('neither restores nor saves the knowledge-base cache for a checkout with no commit', async () => {
    const calls: string[] = [];
    const logged: string[] = [];
    const store: KnowledgeBaseStore = {
      restore: async () => {
        calls.push('restore');
        return undefined;
      },
      save: async () => {
        calls.push('save');
      },
    };
    const noCommit = { ...config, scannedSha: '', cynosKey: 'k' };
    const runtime = new Docker({ assets: ASSETS });
    // The build then fails on the stage it cannot write; only the store's use is checked.
    await knowledgePhase(
      noCommit,
      runtime.layout(noCommit.stage, noCommit.project, 'scan'),
      runtime,
      requireKeys(noCommit),
      { ...io, log: m => logged.push(m), knowledgeBaseStore: store }
    ).catch(() => {});
    expect(calls).toEqual([]);
    expect(logged).toContain(
      'The knowledge-base cache is not used: the checkout has no commit to key a snapshot by.'
    );
  });

  // A snapshot is a commit's knowledge base, and a dirty checkout's build reads the working tree.
  it('reads but does not save the knowledge-base cache for a checkout with uncommitted changes', () => {
    const store: KnowledgeBaseStore = { restore: async () => undefined, save: async () => {} };
    const project = gitCheckout({ 'a.py': 'a = 1\n' });
    const checkout = { ...config, project, scannedSha: gitHead(project) };
    const logged: string[] = [];
    const cache = () =>
      knowledgeBaseCache(checkout, { ...io, log: m => logged.push(m), knowledgeBaseStore: store });
    expect(cache()).toMatchObject({ store, saves: true });
    writeFileSync(join(project, 'b.py'), 'b = 1\n');
    expect(cache()).toMatchObject({ store, saves: false });
    expect(logged).toEqual([
      "The knowledge-base cache is read but not saved: the checkout has uncommitted changes, and a snapshot is a commit's.",
    ]);
  });

  // Our check stands in for upstream's before upstream runs: requireCommittedCheckout refuses
  // what it calls dirty, so it must call dirty exactly what upstream's workbench does.
  it("tells uncommitted changes as upstream's workbench does", () => {
    const scripts = join(resolveUpstream().root, '_bundled_plugin', 'scripts');
    const upstreamCallsDirty = (project: string): boolean =>
      runCommand('python3', [
        '-I',
        '-c',
        [
          'import sys; from pathlib import Path',
          'sys.path.insert(0, sys.argv[1])',
          'from workbench_target import worktree_content_digest, clean_worktree_content_digest',
          'print(worktree_content_digest(Path(sys.argv[2])) != clean_worktree_content_digest())',
        ].join('\n'),
        scripts,
        project,
      ]).stdout.trim() === 'True';
    // Each case changes the checkout and returns the directory scanned: the repository's root
    // unless it names a subdirectory, as `cynos scan ./src` does.
    const cases: [string, (project: string) => string | void, boolean][] = [
      ['clean', () => {}, false],
      [
        'an ignored file',
        project => {
          mkdirSync(join(project, 'build'));
          writeFileSync(join(project, 'build', 'out.js'), '1\n');
        },
        false,
      ],
      ['a tracked edit', project => writeFileSync(join(project, 'a.py'), 'a = 2\n'), true],
      [
        'a staged edit',
        project => {
          writeFileSync(join(project, 'a.py'), 'a = 3\n');
          runCommand('git', ['-C', project, 'add', 'a.py']);
        },
        true,
      ],
      ['a deleted file', project => rmSync(join(project, 'a.py')), true],
      [
        'an untracked file in a new directory',
        project => {
          mkdirSync(join(project, 'new'));
          writeFileSync(join(project, 'new', 'c.py'), 'c = 1\n');
        },
        true,
      ],
      [
        'an untracked file named with spaces',
        project => writeFileSync(join(project, '  '), '1\n'),
        true,
      ],
      // git status lists both of these; the working tree upstream reads is the commit's.
      [
        'a staged edit restored in the working file',
        project => {
          writeFileSync(join(project, 'a.py'), 'a = 3\n');
          runCommand('git', ['-C', project, 'add', 'a.py']);
          writeFileSync(join(project, 'a.py'), 'a = 1\n');
        },
        false,
      ],
      [
        'an edit outside the scanned directory',
        project => {
          writeFileSync(join(project, 'a.py'), 'a = 2\n');
          return join(project, 'src');
        },
        false,
      ],
      [
        'an untracked file inside the scanned directory',
        project => {
          writeFileSync(join(project, 'src', 'new.py'), 'n = 1\n');
          return join(project, 'src');
        },
        true,
      ],
    ];
    for (const [name, change, dirty] of cases) {
      const project = gitCheckout({
        'a.py': 'a = 1\n',
        'src/b.py': 'b = 1\n',
        '.gitignore': 'build/\n',
      });
      const scanned = change(project) ?? project;
      expect([name, hasUncommittedChanges(scanned)]).toEqual([name, dirty]);
      expect([name, upstreamCallsDirty(scanned)]).toEqual([name, dirty]);
    }
  });

  it("runs no hook the repository's own config names, and fails when git cannot answer", () => {
    // core.fsmonitor names a program git runs on status-like queries; this check runs on the host.
    const project = gitCheckout({ 'a.py': 'a = 1\n' });
    const marker = join(project, '..', `fsmonitor-ran-${Date.now()}`);
    const hook = join(project, '..', `fsmonitor-hook-${Date.now()}.sh`);
    writeFileSync(hook, `#!/bin/sh\ntouch '${marker}'\n`, { mode: 0o755 });
    runCommand('git', ['-C', project, 'config', 'core.fsmonitor', hook]);
    expect(hasUncommittedChanges(project)).toBe(false);
    expect(existsSync(marker)).toBe(false);
    // Not a repository: git exits 128, which is no answer, not a clean checkout.
    expect(() => hasUncommittedChanges(mkdtempSync(join(tmpdir(), 'not-git-')))).toThrow(
      'git could not tell whether'
    );
  });

  it('refuses a dirty full scan up front, unless the caller accepts a working tree', () => {
    const project = gitCheckout({ 'a.py': 'a = 1\n' });
    const checkout = { kind: 'full' as const, project, scannedSha: gitHead(project) };
    expect(() => requireCommittedCheckout(checkout)).not.toThrow();
    writeFileSync(join(project, 'b.py'), 'b = 1\n');
    expect(() => requireCommittedCheckout(checkout)).toThrow(
      'The checkout has uncommitted changes, so upstream would scan its working tree'
    );
    // The CLI takes the working tree's scan; a diff scans the committed change, dirty or not.
    expect(() => requireCommittedCheckout({ ...checkout, acceptsWorkingTree: true })).not.toThrow();
    expect(() => requireCommittedCheckout({ ...checkout, kind: 'diff' })).not.toThrow();
  });

  it('refuses a number of hypothesis packets that is not whole before anything starts', async () => {
    for (const maxHypothesisPackets of [-1, 1.5])
      await expect(
        scanCheckout({ ...config, cynosKey: 'k', maxHypothesisPackets }, io)
      ).rejects.toThrow('maxHypothesisPackets must be a whole number');
  });

  it('names every container it may start, so a stopped caller can stop them', () => {
    expect(containerNames('rv-test')).toEqual([
      'rv-test-preflight',
      'rv-test-knowledge-base',
      'rv-test-knowledge-base-review',
      'rv-test',
    ]);
  });

  it('redacts every key it holds', () => {
    expect(redact('a sk-1 b or-2 c', ['sk-1', undefined, 'or-2'])).toBe('a *** b *** c');
  });
});
