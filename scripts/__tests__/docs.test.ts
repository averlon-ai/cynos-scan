/**
 * The repository's docs name its files, and nothing fails when a file they name moves: the doc
 * just goes on sending its reader (an agent, more often than not) to a path that is gone. So each
 * file a doc names is checked here, in the two forms the docs name them in:
 *
 *   link   [the engine README](packages/engine/README.md#files): the file, and the heading the
 *          anchor names
 *   name   `packages/engine/src/upstream-bump.ts`, `.github/workflows/*.yml`, `runtime/docker.ts`:
 *          a path from the repository root, or the end of a file's path as the paragraph around
 *          it locates it (`scripts/*.js` under assets/scan-prompt/); a glob matches some file
 *
 * A name is checked when it starts at one of this repository's top-level entries or ends in one
 * of its code's extensions. The docs also name files that live elsewhere: upstream's, and those
 * of the repositories a user or the action keeps; each is listed in ELSEWHERE. A file a build or
 * a run creates (`dist/bench.js`) is git-ignored, and counts as present.
 */
import { describe, it, expect } from 'bun:test';
import { spawnSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';

const ROOT = resolve(import.meta.dir, '../..');

/** The repository's files: tracked, and new ones not yet added (so a change checks its own). */
const FILES = git('ls-files', '--cached', '--others', '--exclude-standard')
  .split('\n')
  .filter(Boolean);
const TOP_LEVEL = new Set(FILES.map(file => file.split('/')[0] ?? ''));

/** The docs checked: every Markdown file an agent or a contributor is pointed to. */
const DOCS = [
  'AGENTS.md',
  'CLAUDE.md',
  'CONTRIBUTING.md',
  'README.md',
  'packages/cli/README.md',
  'packages/engine/README.md',
  ...FILES.filter(file => file.startsWith('docs/') && file.endsWith('.md')),
];

/** The extensions a file name is checked for: this repository's code and scripts. */
const CHECKED_NAME = /\.(ts|mjs|js|sh|yml)$/;

/** Files the docs name that are not in this repository. */
const ELSEWHERE = new Set([
  // upstream's, by their paths in its repository or its package
  'github-action/src/results.ts',
  'dist/api.js',
  'dist/knowledge-base.js',
  'dist/scan-dashboard.js',
  'worker-progress.js',
  // the workflow a user adds to their own repository (README, "GitHub Actions")
  '.github/workflows/cynos-scan.yml',
]);

/** AGENTS.md is the map, the detail is in docs/: past this, move a section there and link it. */
const AGENTS_MAX_LINES = 190;

interface Reference {
  doc: string;
  line: number;
  text: string;
}

describe('the files the docs name', () => {
  it('exist, for every relative link and its anchor', () => {
    const missing = DOCS.flatMap(links).flatMap(link => {
      const problem = linkProblem(link);
      return problem ? [`${where(link)} links to ${link.text}, ${problem}`] : [];
    });
    expect(
      missing,
      remedy(missing, 'point the link at the new path or heading, or drop it')
    ).toEqual([]);
  });

  it('exist, for every path and file name of ours', () => {
    const missing = DOCS.flatMap(codeSpans)
      .filter(span => isRepositoryPath(span.text) || CHECKED_NAME.test(span.text))
      .filter(span => !ELSEWHERE.has(span.text) && !nameExists(span.text))
      .map(span => `${where(span)} names \`${span.text}\`, which no file in this repository is`);
    expect(
      missing,
      remedy(
        missing,
        "change it to the file's new path, or drop it; if the file lives in another repository, add it to ELSEWHERE"
      )
    ).toEqual([]);
  });
});

describe('AGENTS.md', () => {
  it('stays a map', () => {
    const lines = read('AGENTS.md').trimEnd().split('\n').length;
    expect(
      lines,
      `AGENTS.md has ${lines} lines, more than ${AGENTS_MAX_LINES}: move the detail of a section into docs/ and link it from AGENTS.md`
    ).toBeLessThanOrEqual(AGENTS_MAX_LINES);
  });

  it('is the one file of agent guidance: CLAUDE.md only points to it', () => {
    const claude = read('CLAUDE.md');
    expect(claude, 'CLAUDE.md must include AGENTS.md (`@AGENTS.md`)').toContain('\n@AGENTS.md\n');
    expect(
      claude.match(/^##/gm) ?? [],
      'CLAUDE.md has sections of its own: put guidance in AGENTS.md, which every agent reads'
    ).toEqual([]);
  });
});

/** Every relative link in a doc: [text](target), not a URL and not an anchor in the same doc. */
function links(doc: string): Reference[] {
  return referencesIn(doc, /\]\(([^)\s]+)\)/g).filter(
    link => !/^[a-z]+:/.test(link.text) && !link.text.startsWith('#')
  );
}

/** Why a link does not resolve: its file is missing, or its anchor names no heading there. */
function linkProblem(link: Reference): string | undefined {
  const [target = '', anchor] = link.text.split('#');
  const path = join(dirname(join(ROOT, link.doc)), target);
  if (!existsSync(path)) return 'which does not exist';
  if (anchor && path.endsWith('.md') && !headingAnchors(path).has(anchor))
    return `whose #${anchor} names no heading in ${relative(ROOT, path)}`;
  return undefined;
}

/** The anchors GitHub gives a Markdown file's headings. */
function headingAnchors(path: string): Set<string> {
  const headings = readFileSync(path, 'utf8').match(/^#{1,6} .+$/gm) ?? [];
  return new Set(
    headings.map(heading =>
      heading
        .replace(/^#+ /, '')
        .toLowerCase()
        .replace(/[^\p{L}\p{N} _-]/gu, '')
        .replace(/ /g, '-')
    )
  );
}

/**
 * Every inline code span in a doc that could be a path: one word, no placeholder (`<kind>`,
 * `...`) and no variable (`$CODEX_SECURITY_PLUGIN_ROOT`). Fenced blocks are commands, not names.
 */
function codeSpans(doc: string): Reference[] {
  // A span that is a link's label ([`examples/cynos-scan.yml`](https://…)) is the link's to check.
  return referencesIn(doc, /(?<!\[)`([^`\s]+)`(?!\]\()/g).filter(
    span => !/[<>$]|\.\.\./.test(span.text)
  );
}

/** A name that starts at one of this repository's top-level files or directories. */
function isRepositoryPath(name: string): boolean {
  return TOP_LEVEL.has(name.split('/')[0] ?? '');
}

/**
 * Whether a name is a file or directory from the root, or the end of some file's path; either
 * may be a glob. Otherwise it may be what a build or a run creates, which git ignores.
 */
function nameExists(name: string): boolean {
  const path = name.replace(/\/$/, '');
  if (existsSync(join(ROOT, path))) return true;
  const pathEnd = new Bun.Glob(`{,**/}${path}{,/**}`);
  return FILES.some(file => pathEnd.match(file)) || isIgnored(name);
}

/** Each match of `pattern`'s first group in a doc, with its line, outside fenced code blocks. */
function referencesIn(doc: string, pattern: RegExp): Reference[] {
  let fenced = false;
  return read(doc)
    .split('\n')
    .flatMap((text, index) => {
      if (text.trimStart().startsWith('```')) fenced = !fenced;
      if (fenced) return [];
      return [...text.matchAll(pattern)].map(match => ({
        doc,
        line: index + 1,
        text: match[1] ?? '',
      }));
    });
}

function isIgnored(path: string): boolean {
  return spawnSync('git', ['check-ignore', '-q', '--no-index', path], { cwd: ROOT }).status === 0;
}

function git(...args: string[]): string {
  const run = spawnSync('git', args, { cwd: ROOT, encoding: 'utf8' });
  if (run.status !== 0) throw new Error(`git ${args.join(' ')}: ${run.stderr}`);
  return run.stdout;
}

function read(doc: string): string {
  return readFileSync(join(ROOT, doc), 'utf8');
}

function where(reference: Reference): string {
  return `${reference.doc}:${reference.line}`;
}

/** The failure message: every stale reference, and what to do about each. */
function remedy(problems: string[], fix: string): string {
  return `${problems.join('\n')}\nFor each: ${fix}.`;
}
