/**
 * The `CYNOS_*` variables are public API (AGENTS.md, Contracts): a variable the code reads but
 * no doc names is a setting nobody can find, and one the docs list that the code no longer reads
 * is a setting that silently does nothing. ENVIRONMENT (settings.ts) is the list `help env` and
 * `--llms` print, so this checks the two ends of it: every `CYNOS_*` name the sources read is in
 * it (or deliberately left out), and the CLI README's table lists exactly its names.
 */
import { describe, expect, it } from 'bun:test';
import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { ENVIRONMENT } from '../settings';

const ROOT = resolve(import.meta.dir, '../../../..');

/** Variables read on purpose without being documented, each with the reason. */
const UNDOCUMENTED: Record<string, string> = {
  CYNOS_SCAN_MOCK: "upstream's mock scan for the e2e tests: its findings are synthetic",
  CYNOS_SCAN_MODEL: "the scan's workflow is tuned for the default model; another is for benchmarks",
  CYNOS_SCAN_HYPOTHESES: "an experiment's setting until hypotheses are measured more widely",
  CYNOS_SCAN_NO_JUDGE: 'for benchmarks and debugging',
  CYNOS_SCAN_NO_ROUTING: 'for benchmarks and debugging',
  CYNOS_SCAN_NO_KNOWLEDGE_BASE: 'for benchmarks and debugging',
  CYNOS_SCAN_NO_FORWARD_REASONING: 'for benchmarks and comparisons',
  CYNOS_SCAN_WEB_SEARCH: 'for benchmarks and comparisons',
};

const DOCUMENTED = new Set(ENVIRONMENT.map(([name]) => name));

describe('the CYNOS_* variables', () => {
  it('the sources read are documented in ENVIRONMENT, or listed in UNDOCUMENTED', () => {
    const undocumented = variablesRead()
      .filter(([name]) => !DOCUMENTED.has(name) && !(name in UNDOCUMENTED))
      .map(([name, file]) => `${name} is read in ${file} but documented nowhere`);
    expect(
      undocumented,
      `${undocumented.join('\n')}\nAdd it to ENVIRONMENT (packages/cli/src/settings.ts) and the table in packages/cli/README.md, or, if it is undocumented on purpose, to UNDOCUMENTED here with the reason.`
    ).toEqual([]);
  });

  it("are listed in the CLI README's table exactly as in ENVIRONMENT", () => {
    const table = readmeVariables();
    const missing = [...DOCUMENTED].filter(name => !table.has(name));
    const extra = [...table].filter(name => !DOCUMENTED.has(name));
    expect(
      { missing, extra },
      'packages/cli/README.md\'s "Environment variables" table and ENVIRONMENT (settings.ts) must list the same variables: add the missing ones to the table, and remove the extra ones or add them to ENVIRONMENT.'
    ).toEqual({ missing: [], extra: [] });
  });
});

/** Each `CYNOS_*` name the packages' sources (not their tests) name as a string, with its file. */
function variablesRead(): [name: string, file: string][] {
  const sources = new Bun.Glob('packages/*/src/**/*.ts');
  return [...sources.scanSync(ROOT)]
    .filter(file => !file.includes('/__tests__/'))
    .flatMap(file =>
      [...readFileSync(join(ROOT, file), 'utf8').matchAll(/['"`](CYNOS_[A-Z0-9_]+)['"`]/g)].map(
        (match): [string, string] => [match[1] ?? '', file]
      )
    );
}

/** The names in the first column of the CLI README's "Environment variables" table. */
function readmeVariables(): Set<string> {
  const readme = readFileSync(join(ROOT, 'packages/cli/README.md'), 'utf8');
  const section = readme.split('## Environment variables')[1]?.split('\n## ')[0] ?? '';
  const firstCells = section.match(/^\| [^|]+/gm) ?? [];
  return new Set(
    firstCells.flatMap(cell => [...cell.matchAll(/`([A-Z_]+)`/g)].map(m => m[1] ?? ''))
  );
}
