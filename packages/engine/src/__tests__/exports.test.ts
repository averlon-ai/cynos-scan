/**
 * The engine's exports are public API (AGENTS.md, Contracts): the CLI, the GitHub action and the
 * benchmarks import them, and the action pins an engine version, so a renamed or removed export
 * breaks a caller this repository's tests never run. Types are erased at run time, so the names
 * come from index.ts's source, and fixtures/engine-exports.txt holds them as a golden file: any
 * change to the interface shows in review as a diff of that list.
 */
import { describe, expect, it } from 'bun:test';
import { readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';

const INDEX = resolve(import.meta.dir, '../index.ts');
const GOLDEN = resolve(import.meta.dir, 'fixtures/engine-exports.txt');

describe("the engine's exports", () => {
  it('are the names in fixtures/engine-exports.txt', () => {
    const actual = exportedNames();
    if (process.env['UPDATE_GOLDEN'] === '1') writeFileSync(GOLDEN, `${actual.join('\n')}\n`);
    const expected = readFileSync(GOLDEN, 'utf8').split('\n').filter(Boolean);
    const added = actual.filter(name => !expected.includes(name));
    const removed = expected.filter(name => !actual.includes(name));
    expect(
      { added, removed },
      "The engine's exports changed, and they are public API. If the task asks for it, update the engine README, the callers, and the list (`UPDATE_GOLDEN=1 bun test packages/engine/src/__tests__/exports.test.ts`) in the same change; otherwise keep the export."
    ).toEqual({ added: [], removed: [] });
  });
});

/** Every name index.ts exports, values and types alike, sorted. */
function exportedNames(): string[] {
  const source = readFileSync(INDEX, 'utf8');
  const lists = [...source.matchAll(/^export (?:type )?\{([^}]*)\}/gm)].flatMap(match =>
    (match[1] ?? '').split(',')
  );
  const declarations = [
    ...source.matchAll(/^export (?:async )?(?:function|const|class|interface|type) (\w+)/gm),
  ].map(match => match[1] ?? '');
  const names = lists
    .map(
      entry =>
        entry
          .trim()
          .replace(/^type /, '')
          .split(/\s+as\s+/)
          .pop() ?? ''
    )
    .concat(declarations)
    .filter(Boolean);
  return [...new Set(names)].sort();
}
