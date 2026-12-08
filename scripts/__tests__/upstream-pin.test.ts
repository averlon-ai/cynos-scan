/**
 * The upstream pin moves in one place (UPSTREAM_PIN, through upstream-bump.ts), and the tests
 * follow it. A test that writes the pinned version out passes until the next bump, then fails for
 * a reason that has nothing to do with the bump, or keeps passing against the old version.
 *
 * Two forms move with the pin: UPSTREAM_PIN.version itself, and the prefixed forms the bump
 * rewrites in fixtures and messages (`cynos-scan-scanner:<version>`, `npm-v<version>`: its
 * rewritePins). So a test line may hold the version only in one of those forms: it is checked
 * after rewritePins has moved it to another version, and a version still there is a bare one.
 */
import { describe, expect, it } from 'bun:test';
import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { UPSTREAM_PIN } from '../../packages/engine/src/upstream';
import { rewritePins, type Pin } from '../../packages/engine/src/upstream-bump';

const ROOT = resolve(import.meta.dir, '../..');

const PINNED: Pin = { ...UPSTREAM_PIN, tarballSha256: '' };
/** A version no test names, for rewritePins to move the pinned one to. */
const ELSEWHERE: Pin = { version: '999.0.0', codexVersion: '999.0.0', tarballSha256: '' };

describe('the tests', () => {
  it('name the pinned upstream and Codex versions only in forms a bump rewrites', () => {
    const bare = testFiles().flatMap(file =>
      readFileSync(join(ROOT, file), 'utf8')
        .split('\n')
        .flatMap((line, index) => {
          const afterBump = rewritePins(line, PINNED, ELSEWHERE);
          return [UPSTREAM_PIN.version, UPSTREAM_PIN.codexVersion]
            .filter(version => versionPattern(version).test(afterBump))
            .map(version => `${file}:${index + 1} writes out ${version}`);
        })
    );
    expect(
      bare,
      `${bare.join('\n')}\nName the version as UPSTREAM_PIN.version (or .codexVersion), or in a form upstream-bump.ts's rewritePins moves (\`cynos-scan-scanner:\${version}\`), so a bump updates it.`
    ).toEqual([]);
  });
});

/** Every test source: the tests and their helpers, not their fixtures (upstream's own output). */
function testFiles(): string[] {
  // Two globs: Bun's scan does not expand a brace whose alternatives hold a slash.
  const files = ['packages/*/src/__tests__/*.ts', 'scripts/__tests__/*.ts'].flatMap(pattern => [
    ...new Bun.Glob(pattern).scanSync(ROOT),
  ]);
  if (files.length === 0) throw new Error(`no test files found under ${ROOT}`);
  return files;
}

/** A version on its own, not inside a longer one (1.2.3 is not in 1.2.30 or 11.2.3). */
function versionPattern(version: string): RegExp {
  return new RegExp(`(?<![\\d.])${version.replaceAll('.', '\\.')}(?![\\d.]*\\d)`);
}
