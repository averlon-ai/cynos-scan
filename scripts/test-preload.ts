/**
 * Gives every test run its own upstream state, so no test can touch the developer's own.
 *
 * upstream keeps its history and Codex home under CODEX_SECURITY_STATE_DIR, else under
 * $CODEX_HOME, else under ~/.codex (resolveStateDir). A test that starts upstream, or resolves
 * the state dir from process.env, and forgets to set its own would read and write the
 * developer's scan history, and no check can tell which tests start upstream. So before any test
 * loads (bunfig.toml's [test] preload), both point into a fresh directory, removed after the last
 * test. A test that sets its own still does.
 *
 * The directory is under the home directory, not the OS temp dir: Codex's sandbox fails under
 * /tmp on macOS (openai/codex#32395).
 */
import { afterAll } from 'bun:test';
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';

const base = join(homedir(), '.cache', 'cynos-scan-test');
mkdirSync(base, { recursive: true });
const run = mkdtempSync(join(base, 'run-'));

process.env['CODEX_SECURITY_STATE_DIR'] = join(run, 'state');
process.env['CODEX_HOME'] = join(run, 'codex-home');
// In a preload, afterAll runs once, after every test file.
afterAll(() => rmSync(run, { recursive: true, force: true }));
