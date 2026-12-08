import { describe, expect, test } from 'bun:test';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { mockEngine } from './engine-mock';

mockEngine();
const { detectInstall, pnpmLinkedEntry } = await import('../update/install-method');
const {
  newerVersion,
  noticeAllowed,
  pendingUpdate,
  readUpdateCache,
  skipVersion,
  updateCachePath,
  updateNotice,
} = await import('../update/notice');
const { exitCodeOf, offerUpdate, runWithNewCopy } = await import('../update/prompt');

const HOME = '/Users/dev';
const SCRIPT = 'node_modules/@averlon-ai/cynos/dist/cynos.mjs';

describe('detectInstall', () => {
  test('npm global: under <prefix>/lib/node_modules', () => {
    const install = detectInstall({
      script: `/usr/local/lib/${SCRIPT}`,
      home: HOME,
      npmPrefix: () => '/usr/local',
      platform: 'darwin',
    });
    expect(install).toEqual({
      method: 'npm',
      command: ['npm', 'install', '-g', '@averlon-ai/cynos@latest'],
      entry: `/usr/local/lib/${SCRIPT}`,
    });
  });

  test('npm global under nvm', () => {
    const prefix = `${HOME}/.nvm/versions/node/v24.5.0`;
    expect(
      detectInstall({ script: `${prefix}/lib/${SCRIPT}`, home: HOME, npmPrefix: () => prefix })
        .method
    ).toBe('npm');
  });

  test('pnpm global', () => {
    const install = detectInstall({
      script: `${HOME}/Library/pnpm/global/5/.pnpm/x/${SCRIPT}`,
      home: HOME,
      npmPrefix: () => '/usr/local',
    });
    expect(install.method).toBe('pnpm');
    expect(install.command).toEqual(['pnpm', 'add', '-g', '@averlon-ai/cynos@latest']);
  });

  test("pnpm global: the new copy runs through pnpm's link, not the old version's folder", () => {
    // pnpm 10's global layout: the store beside node_modules, its bin running the store's script.
    const global = `${HOME}/Library/pnpm/global/5`;
    const install = detectInstall({
      script: `${global}/.pnpm/@averlon-security+cynos@0.1.0_graphql@17.1.0/${SCRIPT}`,
      home: HOME,
    });
    expect(install.method).toBe('pnpm');
    expect(install.entry).toBe(`${global}/${SCRIPT}`);
    // Older pnpm: the store inside node_modules.
    expect(
      pnpmLinkedEntry(`/root/node_modules/.pnpm/@averlon-security+cynos@0.1.0/${SCRIPT}`)
    ).toBe(`/root/${SCRIPT}`);
    expect(pnpmLinkedEntry(`/work/${SCRIPT}`)).toBe(`/work/${SCRIPT}`);
  });

  test('bun global', () => {
    const install = detectInstall({ script: `${HOME}/.bun/install/global/${SCRIPT}`, home: HOME });
    expect(install.method).toBe('bun');
    expect(install.command).toEqual(['bun', 'add', '-g', '@averlon-ai/cynos@latest']);
  });

  test('npx: no command, an explanation', () => {
    const install = detectInstall({
      script: `${HOME}/.npm/_npx/1a2b3c/${SCRIPT}`,
      home: HOME,
      npmPrefix: () => '/usr/local',
    });
    expect(install.method).toBe('npx');
    expect(install.command).toBeUndefined();
    expect(install.explanation).toContain('npx @averlon-ai/cynos@latest');
  });

  test("a project's node_modules or a checkout is unknown", () => {
    const install = detectInstall({
      script: `/work/app/${SCRIPT}`,
      home: HOME,
      npmPrefix: () => '/usr/local',
    });
    expect(install.method).toBe('unknown');
    expect(install.explanation).toContain('not a global install');
  });
});

describe('the pending update', () => {
  const tty = { stdoutIsTTY: true, stderrIsTTY: true };

  test('is off in CI, without a terminal, and when turned off', () => {
    expect(noticeAllowed({ env: {}, ...tty })).toBe(true);
    expect(noticeAllowed({ env: { CI: 'true' }, ...tty })).toBe(false);
    expect(noticeAllowed({ env: { NO_UPDATE_NOTIFIER: '1' }, ...tty })).toBe(false);
    expect(noticeAllowed({ env: { CYNOS_NO_UPDATE_NOTICE: '1' }, ...tty })).toBe(false);
    expect(noticeAllowed({ env: {}, stdoutIsTTY: false, stderrIsTTY: true })).toBe(false);
    expect(noticeAllowed({ env: {}, stdoutIsTTY: true, stderrIsTTY: false })).toBe(false);
  });

  test('starts one background check a day, and records it at once', () => {
    const cacheDir = mkdtempSync(join(tmpdir(), 'cynos-scan-update-'));
    const started: string[] = [];
    const startCheck = (dir: string): void => void started.push(dir);
    const now = 1_000_000_000_000;
    pendingUpdate(cacheDir, { now, current: '0.1.0', startCheck });
    pendingUpdate(cacheDir, { now: now + 60_000, current: '0.1.0', startCheck });
    expect(started).toHaveLength(1);
    expect(readUpdateCache(cacheDir).checkedAt).toBe(now);
    pendingUpdate(cacheDir, { now: now + 25 * 3600_000, current: '0.1.0', startCheck });
    expect(started).toHaveLength(2);
  });

  test('announces a newer version from an earlier check, at most once a day', () => {
    const cacheDir = mkdtempSync(join(tmpdir(), 'cynos-scan-update-'));
    const now = 1_000_000_000_000;
    writeFileSync(updateCachePath(cacheDir), JSON.stringify({ checkedAt: now, latest: '0.2.0' }));
    const options = { now: now + 1000, current: '0.1.0', startCheck: () => {} };
    const update = pendingUpdate(cacheDir, options);
    expect(update).toEqual({ current: '0.1.0', latest: '0.2.0' });
    expect(updateNotice(update!)).toBe('Update available 0.1.0 → 0.2.0 · run `cynos update`');
    expect(pendingUpdate(cacheDir, { ...options, now: now + 2000 })).toBeUndefined();
    expect(pendingUpdate(cacheDir, { ...options, now: now + 25 * 3600_000 })?.latest).toBe('0.2.0');
  });

  test('says nothing when this is the latest', () => {
    const cacheDir = mkdtempSync(join(tmpdir(), 'cynos-scan-update-'));
    writeFileSync(
      updateCachePath(cacheDir),
      JSON.stringify({ checkedAt: Date.now(), latest: '0.1.0' })
    );
    expect(pendingUpdate(cacheDir, { current: '0.1.0', startCheck: () => {} })).toBeUndefined();
  });

  test('a skipped version is not announced again; the next one is', () => {
    const cacheDir = mkdtempSync(join(tmpdir(), 'cynos-scan-update-'));
    const now = 1_000_000_000_000;
    writeFileSync(updateCachePath(cacheDir), JSON.stringify({ checkedAt: now, latest: '0.2.0' }));
    skipVersion(cacheDir, '0.2.0');
    const options = { now: now + 1000, current: '0.1.0', startCheck: () => {} };
    expect(pendingUpdate(cacheDir, options)).toBeUndefined();
    writeFileSync(
      updateCachePath(cacheDir),
      JSON.stringify({ ...readUpdateCache(cacheDir), latest: '0.3.0' })
    );
    expect(pendingUpdate(cacheDir, options)?.latest).toBe('0.3.0');
  });

  test("each package has its own cache: one build's latest is not another's", () => {
    // The GitHub Packages and npmjs builds are installed side by side and share the cache dir.
    const cacheDir = mkdtempSync(join(tmpdir(), 'cynos-scan-update-'));
    expect(updateCachePath(cacheDir, '@averlon-ai/cynos')).toBe(
      join(cacheDir, 'update-check.averlon-ai.cynos.json')
    );
    writeFileSync(
      updateCachePath(cacheDir, '@averlon-ai/cynos-other-build'),
      JSON.stringify({ checkedAt: Date.now(), latest: '0.0.1' })
    );
    expect(readUpdateCache(cacheDir)).toEqual({});
  });

  test('compares versions', () => {
    expect(newerVersion('0.2.0', '0.1.9')).toBe(true);
    expect(newerVersion('0.10.0', '0.9.0')).toBe(true);
    expect(newerVersion('1.0.0', '1.0.0')).toBe(false);
    expect(newerVersion('1.0.0', '1.0.0-rc.1')).toBe(true);
    expect(newerVersion('1.0.0-rc.1', '1.0.0')).toBe(false);
  });
});

describe('the update prompt', () => {
  test('is not offered for output a program reads', async () => {
    const { outputForPrograms } = await import('../cli');
    expect(outputForPrograms({})).toBe(false);
    expect(outputForPrograms({ format: 'pretty' })).toBe(false);
    expect(outputForPrograms({ json: true })).toBe(true);
    expect(outputForPrograms({ format: 'json' })).toBe(true);
    expect(outputForPrograms({ format: 'jsonl' })).toBe(true);
    expect(outputForPrograms({ format: 'sarif' })).toBe(true);
  });

  test('is not asked when the install method has no command (npx, a project)', async () => {
    const { createContext } = await import('../context');
    const ctx = createContext({ NO_COLOR: '1' });
    const offer = await offerUpdate(ctx, { current: '0.1.0', latest: '0.2.0' }, ['scans'], {
      method: 'npx',
      explanation: 'npx runs a cached copy.',
    });
    expect(offer).toEqual({ asked: false });
  });

  test('a SIGTERM is not passed on to the new copy, which gets its own from the group', async () => {
    // A scan exits at once on a second signal, so a forwarded copy would cut its stop short.
    const dir = mkdtempSync(join(tmpdir(), 'cynos-scan-update-'));
    const entry = join(dir, 'new-copy.mjs');
    const counted = join(dir, 'sigterms');
    writeFileSync(
      entry,
      `import { writeFileSync } from 'node:fs';
let sigterms = 0;
process.on('SIGTERM', () => sigterms++);
setTimeout(() => { writeFileSync(process.argv[2], String(sigterms)); process.exit(3); }, 1000);
`
    );
    const run = runWithNewCopy({ env: {}, envKeys: {} }, entry, [counted]);
    setTimeout(() => process.kill(process.pid, 'SIGTERM'), 300);
    expect(await run).toBe(3);
    expect(readFileSync(counted, 'utf8')).toBe('0');
  });

  test("the new copy's exit code is this run's, a signal's as the shell gives it", () => {
    expect(exitCodeOf(0, null)).toBe(0);
    expect(exitCodeOf(2, null)).toBe(2);
    expect(exitCodeOf(null, 'SIGINT')).toBe(130);
    expect(exitCodeOf(null, 'SIGTERM')).toBe(143);
  });
});
