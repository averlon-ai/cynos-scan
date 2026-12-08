/**
 * How this copy of cynos was installed, so `update` runs the matching install command.
 *
 * Each package manager keeps global packages in its own place, and an update through the wrong
 * one installs a second copy that the first keeps shadowing on PATH. The running script's real
 * path (through the bin symlink) says which one it is:
 *
 *   …/_npx/…                          npx: a cache, nothing to update in place
 *   ~/.bun/install/global/…           bun add -g
 *   …/pnpm/global/…                   pnpm add -g
 *   <npm prefix>/lib/node_modules/…   npm install -g (node_modules/ under the prefix on Windows)
 *   anything else                     a project's node_modules or a source checkout
 *
 * After an update the new copy is run from its entry. npm and bun install it where the old copy
 * was, so that is the running script. pnpm keeps each version in a folder of its own, which the
 * update replaces, and its bin runs the script in it; it links node_modules/<package> to the
 * current version, so the entry is that link's script.
 */
import { spawnSync } from 'node:child_process';
import { homedir } from 'node:os';
import { join, sep } from 'node:path';
import { PACKAGE_NAME } from '../context';
import type { Terminal } from '../terminal';

export type InstallMethod = 'npm' | 'pnpm' | 'bun' | 'npx' | 'unknown';

export interface Install {
  method: InstallMethod;
  /** The command that installs the latest version, or undefined when there is none to run. */
  command?: string[];
  /** Why there is no command, or what the user should do instead. */
  explanation?: string;
  /** The script that runs the installed copy once the command has updated it. */
  entry?: string;
}

export interface InstallProbe {
  /** The real path of the running script. */
  script: string;
  home?: string;
  /** `npm prefix -g`; looked up only when nothing else matched. */
  npmPrefix?: () => string | undefined;
  platform?: NodeJS.Platform;
}

export function npmGlobalPrefix(): string | undefined {
  const run = spawnSync('npm', ['prefix', '-g'], { encoding: 'utf8', timeout: 15_000 });
  return run.status === 0 ? run.stdout.trim() || undefined : undefined;
}

export function detectInstall(probe: InstallProbe): Install {
  const { script, home = homedir(), platform = process.platform } = probe;
  const latest = `${PACKAGE_NAME}@latest`;
  const normalized = script.split(sep).join('/');
  if (normalized.includes('/_npx/'))
    return {
      method: 'npx',
      explanation: `npx runs a cached copy. Run the newest with \`npx ${latest} …\`, or install it for good: \`npm i -g ${PACKAGE_NAME}\`.`,
    };
  if (normalized.startsWith(`${join(home, '.bun', 'install', 'global').split(sep).join('/')}/`))
    return { method: 'bun', command: ['bun', 'add', '-g', latest], entry: script };
  if (/\/pnpm\/global\//.test(normalized) || /\/\.pnpm-global\//.test(normalized))
    return {
      method: 'pnpm',
      command: ['pnpm', 'add', '-g', latest],
      entry: pnpmLinkedEntry(script),
    };
  const prefix = probe.npmPrefix?.();
  if (prefix) {
    const globalModules = (
      platform === 'win32' ? join(prefix, 'node_modules') : join(prefix, 'lib', 'node_modules')
    )
      .split(sep)
      .join('/');
    if (normalized.startsWith(`${globalModules}/`))
      return { method: 'npm', command: ['npm', 'install', '-g', latest], entry: script };
  }
  return {
    method: 'unknown',
    explanation: `This copy is not a global install (${script}): update it where it was installed, for example \`npm i ${latest}\` in that project.`,
  };
}

/**
 * The script through pnpm's link to the current version. pnpm's store of versions sits beside
 * node_modules (a global install, pnpm 10) or inside it (older pnpm):
 *
 *   global/5/.pnpm/<id>/node_modules/<package>/…           → global/5/node_modules/<package>/…
 *   root/node_modules/.pnpm/<id>/node_modules/<package>/…  → root/node_modules/<package>/…
 *
 * A script outside pnpm's store is its own entry.
 */
export function pnpmLinkedEntry(script: string): string {
  return script.replace(
    /^(.*?[\\/])(?:node_modules[\\/])?\.pnpm[\\/][^\\/]+[\\/](node_modules[\\/])/,
    '$1$2'
  );
}

/**
 * Runs the install command, for `cynos update` and the update prompt. Its output is progress, so
 * it goes to stderr with ours, and stdout keeps only the command's result. Returns whether it
 * succeeded, with the failure's exit status or signal.
 */
export function installLatest(
  command: string[],
  terminal: Terminal
): { ok: true } | { ok: false; status: string } {
  terminal.info(terminal.c.dim(`$ ${command.join(' ')}`));
  const [program, ...args] = command;
  const installed = spawnSync(program!, args, { stdio: ['inherit', 2, 'inherit'] });
  if (installed.status === 0) return { ok: true };
  return { ok: false, status: `exit ${installed.status ?? installed.signal ?? 'unknown'}` };
}
