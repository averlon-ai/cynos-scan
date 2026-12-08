/**
 * The update prompt: as Codex does, cynos asks before the command when a newer version is known.
 *
 *   Update available 0.3.0 → 0.3.2
 *   ◆ Update cynos before running `cynos scan`?
 *   │ ● Update now (npm install -g @averlon-ai/cynos@latest)
 *   │ ○ Skip
 *   │ ○ Skip until the next version
 *
 * The update replaces the files this run was loaded from, the bundle's assets included, so the
 * command cannot go on in this process once it is installed. The new copy runs the same command
 * line instead, from the install's entry (install-method.ts), and its exit code is this run's. A
 * failed install leaves this copy as it was: the command then runs here, after a warning.
 *
 * The prompt and the install's output go to stderr: stdout keeps only the command's result, as
 * `--format json` needs.
 *
 * The prompt is offered only where someone can answer it (terminal.canPrompt, not --quiet), for
 * output a person reads rather than a program (not --json or --format json, cli.ts), and where the
 * install method has a command to run (npm, pnpm or bun global). Anywhere else the pending update
 * is the one-line notice after the command (cli.ts).
 */
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { constants } from 'node:os';
import { isCancel, select } from '@clack/prompts';
import { CYNOS_KEY_VARIABLE } from '../auth/keys';
import { runningScript } from '../commands/update';
import { CLI_NAME, type Context } from '../context';
import { CliError, EXIT } from '../exit-codes';
import { detectInstall, installLatest, npmGlobalPrefix, type Install } from './install-method';
import { skipVersion, type PendingUpdate } from './notice';

type Choice = 'update' | 'skip' | 'skip-version';

/** What came of the offer: whether it was asked, and the exit code if the new copy ran the command. */
export interface UpdateOffer {
  asked: boolean;
  /** Set when the updated copy ran the command. */
  code?: number;
}

/** Asks, and acts on the answer. Not asked when the install method has no command to run. */
export async function offerUpdate(
  ctx: Context,
  update: PendingUpdate,
  argv: string[],
  install: Install = detectInstall({ script: runningScript(), npmPrefix: npmGlobalPrefix })
): Promise<UpdateOffer> {
  const { terminal } = ctx;
  if (!install.command) return { asked: false };

  // 1. The question, with the exact install command it would run.
  terminal.info(
    terminal.c.yellow(`Update available ${update.current} → ${terminal.c.bold(update.latest)}`)
  );
  // Drawn on stderr, as all but the command's result is.
  const choice = await select<Choice>({
    output: terminal.stderr,
    message: `Update ${CLI_NAME} before running \`${CLI_NAME} ${argv.join(' ')}\`?`,
    options: [
      { value: 'update', label: 'Update now', hint: install.command.join(' ') },
      { value: 'skip', label: 'Skip', hint: 'ask again tomorrow' },
      { value: 'skip-version', label: 'Skip until the next version' },
    ],
  });
  if (isCancel(choice)) throw new CliError('interrupted', 'Cancelled.');
  if (choice === 'skip-version') skipVersion(ctx.cacheDir, update.latest);
  if (choice !== 'update') return { asked: true };

  // 2. The install; a failure leaves this copy in place, so the command runs here.
  const installed = installLatest(install.command, terminal);
  if (!installed.ok) {
    terminal.warn(
      `The update failed (${installed.status}); running ${update.current}. Retry with \`${CLI_NAME} update\`.`
    );
    return { asked: true };
  }

  // 3. The command, run by the new copy.
  terminal.info(terminal.c.dim(`Updated. Running \`${CLI_NAME} ${argv.join(' ')}\` with it.`));
  return { asked: true, code: await runWithNewCopy(ctx, install.entry ?? runningScript(), argv) };
}

/**
 * The same command line through the updated script. The child gets back the key this run took
 * out of the environment, since it reads and removes the key itself, and no second prompt.
 *
 * The child owns the stop. It is in this process's group, so a Ctrl-C from the terminal and a
 * SIGTERM to the group (or `pkill cynos`, which matches both) reach it directly. This process
 * ignores them and waits, and passes nothing on: a scan takes a second signal as "exit now"
 * (local-io.ts), so a forwarded copy of a signal it already had would cut short the stop that
 * keeps what the scan has so far. The cost is that a SIGTERM sent to this process alone does not
 * stop the run; nothing can tell the two apart.
 */
export async function runWithNewCopy(
  ctx: Pick<Context, 'env' | 'envKeys'>,
  entry: string,
  argv: string[]
): Promise<number> {
  const env: NodeJS.ProcessEnv = { ...ctx.env, CYNOS_NO_UPDATE_NOTICE: '1' };
  if (ctx.envKeys.cynos) env[CYNOS_KEY_VARIABLE] = ctx.envKeys.cynos;
  const child = spawn(process.execPath, [entry, ...argv], { stdio: 'inherit', env });
  const ignore = (): void => {};
  process.on('SIGINT', ignore);
  process.on('SIGTERM', ignore);
  try {
    const [status, signal] = (await once(child, 'exit')) as [number | null, NodeJS.Signals | null];
    return exitCodeOf(status, signal);
  } finally {
    process.off('SIGINT', ignore);
    process.off('SIGTERM', ignore);
  }
}

/** The child's exit code, or the shell's 128 + signal for a child a signal ended (130, 143). */
export function exitCodeOf(status: number | null, signal: NodeJS.Signals | null): number {
  if (status !== null) return status;
  const number = signal ? constants.signals[signal] : undefined;
  return number ? 128 + number : EXIT.failure;
}
