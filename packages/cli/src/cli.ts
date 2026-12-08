/**
 * One run of the CLI, once main.ts has checked the Node version.
 *
 *   keys     CYNOS_API_KEY out of the environment, before anything can spawn a child that
 *            would inherit it
 *   parse    commander dispatches to the command; the global flags (--quiet, --verbose,
 *            --no-color, CYNOS_LOG_LEVEL) set up the terminal and upstream's log level first
 *   errors   every failure becomes upstream's exit code (exit-codes.ts): a line on stderr with
 *            the fix, and the error on stdout too when the command's output is JSON
 *   update   a newer cynos is offered before the command (update/prompt.ts); where nobody can
 *            answer a prompt, a one-line notice after the command's own output (update/notice.ts)
 */
import { CommanderError } from 'commander';
import { CYNOS_KEY_VARIABLE, takeEnvKey } from './auth/keys';
import { createContext, type Context } from './context';
import { errorKind, exitCodeFor, CliError, EXIT, StoppedError } from './exit-codes';
import { redact } from './local-io';
import { buildProgram, commandManifest } from './program';
import { upstreamLogLevel } from './settings';
import { createTerminal } from './terminal';
import { noticeAllowed, pendingUpdate, updateNotice } from './update/notice';
import { offerUpdate } from './update/prompt';

/** Commands that announce no update: their output is code, or the update itself. */
const NO_NOTICE = new Set(['update', 'completion', 'help']);

/** Thrown from the preAction hook when the updated copy ran the command: its exit code. */
class RanByNewCopy extends Error {
  constructor(readonly code: number) {
    super('The updated cynos ran the command.');
  }
}

export async function run(argv: string[], env: NodeJS.ProcessEnv = process.env): Promise<number> {
  const ctx = createContext(env);
  try {
    // 1. The keys, out of the environment first.
    ctx.envKeys = { cynos: takeEnvKey(CYNOS_KEY_VARIABLE, env) };
  } catch (error) {
    return reportError(ctx, error);
  }
  const program = buildProgram(ctx);

  // 2. No command: the help, on stdout. --llms: the manifest.
  if (!argv.length) {
    program.outputHelp();
    return EXIT.ok;
  }
  if (argv.includes('--llms') && argv.every(arg => arg.startsWith('-'))) {
    process.stdout.write(`${JSON.stringify(commandManifest(program), null, 2)}\n`);
    return EXIT.ok;
  }

  // 3. A newer version known from an earlier check, and a background check started when due.
  const commandName = argv.find(arg => !arg.startsWith('-'));
  const update =
    commandName &&
    !NO_NOTICE.has(commandName) &&
    noticeAllowed({
      env,
      stdoutIsTTY: Boolean(process.stdout.isTTY),
      stderrIsTTY: Boolean(process.stderr.isTTY),
    })
      ? pendingUpdate(ctx.cacheDir)
      : undefined;
  let offered = false;

  // 4. Before the command's action: the global flags, then the update prompt where it can be
  // answered. --quiet asks for no output but warnings and errors, and output for a program
  // (--json, --format json) must not hang on a question, so neither gets the prompt.
  program.hook('preAction', async (_program, actionCommand) => {
    const options = program.opts<{ quiet?: boolean; verbose?: boolean; color?: boolean }>();
    ctx.terminal = createTerminal({
      env,
      quiet: Boolean(options.quiet),
      verbose: Boolean(options.verbose),
      color: options.color !== false,
    });
    const level = upstreamLogLevel(env, Boolean(options.verbose));
    if (level) env['CODEX_SECURITY_LOG_LEVEL'] = level;
    if (!update || !ctx.terminal.canPrompt || ctx.terminal.quiet) return;
    if (outputForPrograms(actionCommand.opts())) return;
    offered = true; // a prompt cancelled with Ctrl-C was seen all the same
    const offer = await offerUpdate(ctx, update, argv);
    offered = offer.asked;
    if (offer.code !== undefined) throw new RanByNewCopy(offer.code);
  });

  // 5. The command.
  let code: number;
  try {
    process.exitCode = undefined;
    await program.parseAsync(argv, { from: 'user' });
    code = typeof process.exitCode === 'number' ? process.exitCode : EXIT.ok;
  } catch (error) {
    if (error instanceof RanByNewCopy) return error.code;
    code = reportError(ctx, error);
  }

  // 6. An update nobody was asked about: a notice after the command's own output.
  if (update && !offered) ctx.terminal.info(`\n${ctx.terminal.c.yellow(updateNotice(update))}`);
  return code;
}

/** The command was asked for output a program reads: --json, or a --format other than pretty. */
export function outputForPrograms(options: { json?: unknown; format?: unknown }): boolean {
  return (
    Boolean(options.json) || (typeof options.format === 'string' && options.format !== 'pretty')
  );
}

/** The failure on stderr (and stdout for JSON output); returns its exit code. */
export function reportError(ctx: Context, error: unknown): number {
  const code = exitCodeFor(error);
  // commander has printed its own message (with a did-you-mean suggestion) already.
  if (error instanceof CommanderError) return code === EXIT.ok ? EXIT.ok : EXIT.failure;
  const keys = [ctx.envKeys.cynos];
  const message = redact(error instanceof Error ? error.message : String(error), keys);
  const hint = error instanceof CliError ? error.hint : undefined;
  const kind = errorKind(error);
  const { terminal } = ctx;
  terminal.error(message);
  if (hint) terminal.info(terminal.c.dim(`  ${hint}`));
  if (kind === 'internal' && terminal.verbose && error instanceof Error && error.stack)
    terminal.debug(redact(error.stack, keys));
  else if (kind === 'internal')
    terminal.info(
      terminal.c.dim('  -v shows the stack trace; `cynos debug bundle` collects the rest.')
    );
  const failure = {
    status: 'failed',
    scanId: null,
    scanStatus: 'failed',
    scanDir: null,
    counts: null,
    exitCode: code,
    // Why a stop ended the run, as a finished scan's result says it.
    stopped: error instanceof StoppedError ? error.stopped : null,
    error: { kind, message, ...(hint ? { hint } : {}) },
  };
  if (ctx.output === 'json') terminal.json(failure);
  else if (ctx.output === 'jsonl') terminal.result(JSON.stringify({ type: 'result', ...failure }));
  return code;
}
