#!/usr/bin/env node
// Prints a scan's agents' traces as a reviewer reads them: what each agent did, in order, and
// where it left the workflow. The smoke check (check-smoke-scan.mjs) asks whether the workflow and
// upstream still fit; a scan can pass it while its lead reasons its way around our workflow (it
// follows upstream's opening message over our skill, adds lines to a helper's first message,
// writes a progress line the workflow does not ask for, rereads a schema the draft tool checks).
// Those show only in the traces, so after a bump, or a change to what the scan's agents are told,
// read this for each smoke or real scan (docs/upstream-bump.md, "Read the traces").
//
//   node scripts/trace-summary.mjs <dir> [--full]
//
// <dir> is any directory above the traces: an e2e work dir, a state dir, a debug bundle unpacked.
// Each session of the lead or a helper prints as:
//
//   - its timeline: every message's first line, and every tool call with the start of its input
//     (--full: the whole of both);
//   - what to look at: failed calls, the lead's progress lines, lines a lead added to a helper's
//     first message after the template's last line, a file it read more than once, and the
//     reasoning where it weighs our workflow against another instruction.
import { readFileSync, realpathSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import {
  agentName,
  contentText,
  traceCalls,
  traceFiles,
  traceFolders,
} from './check-scan-traces.mjs';

/** The last line of the helper's first message in parts/helpers.md: what follows it was added. */
export const TEMPLATE_END = 'You are a helper agent, not the scan lead.';

/**
 * Reasoning that weighs one instruction against another: where a lead says it departs from our
 * workflow, and why.
 */
export const WEIGHING =
  /\b(conflict\w*|overrid\w*|precedence|contradict\w*|instead of|but the skill)\b/i;

const PROGRESS = /CODEX_SECURITY_SCAN_PROGRESS \{[^}\n]*\}/g;

/** A file an exec reads whole or in part: `cat <path>`, `sed -n '…' <path>`. */
const READ = /(?:\bcat|\bsed -n '[^']*')\s+("?\$?[\w./{}"$-]+\.(?:md|json|py|js|ts)"?)/g;

/**
 * One trace's records as the timeline a reviewer reads: the agent's messages, its reasoning, and
 * its tool calls with their outputs, each as { kind, name?, text }.
 */
export function timeline(path) {
  const events = [];
  for (const line of readFileSync(path, 'utf8').split('\n')) {
    if (!line) continue;
    const { type, payload: p = {} } = JSON.parse(line);
    if (type !== 'response_item') continue;
    if (p.type === 'message' && p.role === 'assistant')
      events.push({ kind: 'message', text: contentText(p.content) });
    else if (p.type === 'reasoning')
      events.push({
        kind: 'reasoning',
        text: [...(p.summary ?? []), ...(p.content ?? [])].map(part => part.text ?? '').join('\n'),
      });
    else if (p.type === 'custom_tool_call')
      events.push({ kind: 'call', name: p.name, text: p.input ?? '' });
    else if (p.type === 'function_call')
      events.push({ kind: 'call', name: p.name, text: p.arguments ?? '' });
  }
  return events;
}

/** The lines a lead wrote into a helper's first message after the template's last line. */
export function addedLines(spawnArguments) {
  let message;
  try {
    message = JSON.parse(spawnArguments).message ?? '';
  } catch {
    return [];
  }
  const lines = message.split('\n');
  const end = lines.findIndex(line => line.startsWith(TEMPLATE_END));
  return end < 0 ? ['(the template is missing)'] : lines.slice(end + 1).filter(l => l.trim());
}

/** The files an agent's execs read more than once, with the count. */
export function rereads(events) {
  const counts = new Map();
  for (const e of events.filter(e => e.kind === 'call' && e.name === 'exec'))
    for (const [, file] of e.text.matchAll(READ)) counts.set(file, (counts.get(file) ?? 0) + 1);
  return [...counts].filter(([, n]) => n > 1).map(([file, n]) => `${file} ×${n}`);
}

/** The sentences of an agent's reasoning that weigh one instruction against another. */
export function weighing(events) {
  return events
    .filter(e => e.kind === 'reasoning')
    .flatMap(e => e.text.split(/(?<=[.!?])\s+/))
    .filter(sentence => WEIGHING.test(sentence));
}

/** What a reviewer should look at in one session: each heading with its lines, empty ones left out. */
export function findings(events, calls) {
  const messages = events.filter(e => e.kind === 'message').map(e => e.text);
  const spawns = events.filter(e => e.kind === 'call' && e.name === 'spawn_agent');
  return [
    ['failed calls', calls.filter(c => c.error !== undefined).map(c => `${c.kind}: ${c.error}`)],
    ['progress lines', messages.flatMap(m => m.match(PROGRESS) ?? [])],
    [
      'lines added to a helper’s first message',
      [...new Set(spawns.flatMap(s => addedLines(s.text)))],
    ],
    ['files read more than once', rereads(events)],
    ['reasoning that weighs instructions', weighing(events)],
  ].filter(([, lines]) => lines.length > 0);
}

/** The first line of a text, at most `width` characters, or all of it with --full. */
function clip(text, full, width = 160) {
  if (full) return text;
  const first = text.trim().split('\n')[0] ?? '';
  return first.length > width ? `${first.slice(0, width)}…` : first;
}

function main() {
  const { values, positionals } = parseArgs({
    options: { full: { type: 'boolean' } },
    allowPositionals: true,
  });
  const [dir] = positionals;
  if (!dir) {
    console.error('usage: node scripts/trace-summary.mjs <dir> [--full]');
    process.exit(2);
  }
  const full = values.full ?? false;
  // The lead's and the helpers' sessions; the preflight's and the architecture agent's are not
  // the scan's workflow.
  for (const folder of traceFolders(dir, undefined))
    for (const name of traceFiles(folder)) {
      const path = join(folder, name);
      const { session, calls } = traceCalls(path);
      const agent = session ? agentName(session) : name;
      if (agent !== 'lead' && !agent.startsWith('/root/')) continue;
      const events = timeline(path);
      console.log(`\n=== ${agent} (${name})`);
      for (const e of events.filter(e => e.kind !== 'reasoning'))
        console.log(
          e.kind === 'call' ? `  > ${e.name}: ${clip(e.text, full)}` : `  # ${clip(e.text, full)}`
        );
      for (const [heading, lines] of findings(events, calls)) {
        console.log(`  -- ${heading}`);
        for (const line of lines) console.log(`     ${clip(line, full, 300)}`);
      }
    }
}

if (
  process.argv[1] &&
  realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url))
)
  main();
