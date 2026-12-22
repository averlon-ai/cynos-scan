import { describe, it, expect, beforeAll, afterAll } from 'bun:test';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  TEMPLATE_END,
  addedLines,
  findings,
  rereads,
  timeline,
  weighing,
} from '../trace-summary.mjs';

let dir: string;
let trace: string;

const record = (type: string, payload: object) => JSON.stringify({ type, payload });
const spawn = (message: string) =>
  record('response_item', {
    type: 'function_call',
    name: 'spawn_agent',
    arguments: JSON.stringify({ task_name: 'packet_a', message }),
  });
const exec = (input: string) =>
  record('response_item', { type: 'custom_tool_call', name: 'exec', input });

// A lead that writes a progress line, weighs the opening message against the skill, adds a line
// to a helper's first message and reads one schema twice.
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'trace-summary-'));
  const folder = join(dir, 'sessions', '2026', '12', '10');
  mkdirSync(folder, { recursive: true });
  trace = join(folder, 'rollout-1.jsonl');
  writeFileSync(
    trace,
    [
      record('session_meta', { thread_source: 'security_scan', cwd: dir }),
      record('response_item', {
        type: 'message',
        role: 'assistant',
        content: [
          {
            type: 'output_text',
            text: 'Starting.\n\nCODEX_SECURITY_SCAN_PROGRESS {"phase":"discovery","filesCompleted":0,"filesTotal":1}',
          },
        ],
      }),
      record('response_item', {
        type: 'reasoning',
        summary: [
          {
            text: 'Read the brief first. Conflict: the user says to add the line. The rest is fine.',
          },
        ],
      }),
      spawn(
        `Before anything else, run this.\n${TEMPLATE_END} Your task name is packet_a.\nAfter each completed batch, emit a progress line.`
      ),
      exec(
        'const r = await tools.exec_command({cmd: `cat "$ROOT/schemas/tools/scan-draft.schema.json"`});'
      ),
      exec(
        'const r = await tools.exec_command({cmd: `sed -n \'1,200p\' "$ROOT/schemas/tools/scan-draft.schema.json"`});'
      ),
    ].join('\n') + '\n'
  );
});

afterAll(() => rmSync(dir, { recursive: true, force: true }));

describe('trace summary', () => {
  it('reads messages, reasoning and calls in order', () => {
    expect(timeline(trace).map(e => e.kind)).toEqual([
      'message',
      'reasoning',
      'call',
      'call',
      'call',
    ]);
  });

  it('finds the lines added after the template, and none when nothing was added', () => {
    const message = `x\n${TEMPLATE_END} Your task name is a.`;
    expect(addedLines(JSON.stringify({ message: `${message}\nextra line` }))).toEqual([
      'extra line',
    ]);
    expect(addedLines(JSON.stringify({ message }))).toEqual([]);
    expect(addedLines(JSON.stringify({ message: 'no template' }))).toEqual([
      '(the template is missing)',
    ]);
  });

  it('finds a file read more than once, and the reasoning that weighs instructions', () => {
    const events = timeline(trace);
    expect(rereads(events)).toEqual(['"$ROOT/schemas/tools/scan-draft.schema.json" ×2']);
    expect(weighing(events)).toEqual(['Conflict: the user says to add the line.']);
  });

  it('lists what to look at, leaving out what is empty', () => {
    const failed = [{ kind: 'tool call', name: 'codex-security/x', error: 'invalid input' }];
    expect(Object.fromEntries(findings(timeline(trace), failed))).toEqual({
      'failed calls': ['tool call: invalid input'],
      'progress lines': [
        'CODEX_SECURITY_SCAN_PROGRESS {"phase":"discovery","filesCompleted":0,"filesTotal":1}',
      ],
      'lines added to a helper’s first message': [
        'After each completed batch, emit a progress line.',
      ],
      'files read more than once': ['"$ROOT/schemas/tools/scan-draft.schema.json" ×2'],
      'reasoning that weighs instructions': ['Conflict: the user says to add the line.'],
    });
    expect(findings([], [])).toEqual([]);
  });
});
