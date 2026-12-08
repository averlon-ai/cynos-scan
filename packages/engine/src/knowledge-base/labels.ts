/**
 * What the build's labels say of a file, read the same way by everything that asks: whether it
 * decides access, which sensitive operations its functions perform, and whether it is a labelled
 * file.
 *
 *   labelled files   product files outside documentation, tests and CI that carry an architecture
 *                    role or a security label (an access control, an entry point, a sensitive
 *                    operation), wherever their code runs. The review's file map lists them, and
 *                    its rounds list the ones that run on the product's side, hold a role the
 *                    rounds cover, and that no session opened (architecture-agent.ts).
 *
 * It is a list of files: a directory or a module name is never a boundary, so nothing here groups
 * them. A narrower set, the files that decide access or run code, was once sent to the review in
 * batches and seeded into packets when the review named none of it; the rounds read by role now,
 * and a file reaches a packet through the membership classifier (plan.ts).
 */
import type { FunctionNode } from './code-graph';
import { PRODUCT_KINDS, type FileRow } from './inventory';
import { choice, noul, type Answers } from './jev';
import {
  ACCESS_CONTROL_ROLES,
  ARCHITECTURE_DOCS_ROLE,
  hasRole,
  NON_PRODUCT,
  rolesOf,
} from './roles';

/**
 * The sink question's answers that are not a sensitive operation the build counts: `none`, and
 * `rendering`, which every UI component does, so as a label it marks nothing. Every other answer
 * counts: the kinds are listed once, in the question itself (FUNCTION_QUESTIONS in plan.ts), and
 * one added there counts everywhere without a change here.
 */
export const UNCOUNTED_SINKS = ['none', 'rendering'];

/** Whether a function's sink answer is a sensitive operation the build counts. */
export const countsAsSink = (kind: string): boolean =>
  Boolean(kind) && !UNCOUNTED_SINKS.includes(kind);

/** What the sets are read from: the files and the build's labels. */
export interface LabelledRepository {
  rows: FileRow[];
  functions: FunctionNode[];
  fileLabels: Map<string, Answers>;
  functionLabels: Map<string, Answers>;
  /** The file sweep's answers, with each file's architecture role. */
  roles: Map<string, Answers>;
  /** Files with at least one entry point, and how many. */
  entryFiles: Map<string, number>;
}

/** Sensitive-operation kinds per file, from the function labels. */
export function sinkKinds(
  input: Pick<LabelledRepository, 'functions' | 'functionLabels'>
): Map<string, Set<string>> {
  const out = new Map<string, Set<string>>();
  for (const f of input.functions) {
    const kind = choice(input.functionLabels.get(f.qn), 'sink');
    if (countsAsSink(kind)) out.set(f.path, (out.get(f.path) ?? new Set()).add(kind));
  }
  return out;
}

/**
 * The file question that asks whether a file decides access, by the name its answer is kept under:
 * the question itself (FILE_QUESTIONS in plan.ts) and every reader of its answer use this one.
 */
export const ACCESS_CONTROL_LABEL = 'access_control';
/** The probability at which that answer counts. */
export const ACCESS_CONTROL_P = 0.5;

/** Whether a file's own label says it decides access. */
export const decidesAccess = (answers: Answers | undefined): boolean =>
  noul(answers, ACCESS_CONTROL_LABEL) >= ACCESS_CONTROL_P;

/**
 * Whether a file is an access control: by its own label, or by an identity-check or
 * permission-and-policy role (the file sweep can see a control the per-file question missed, such
 * as a plugin's request filter).
 */
export const isAccessControl = (
  input: Pick<LabelledRepository, 'fileLabels' | 'roles'>,
  path: string
): boolean =>
  decidesAccess(input.fileLabels.get(path)) ||
  ACCESS_CONTROL_ROLES.some(role => hasRole(input.roles.get(path), role));

/** The labelled files, sorted (see the module comment). */
export function labelledFiles(input: LabelledRepository): string[] {
  const sinks = sinkKinds(input);
  return input.rows
    .filter(r => r.text !== undefined && PRODUCT_KINDS.has(r.kind) && !NON_PRODUCT.test(r.path))
    .filter(r => {
      const roles = rolesOf(input.roles.get(r.path));
      return (
        roles.some(role => role !== ARCHITECTURE_DOCS_ROLE) ||
        isAccessControl(input, r.path) ||
        input.entryFiles.has(r.path) ||
        sinks.has(r.path)
      );
    })
    .map(r => r.path)
    .sort();
}
