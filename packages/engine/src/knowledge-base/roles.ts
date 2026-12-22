/**
 * The roles a file can play in an application's security architecture, and one attribute of
 * where it sits: where its code runs.
 *
 * One file can hold several roles (a module that registers routes and checks the caller's session
 * is both) or none (a helper), so the file sweep asks one yes/no question per role, all in one
 * request per file, and a file holds every role whose answer reaches that role's probability
 * (plan.ts ARCHITECTURE_ROLE_QUESTIONS). A single choice gave each file exactly one role, picked
 * by chance among those it held, and left code that hosts supplied code or handles credentials
 * with no role at all. The attribute is a choice, since its answers exclude each other: a file
 * runs in one place.
 *
 * The architecture review fills its core from the roles (architecture.ts), its map shows them and
 * its rounds list the role files no session read (architecture-agent.ts).
 */
import { noul, type Answers } from './jev';

/**
 * Every role, in the order of how central a file of that role is to the architecture: how the
 * product starts, where callers and outside events reach it and who they are, what runs on their
 * behalf, then what it talks to, stores and reads. A file of several roles is listed under the
 * first of them.
 */
export const ARCHITECTURE_ROLES = [
  'startup',
  'server_routes',
  'ci_workflow',
  'identity_check',
  'permission_policy',
  'credential_handling',
  'code_execution_host',
  'request_pipeline',
  'input_parser',
  'peer_protocol',
  'messaging',
  'outbound_client',
  'data_store',
  'library_api',
  'configuration',
  'deployment',
  'observability',
  'build_release',
  'architecture_docs',
] as const;
export type ArchitectureRole = (typeof ARCHITECTURE_ROLES)[number];

/**
 * The roles code asks about by name, wherever it does: the role questions themselves (plan.ts) and
 * every place that reads one, so a role renamed in one is renamed in all.
 */
export const STARTUP_ROLE = 'startup' satisfies ArchitectureRole;
export const SERVER_ROUTES_ROLE = 'server_routes' satisfies ArchitectureRole;
export const CI_WORKFLOW_ROLE = 'ci_workflow' satisfies ArchitectureRole;
export const IDENTITY_CHECK_ROLE = 'identity_check' satisfies ArchitectureRole;
export const PERMISSION_POLICY_ROLE = 'permission_policy' satisfies ArchitectureRole;
export const CREDENTIAL_HANDLING_ROLE = 'credential_handling' satisfies ArchitectureRole;
export const CODE_EXECUTION_HOST_ROLE = 'code_execution_host' satisfies ArchitectureRole;
export const REQUEST_PIPELINE_ROLE = 'request_pipeline' satisfies ArchitectureRole;
export const INPUT_PARSER_ROLE = 'input_parser' satisfies ArchitectureRole;
export const PEER_PROTOCOL_ROLE = 'peer_protocol' satisfies ArchitectureRole;
export const MESSAGING_ROLE = 'messaging' satisfies ArchitectureRole;
export const OUTBOUND_CLIENT_ROLE = 'outbound_client' satisfies ArchitectureRole;
export const DATA_STORE_ROLE = 'data_store' satisfies ArchitectureRole;
export const LIBRARY_API_ROLE = 'library_api' satisfies ArchitectureRole;
export const CONFIGURATION_ROLE = 'configuration' satisfies ArchitectureRole;
export const DEPLOYMENT_ROLE = 'deployment' satisfies ArchitectureRole;
export const OBSERVABILITY_ROLE = 'observability' satisfies ArchitectureRole;
export const BUILD_RELEASE_ROLE = 'build_release' satisfies ArchitectureRole;
export const ARCHITECTURE_DOCS_ROLE = 'architecture_docs' satisfies ArchitectureRole;

/** The roles that decide who a caller is and what it may do: access control. */
export const ACCESS_CONTROL_ROLES: readonly ArchitectureRole[] = [
  IDENTITY_CHECK_ROLE,
  PERMISSION_POLICY_ROLE,
];

/**
 * The probability at which a role's answer counts, per role. The decision model says yes with a
 * high probability to files that only touch a role's subject (a handler that calls a permission
 * check, a schema with a key field), so most roles count from 0.7. Read against 240 files judged
 * by hand on three products, that dropped about half of the false yeses and kept most of the
 * files that hold the role (permission and policy lost a third: its question stays the loosest). Credential handling counts from 0.8: every file of it is read, and
 * at 0.7 it still took in every table with a key column. The roles whose yes was already right at
 * 0.5 (startup, a library's interface, deployment, build and release, architecture documentation)
 * keep 0.5, and code execution host keeps 0.6, since its few files are all read and a missed
 * plugin loader is the costlier mistake. CI workflow keeps 0.6 for the same reason: a repository
 * has a few, every one is read, and a missed one is a boundary no packet covers.
 */
export const ROLE_P: Record<ArchitectureRole, number> = {
  startup: 0.5,
  server_routes: 0.7,
  ci_workflow: 0.6,
  identity_check: 0.7,
  permission_policy: 0.7,
  credential_handling: 0.8,
  code_execution_host: 0.6,
  request_pipeline: 0.7,
  input_parser: 0.7,
  peer_protocol: 0.7,
  messaging: 0.7,
  outbound_client: 0.7,
  data_store: 0.7,
  library_api: 0.5,
  configuration: 0.7,
  deployment: 0.5,
  observability: 0.7,
  build_release: 0.5,
  architecture_docs: 0.5,
};

/** The question, and its answers, that say where a file's code runs. */
export const RUNS_IN = 'runs_in';
export const RUNS_IN_SERVER = 'server';
export const RUNS_IN_CLIENT = 'client';
export const RUNS_IN_BUILD = 'build';

/**
 * Paths that describe, exercise or build-test the application rather than make it up:
 * documentation, examples, tests, test fixtures and developer-container setup. Their files keep no
 * code or deployment role in the review (an example compose file is not this application's
 * deployment) and are not labelled files; documentation still counts as architecture
 * documentation. The test directories match the ones inventory.ts already classifies as tests
 * (`spec`, `__tests__`, `cypress`), so a test directory cannot pass as product code here while
 * inventory treats it as tests (`spec/`, `reg-tests/`).
 *
 * CI directories (`.github`, `.circleci`, `.ci`) are not among them: their workflows run on events
 * an outside party sends, with the repository's secrets (the CI workflow role). Their other files,
 * issue templates, code owners, Dependabot settings, hold no role and so are not labelled files
 * either.
 */
export const NON_PRODUCT =
  /(^|\/)(docs?|documentation|examples?|samples?|recipes|tests?|[a-z]*tests|[a-z-]*-tests?|__tests__|t|specs?|cypress|testdata|e2e|fixtures|changelog|\.devcontainer)(\/|$)/;

/** Whether a file holds a role: its answer reaches the role's probability. */
export const hasRole = (answers: Answers | undefined, role: ArchitectureRole): boolean =>
  noul(answers, role) >= ROLE_P[role];

/** Every role a file's sweep answers give it, most central first; none for a file with none. */
export function rolesOf(answers: Answers | undefined): ArchitectureRole[] {
  return ARCHITECTURE_ROLES.filter(role => hasRole(answers, role));
}

/** Where a file's code runs, from the sweep; undefined when the question went unanswered. */
export function runsIn(answers: Answers | undefined): string | undefined {
  const a = answers?.[RUNS_IN];
  return a?.type === 'choice' ? a.choice : undefined;
}

/**
 * Whether a file's code runs on the product's side: not in a browser or another client, and not
 * only while the product is built. A file with no answer counts as the product's, so a question
 * that went unanswered hides nothing.
 */
export function runsOnServer(answers: Answers | undefined): boolean {
  const where = runsIn(answers);
  return where !== RUNS_IN_CLIENT && where !== RUNS_IN_BUILD;
}

/**
 * Whether the architecture review takes a file in: code on the product's side, or a CI workflow,
 * whose code runs only while the product is built but on events an outside party sends.
 */
export const inArchitecture = (answers: Answers | undefined): boolean =>
  runsOnServer(answers) || hasRole(answers, CI_WORKFLOW_ROLE);

/**
 * Whether the sweep gives a file a role in the architecture: a role besides documentation, on a
 * file the review takes in. A long data file with one is a product file (plan.ts withRoleFiles).
 */
export const hasArchitectureRole = (answers: Answers | undefined): boolean =>
  rolesOf(answers).some(role => role !== ARCHITECTURE_DOCS_ROLE) && inArchitecture(answers);
