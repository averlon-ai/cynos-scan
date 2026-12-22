/**
 * The scan plan: which functions an outside caller can invoke, which perform a sensitive
 * operation, where secrets sit, and how the product files split into investigation packets.
 *
 * Pattern rules for entry points and sinks only know the frameworks someone wrote rules for, and
 * miss the rest without an error. So a decision model (Jev) reads every function and every file
 * once and answers a few fixed questions with a probability, in any language; the code graph
 * supplies the functions, their line ranges and the calls between them; one strong-model call
 * designs the packets from a digest of those answers:
 *
 *   1  functions     Jev per function: entry point? which sink? and the hypothesis templates'
 *                    questions (hypotheses/): exits without returning? state a later request uses?
 *                    then, of the functions that touch such state, when they run
 *   2  files         Jev per product file: entry point? untrusted input? access control? could an
 *                    attacker's path run through it (the baseline auditors' files)?
 *   3  secrets       Jev per text file of every kind; a flagged file the baseline does not read
 *                    whole is narrowed to line windows by asking again per window
 *   4  design        a digest (identity, directory map, route table, hubs, file cards) and one
 *                    strong-model call through cynos, router and judge off: packets with seed
 *                    files, context files, membership criteria
 *   5  membership    Jev per product file: one yes/no question per packet, does the file meet its
 *                    criteria
 *   6  assembly      each file to every packet it meets at MEMBER_P (its likeliest packet when it
 *                    meets none, so no file is left unreviewed); one helper
 *                    per packet and one baseline auditor, however many files each has, since they
 *                    start from a core of their most important files and load the rest on demand
 *                    (briefing.ts)
 *   7  hypotheses    the hypothesis templates' hypotheses (hypotheses/), from the labels and the
 *                    graph, for the hypothesis packets that settle them (briefing.ts)
 *
 * If more than MAX_FAILED_SHARE of the per-function calls fail, Jev cannot be trusted for entry
 * points, and the plan fails rather than guess.
 */
import { basename } from 'node:path';
import { KNOWLEDGE_BASE_MODEL } from '../constants';
import type { FunctionNode } from './code-graph';
import type { AgentPlan } from './architecture-agent';
import type { CynosDecisions, ReviewModel } from './cynos';
import { namedPaths, renderReview, reviewArchitecture } from './architecture';
import { ACCESS_CONTROL_LABEL, countsAsSink, decidesAccess } from './labels';
import {
  ARCHITECTURE_DOCS_ROLE,
  CI_WORKFLOW_ROLE,
  hasArchitectureRole,
  BUILD_RELEASE_ROLE,
  CODE_EXECUTION_HOST_ROLE,
  CONFIGURATION_ROLE,
  CREDENTIAL_HANDLING_ROLE,
  DATA_STORE_ROLE,
  DEPLOYMENT_ROLE,
  IDENTITY_CHECK_ROLE,
  INPUT_PARSER_ROLE,
  LIBRARY_API_ROLE,
  MESSAGING_ROLE,
  OBSERVABILITY_ROLE,
  OUTBOUND_CLIENT_ROLE,
  PEER_PROTOCOL_ROLE,
  PERMISSION_POLICY_ROLE,
  REQUEST_PIPELINE_ROLE,
  RUNS_IN,
  RUNS_IN_BUILD,
  RUNS_IN_CLIENT,
  RUNS_IN_SERVER,
  SERVER_ROUTES_ROLE,
  STARTUP_ROLE,
  type ArchitectureRole,
} from './roles';
import { asProduct, MANIFESTS, type FileRow } from './inventory';
import { askMany, choice, noul, type Answers, type Question, type Questions } from './jev';
import {
  computeHypotheses,
  labelQuestions,
  TEMPLATES,
  type Hypothesis,
  type LabelQuestion,
  type HypothesisInput,
} from '../hypotheses';

/** Recall first: a false entry point costs one route-table line. */
export const ENTRY_P = 0.3;
/** Recall first: a false yes costs one more file in the baseline. */
export const ATTACK_PATH_P = 0.3;
export const SECRET_P = 0.3;
/** A file joins every packet whose criteria it meets with at least this probability. */
export const MEMBER_P = 0.5;
export const MAX_PACKETS = 16;
/** The baseline auditor's brief; no packet may take its name. */
export const BASELINE = 'baseline';
const MAX_SEEDS = 15;
const MAX_CONTEXT = 10;
const MAX_FUNCTION_CHARS = 60_000;
const MAX_FAILED_SHARE = 0.2;
/** Rough, for code. */
export const CHARS_PER_TOKEN = 3.5;
const WINDOW_LINES = 40;
const WINDOW_PAD = 3;
const MAX_ROUTES_IN_DIGEST = 600;
const MAX_HUBS = 30;
/** The packet design's model: the knowledge base's (KNOWLEDGE_BASE_MODEL, the only copy). */
export const DESIGN_MODEL = KNOWLEDGE_BASE_MODEL;
const DESIGN_ATTEMPTS = 3;

export const FUNCTION_QUESTIONS: Questions = {
  entry_point: {
    type: 'noul',
    instructions:
      'Is this function itself something an outside caller can invoke directly: an HTTP route handler, RPC or GraphQL resolver, WebSocket or message handler, CLI command, scheduled job, or public library API?',
    criteria: {
      true: 'An outside caller can invoke it directly.',
      false: 'It is only called by other code in the application.',
    },
  },
  sink: {
    type: 'choice',
    instructions: 'Which sensitive operation does this function itself perform most prominently?',
    criteria: {
      none: 'No sensitive operation.',
      database: 'Builds or runs database queries or ORM writes.',
      filesystem: 'Reads, writes or serves files or paths.',
      execution: 'Runs commands, evaluates code, or deserializes untrusted data.',
      network:
        "Makes a request from the server to another service or URL, or redirects the client. A browser-side call to the application's own backend is not this.",
      rendering: 'Renders HTML, templates or other output interpreted by a browser.',
      crypto: 'Handles passwords, keys, tokens, hashing, signing or secrets.',
    },
  },
};

/**
 * The hypothesis templates' questions (hypotheses/). Those asked of every function go into the same call as
 * FUNCTION_QUESTIONS, so a function is read once; those a template asks only where earlier answers
 * make them matter (`askIf`) follow, of those functions only.
 */
const HYPOTHESIS_QUESTIONS = labelQuestions(TEMPLATES);

/** Questions as the decision model takes them. */
function decisionQuestions(questions: LabelQuestion[]): Questions {
  return Object.fromEntries(
    questions.map(({ name, type, instructions, criteria }) => [
      name,
      { type, instructions, criteria },
    ])
  );
}

export const FILE_QUESTIONS: Questions = {
  entry_point: {
    type: 'noul',
    instructions:
      'Does this file define or register something an outside caller can invoke directly: an HTTP route or handler, RPC or GraphQL resolver, WebSocket or message handler, CLI command, scheduled job, or a public library API?',
    criteria: {
      true: 'It registers or implements at least one such entry point.',
      false:
        'It only holds helpers, models, types, configuration, styles or tests. Documentation, API specifications (OpenAPI/Swagger), examples and tests that describe routes do not count: only code that serves them.',
    },
  },
  untrusted_input: {
    type: 'noul',
    instructions:
      'Does code in this file read data that an outside caller controls (request body, query, params, headers, cookies, uploaded files, messages, CLI arguments)?',
    criteria: {
      true: 'It reads caller-controlled data.',
      false: 'It does not read caller-controlled data.',
    },
  },
  [ACCESS_CONTROL_LABEL]: {
    type: 'noul',
    instructions:
      'Does this file decide, or contain code that should decide, whether a caller is authenticated or allowed to act on a specific resource (guards, middleware, decorators, permission, role or ownership checks, session or token validation)?',
    criteria: {
      true: 'It contains authentication or authorization logic, or a handler that reads or changes per-user or per-tenant data.',
      false: 'It has no authentication or authorization role.',
    },
  },
  attack_path: {
    type: 'noul',
    instructions:
      "Could an attacker's path to a vulnerability run through code in this file? That is: it reads data an outside caller controls, makes an authentication or authorization decision, or performs a sensitive operation (database query, file or path access, command or code execution, outbound request or redirect, rendering of user-supplied data, cryptography or token handling) on behalf of a caller.",
    criteria: {
      true: 'Code in this file is on such a path.',
      false:
        'It only holds types, constants, styles, static content, pure helpers on trusted data, or wiring with no such operation.',
    },
  },
};

const SECRET_QUESTION: Questions = {
  embedded_secret: {
    type: 'noul',
    instructions:
      "Does this file contain a hardcoded secret that grants access to something beyond reading this source: a password for an account, an API key, a signing, encryption or session key, a token, a private key, or a connection string with a password? A default or fallback value the application really uses to log in, sign or encrypt counts, even if it looks simple (for example 'secret' or 'admin123').",
    criteria: {
      true: 'The file holds at least one such secret value.',
      false:
        'No such value: only placeholders (changeme, xxx, <your-key>), environment-variable or secret-store references, public keys, identifiers, hashes of unknown passwords, or CTF/game flags.',
    },
  },
};

/**
 * A yes/no question about one architecture role: what the file must do to hold the role, and what
 * looks like it and does not. Every role question is decided from the file and its path alone.
 */
const roleQuestion = (instructions: string, yes: string, no: string): Question => ({
  type: 'noul',
  instructions: `${instructions} Judge from this file's own content and its path.`,
  criteria: { true: yes, false: no },
});

/**
 * Every text file's roles in the security architecture, one yes/no question per role: what the
 * architecture review's evidence, file map and rounds are built from, in place of guessing from
 * file names. A file holds every role it is answered yes for (roles.ts rolesOf), so a file that
 * registers routes and checks sessions is found by both. Each question names the cases that look
 * like the role and are not, since the decision model otherwise says yes to whatever mentions the
 * subject (a login form for an identity check, a call to a logger for observability).
 */
export const ARCHITECTURE_ROLE_QUESTIONS: Record<ArchitectureRole, Question> = {
  [STARTUP_ROLE]: roleQuestion(
    "Does this file start or assemble the product's own process: a main function or entry script, or bootstrap code that creates the application, wires its components, middleware or plugins together, opens its listeners or starts its workers?",
    'It holds the entry point of a program the product ships, or the code that assembles and starts it.',
    'It only defines a component that startup code wires in, a single handler, a helper, a main function of a test, example or build tool, or a document or script that tells a person how to start the product.'
  ),
  [SERVER_ROUTES_ROLE]: roleQuestion(
    'Does this file register, on the server side, the endpoints a caller reaches: a route table, URL map or router, handler or controller registration that names a path, method or command (a route decorator or annotation on a handler counts), RPC or GraphQL service registration, or the commands of a command-line tool?',
    'It declares which path, method, RPC method or command reaches which handler in the product it belongs to.',
    "Routing inside a browser or mobile app (pages, links, a front-end router or navigation), calls the file makes to another service's endpoints, a handler that is registered in another file, a module that only installs a handler which configuration, not this file, attaches to paths, an API specification or documentation that describes routes, or a test."
  ),
  // A CI system starts its pipelines on events an outside party can send (a pull request, a
  // comment, a dispatch payload) and gives them the repository's secrets, so a workflow is a
  // boundary although it runs only while the product is built. The systems are named because the
  // decision model judges from one file: a pipeline file is recognised by its system's format and
  // its path.
  [CI_WORKFLOW_ROLE]: roleQuestion(
    'Is this file a pipeline that a CI or CD system runs on events: a GitHub, Gitea or Forgejo Actions workflow or a local action (action.yml), a GitLab CI file or one it includes, a Jenkinsfile, an Azure Pipelines, CircleCI, Travis CI, Bitbucket Pipelines, Buildkite, Drone, Woodpecker, AppVeyor, Semaphore, Cirrus CI, TeamCity, Tekton or Harness pipeline, a SourceHut build manifest (.build.yml or .builds/), an AWS CodeBuild buildspec, a Google Cloud Build config, or pull-request automation such as an Atlantis config?',
    "A CI or CD system reads this file to decide which jobs run on which events (a push, a pull request, a comment, a tag, a schedule, a dispatch or webhook) and which steps, commands and secrets each job runs, or it is a reusable step or template a pipeline runs (a GitHub action's action.yml, a GitLab or Azure Pipelines template it includes, a Tekton Task or Pipeline a run references).",
    "A script or makefile that a pipeline calls but that defines no trigger or job, a build tool a developer runs, dependency-update or code-owner settings, issue or pull-request templates, the product's own deployment manifest, a pipeline shown in documentation, an example, a pipeline under a testdata or tests directory or in a sample repository used to test a CI tool, or code that parses or generates CI files."
  ),
  [IDENTITY_CHECK_ROLE]: roleQuestion(
    'Does code in this file establish who a caller is: check a password, session, token, signature, API key or client certificate, or log a caller in or out?',
    'It verifies a credential a caller presents, or creates or ends the session that results.',
    "Code that only reads an identity something else established, code that issues or stores credentials without checking a caller's, a check of what an identified caller may do, a login form or page in a browser, a constant naming a header, or a test."
  ),
  [PERMISSION_POLICY_ROLE]: roleQuestion(
    "Does code in this file itself decide what a caller may do: compare the caller's role, permissions, tenant, ownership of a record, scopes, address or usage against a rule, and refuse or filter the action when it does not match (a filter by owner written into a query or handler counts, as do access-control lists, address allow or deny lists, quotas and rate limits)?",
    "It holds the comparison that allows, refuses or filters a caller's action by who the caller is or what it has used.",
    'Code that only calls a check defined in another file, establishes who the caller is without deciding what it may do, hides options in a user interface, a data type, schema or configuration that only holds roles, allowed lists or limits that code elsewhere evaluates, a limit on the size or format of input, or choosing which backend serves a request; or a test.'
  ),
  [CREDENTIAL_HANDLING_ROLE]: roleQuestion(
    'Does code in this file issue, derive, store, rotate or protect credentials: create API keys, tokens or session identifiers, hash or store passwords, keep secrets or keys in a store, encrypt or decrypt secret values, or load private keys and certificates?',
    "It creates, stores, transforms or loads a credential or secret, the product's own or its callers'.",
    'Code that only checks a credential a caller presents, passes a key it was given through to a call, a placeholder or a reference to a secret store in configuration, cryptography on data that is not a credential (a checksum, a content hash, a random identifier), or a test.'
  ),
  [CODE_EXECUTION_HOST_ROLE]: roleQuestion(
    'Does code in this file load, compile, evaluate or sandbox code whose source is not fixed in the product: a plugin or module loader, a sandbox for supplied code, a script, expression, query or template engine, or an evaluation of strings from configuration, an operator, a user or a file read at run time?',
    'It decides which code, script, plugin, expression or template is loaded or run, or confines what that code may do.',
    "Code that renders the product's own fixed templates with data, calls the hooks of a plugin some other file loaded, imports its own modules, starts a fixed external program, or only defines the interface plugins implement; or a test."
  ),
  [REQUEST_PIPELINE_ROLE]: roleQuestion(
    'Does code in this file build, order or run the chain of stages each request passes through: a middleware stack, a filter chain, interceptors, request-processing phases, or the order in which plugins run?',
    'It sets up or runs the sequence of stages, or inserts a stage into it at a position it chooses.',
    'A single stage that does not set its place in the chain, a handler at the end of the chain, a request interceptor in a browser or a client library, or a test.'
  ),
  [INPUT_PARSER_ROLE]: roleQuestion(
    'Does code in this file decode a wire protocol or a file format itself, from raw bytes or text: a request, header or frame parser, a protocol decoder, a decompressor, an image, archive, document or certificate parser, or a lexer or parser for a configuration, query or template language?',
    'It walks the raw input byte by byte or token by token and builds the values the rest of the product reads.',
    'Code that hands data to a standard library or framework to parse (JSON, forms, query strings) and then reads fields, validation of fields already parsed, writing or serialising output, a schema or type definition, or a test.'
  ),
  [PEER_PROTOCOL_ROLE]: roleQuestion(
    'Does code in this file send or receive messages whose other end is another running instance or component of this same product: cluster membership or state synchronisation, replication, a control plane pushing configuration to data-plane nodes, leader election, or messages over a channel between its own worker processes?',
    'It speaks the protocol between instances or processes of this product, on either end.',
    "Starting, stopping, signalling or reloading the product's own processes, a lock or shared memory between them, a configuration template, calls to another product's service, the API the product's users or administrators call, a client of a database's own replication, or a test."
  ),
  [MESSAGING_ROLE]: roleQuestion(
    "Does code in this file take input that does not arrive as a caller's request to the product's endpoints: a queue or stream consumer, a scheduled or periodic job, a receiver of webhooks or callbacks that another system sends, or a handler of operating-system signals?",
    'It consumes messages or events from a queue or another system, runs on a schedule, or receives callbacks another system sends.',
    "Code that only publishes messages, an in-process event emitter between the product's own components, the process's own network event loop, a network protocol's own packet, stream or retransmission handling, request handlers of the product's own API (including ones that manage webhook settings), a timer used only for a timeout or a retry, or a test."
  ),
  [OUTBOUND_CLIENT_ROLE]: roleQuestion(
    'Does code in this file call another system over the network and handle its reply: an HTTP or RPC client of another service, a cloud provider or identity provider call, a connection to an upstream server the product forwards to, a DNS or mail request?',
    'It sends a request to a system outside this process and reads or parses what comes back.',
    "Code that only serves incoming requests, queries the product's own database through its data layer, a browser or front-end script calling the product's own server, type definitions of another service's messages with no call, configuration that only names an address, or a test."
  ),
  [DATA_STORE_ROLE]: roleQuestion(
    "Does this file define or access the product's own stored data: a database schema or migration, models mapped to tables or collections, queries or data-access code, or a storage, file-store or shared-cache layer?",
    'It defines how the product stores its data, or reads and writes that store.',
    "Code that only passes along records it received from another layer, data kept only in memory for one request, a client of another product's API, configuration that only names a database, seed or sample data, or a test."
  ),
  [LIBRARY_API_ROLE]: roleQuestion(
    'Is this file part of an interface this repository publishes for other projects to build on: a public header installed for other programs, the package of a library or SDK documented for outside use, or the functions a plugin or module development kit gives third-party code? In most languages everything one file of a program shares with another is exported, so being exported is not enough.',
    'Programs or plugins written outside this repository are meant to call or include what this file defines, and the repository presents it to them as its interface.',
    "Functions, types or modules exported only so other files of this same product can use them, a server's or command-line tool's internals, its network endpoints or commands, generated protocol or schema definitions, a helper or utility module, an example, or a test."
  ),
  [CONFIGURATION_ROLE]: roleQuestion(
    'Does this file load, merge, validate or define the settings the running product reads: a configuration loader or schema, a settings module, environment-variable handling, default configuration values, or a configuration file the product reads when it starts?',
    'It defines or processes settings an operator can change and the running product reads.',
    'Build, compiler, bundler or linter configuration, a deployment manifest the product itself does not read, constants no operator can change, configuration of tests or CI, or documentation of settings.'
  ),
  [DEPLOYMENT_ROLE]: roleQuestion(
    'Does this file define how the product is installed, packaged, exposed or run in an environment: a container image, compose file, cluster manifest, chart or its values, service unit, reverse-proxy or web-server configuration placed in front of it, or an install or deploy script?',
    'It sets how and where the product runs: its image, user, ports, network exposure, mounts or environment.',
    "Settings or templates that the product's own code reads or renders, build scripts that only compile, the setup of a development or test environment (local dependency services, a developer image), example values, CI workflows, or documentation of deployment."
  ),
  [OBSERVABILITY_ROLE]: roleQuestion(
    "Does this file produce or export the product's operational record: logging setup or log writers, an audit trail, metrics, tracing, telemetry export, or health and status endpoints?",
    'Recording or exporting what the product does is what this file is for.',
    'Code that only calls a logger or counter in passing, error messages, an analytics snippet in a browser page, or a test.'
  ),
  [BUILD_RELEASE_ROLE]: roleQuestion(
    'Does this file build, package or release the product: a build script or makefile, compiler or bundler configuration, code generation, a package specification or dependency manifest, or a release script?',
    'It runs, or configures, the steps that turn the source into what is shipped.',
    "The product's runtime code, the settings the running product reads, CI workflows that only run tests, or documentation of the build."
  ),
  [ARCHITECTURE_DOCS_ROLE]: roleQuestion(
    "Is this file documentation that explains the product's components, how they connect, how it is deployed or configured, or its security posture: a README, a security policy, an architecture, design or deployment guide?",
    'It explains the product as a whole or a component of it to a reader.',
    'Code and its comments, an API reference that lists endpoints or functions, a changelog, a guide to a single feature for end users, a contribution or style guide, a licence, or documentation of another project.'
  ),
};

/**
 * One attribute of every text file, a choice since its answers exclude each other: where its code
 * runs, so browser and build code drop out of the review's rounds however many roles they hold (a
 * browser page that defines front-end routes is not where requests are served).
 */
export const FILE_ATTRIBUTE_QUESTIONS: Questions = {
  [RUNS_IN]: {
    type: 'choice',
    instructions:
      "Where does this file's code run? For a file that is not code, answer for the program that reads it. Judge from its content and its path.",
    criteria: {
      [RUNS_IN_SERVER]:
        "In the product's own running process: a server, gateway, daemon, worker or command-line tool, or a library inside the program that imports it. A settings file that process reads, and a file that defines how the process is deployed and run (a container image, a cluster manifest), count here.",
      [RUNS_IN_CLIENT]:
        "On the caller's side of the network: a page, script, style or component that runs in a web browser, a mobile or desktop app, or a client SDK that calls the product's server.",
      [RUNS_IN_BUILD]:
        'Only while the product is built, generated, tested or released: build scripts and makefiles, code generators, compiler or bundler configuration, packaging and release tooling, test code.',
    },
  },
};

/**
 * The questions every text file is asked once, in one request: does it hold a secret, which roles
 * it holds, and where it runs and what it serves. One request, since the decision model charges
 * for its input and the input is the file.
 */
export const FILE_SWEEP_QUESTIONS: Questions = {
  ...SECRET_QUESTION,
  ...ARCHITECTURE_ROLE_QUESTIONS,
  ...FILE_ATTRIBUTE_QUESTIONS,
};

export function designSystem(maxPackets: number): string {
  return `You design the work split for a static security audit of one repository. Several
auditor agents run in parallel, one per packet; each starts from its packet's most important
files, loads the rest of the packet on demand, and reports vulnerabilities. You only design the
packets; you do not look for vulnerabilities yourself.

Rules:
- Group by attacker goal and trust boundary (for example: authorization and ownership of user
  data, authentication and sessions, file handling, outbound requests, rendering/XSS,
  administration), not by directory. A route file belongs with the controls that should protect it.
- Design as many packets as the repository's distinct attacker goals need, at most ${maxPackets}.
  A packet may hold many files: its auditor reads the important ones and loads the rest on
  demand. Do not merge unrelated concerns to save packets, and do not split one concern into
  several packets.
- List at most ${MAX_SEEDS} seed_review_files (the files that certainly belong) and ${MAX_CONTEXT}
  context_files (shared helpers the packet's code depends on, read only to understand a call or a
  control) per packet. A classifier asks of every other file, packet by packet, whether it meets
  membership_criteria; a file can belong to several packets.
- Write membership_criteria so that a classifier that sees ONE file at a time, and nothing else,
  can decide whether that file belongs in the packet. Describe what the file's code does, not
  its path.
- Ground the packets in the architecture review (section 0 of the digest) when there is one: every
  trust boundary and sensitive resource it names should be the concern of at least one packet, and
  a packet's perspective names the boundaries it covers.
- A packet's attackers are every one of the review's attacker capabilities that reaches the
  boundary its code guards, each by what it holds and lacks as the review writes it, never by
  whether a control stops it (that is the auditor's question), and entering through that gate (for
  example "a tenant holding a virtual key, through the inference surface"; for an authentication
  boundary, also the holder of a captured credential or signed request, when the review lists one).
  Never invent an actor the review does not list: when the review says a surface is reachable only
  by the administrator, its packet's attackers are outside callers trying to pass that gate, not a
  tenant already inside it. The operator who writes the configuration, loads modules or supplies
  plugin code is not a packet's attacker: code that only the operator's configuration reaches is
  audited for what an outside caller can make it do. Except where the code itself restricts what
  the author of a configuration may do (a sandbox for supplied code, a role or workspace check on
  the configuration API, the calls a plugin server is brokered): there, that author without the
  host's authority is the attacker at that restriction, when the review lists one.
- Every trust boundary of the review needs a packet whose seed_review_files hold one of the files
  it cites.
- A helper reviewing many controls at once reviews each one less. When one concern holds more than
  about six of the review's trust boundaries, split it by mechanism (for authentication: by
  credential type); this overrides "do not split one concern". When the boundaries do not fit the
  packets, spread them evenly.
- A packet's id is a short slug naming its concern (credential-plugins, mail-proxy-auth), never a
  number.
Return JSON: {"packets": [{"id", "perspective", "attackers": [strings], "seed_review_files", "context_files",
"membership_criteria"}]}`;
}

export function tokens(text: string): number {
  return Math.ceil(text.length / CHARS_PER_TOKEN);
}

export interface Entry {
  qn: string;
  path: string;
  line: number;
  how: 'function' | 'file';
  p: number;
  /** `[p=0.92] <the handler's first line>` */
  text: string;
}

export interface SecretWindow {
  path: string;
  start: number;
  end: number;
}

export interface Packet {
  id: string;
  perspective: string;
  /** The review's attacker capabilities that reach the boundary the packet's code guards. */
  attackers: string[];
  seeds: string[];
  criteria: string;
  context: string[];
}

/** One packet as the briefing renders it: one helper each. */
export interface PacketSpec {
  id: string;
  perspective: string;
  attackers: string[];
  review: string[];
  /** The files the design named for it: first in its core. */
  seeds: string[];
  context: string[];
}

export interface Repository {
  rows: FileRow[];
  product: FileRow[];
  functions: FunctionNode[];
  calls: [string, string][];
  /** Tokens per product file. */
  tokens: Map<string, number>;
}

export interface Plan {
  /** The architecture review, when it succeeded: the scan's threat model. */
  review: Awaited<ReturnType<typeof reviewArchitecture>> | undefined;
  entries: Entry[];
  sinks: Map<string, string>;
  spec: PacketSpec[];
  /** The baseline auditor's files: those an attacker's path could run through. */
  baseline: string[];
  secretWindows: SecretWindow[];
  digest: string;
  /** The labels behind the index and the briefs (briefing.ts). */
  fileLabels: Map<string, Answers>;
  functionLabels: Map<string, Answers>;
  /** The file sweep's answers: every text file's architecture role and secret. */
  roles: Map<string, Answers>;
  entryFiles: Map<string, number>;
  /** What the hypothesis templates read, for the briefs' facts (briefing.ts). */
  hypothesisInput: HypothesisInput;
  /** The hypotheses the templates computed, for the hypothesis packets. */
  hypotheses: Hypothesis[];
  /** What the packets had to seed, and what the design left for the build to place (seedLeftOut). */
  coverage: Coverage;
}

// --------------------------------------------------------------------------- //
// 1. Per-function labels: entry points and sinks
// --------------------------------------------------------------------------- //

/** What Jev reads about a function: its code, the lines above it (decorators), the file's imports. */
export function functionStates(repo: Repository): [string, unknown][] {
  const text = new Map(repo.product.map(r => [r.path, (r.text ?? '').split('\n')]));
  const out: [string, unknown][] = [];
  for (const f of repo.functions) {
    const lines = text.get(f.path);
    if (!lines) continue;
    const body = lines.slice(Math.max(f.start - 1, 0), Math.max(f.end, f.start)).join('\n');
    out.push([
      f.qn,
      {
        path: f.path,
        function: f.qn,
        imports: lines.slice(0, 40).join('\n'),
        decorators: lines.slice(Math.max(f.start - 4, 0), Math.max(f.start - 1, 0)).join('\n'),
        code: body.slice(0, MAX_FUNCTION_CHARS),
      },
    ]);
  }
  return out;
}

/**
 * Functions Jev calls entry points, plus files Jev calls entry points where no function is.
 *
 * The file-level case is real, not a fallback: a file-based router (a Next.js page, a PHP
 * script), an inline arrow handler the graph does not name, or a registration-only module has
 * its entry point in the file, not in a named function. Those get line 1 and qn = path.
 */
export function entryPoints(
  repo: Repository,
  functionLabels: Map<string, Answers>,
  fileLabels: Map<string, Answers>
): Entry[] {
  const lines = new Map(repo.product.map(r => [r.path, (r.text ?? '').split('\n')]));
  const out: Entry[] = [];
  const filesWithEntry = new Set<string>();
  for (const f of repo.functions) {
    const p = noul(functionLabels.get(f.qn), 'entry_point');
    const fileLines = lines.get(f.path);
    if (p < ENTRY_P || !fileLines) continue;
    const first = f.start >= 1 ? (fileLines[f.start - 1] ?? '').trim().slice(0, 120) : '';
    out.push({
      qn: f.qn,
      path: f.path,
      line: f.start,
      how: 'function',
      p,
      text: `[p=${p.toFixed(2)}] ${first}`,
    });
    filesWithEntry.add(f.path);
  }
  for (const [path, answers] of fileLabels) {
    const p = noul(answers, 'entry_point');
    if (p < ENTRY_P || filesWithEntry.has(path)) continue;
    const first =
      (lines.get(path) ?? [])
        .find(l => l.trim())
        ?.trim()
        .slice(0, 120) ?? '';
    out.push({ qn: path, path, line: 1, how: 'file', p, text: `[p=${p.toFixed(2)}] ${first}` });
  }
  return out.sort((a, b) => (a.path === b.path ? a.line - b.line : a.path < b.path ? -1 : 1));
}

/**
 * Function -> the sensitive operation it performs: the ends of the entry-to-sink chains.
 * Rendering is left out: every UI component renders, so as an end it marks nothing.
 */
export function sinkFunctions(functionLabels: Map<string, Answers>): Map<string, string> {
  const out = new Map<string, string>();
  for (const [qn, answers] of functionLabels) {
    const kind = choice(answers, 'sink');
    if (countsAsSink(kind)) out.set(qn, kind);
  }
  return out;
}

// --------------------------------------------------------------------------- //
// 3. Secret windows
// --------------------------------------------------------------------------- //

/**
 * Line windows that may hold an embedded secret, in files `whole` does not hold.
 *
 * Asked per file over every text file, because codex-security wants credentials in
 * configuration, tests, documentation and inactive code found too; a flagged file is then asked
 * again per WINDOW_LINES-line window, so the baseline auditor reads a few windows instead of a
 * whole test file or blog post.
 */
export async function secretWindows(
  client: CynosDecisions,
  rows: FileRow[],
  whole: Set<string>,
  /** The file sweep's answers: whether each file holds a secret. */
  answers: Map<string, Answers>,
  log: (message: string) => void
): Promise<SecretWindow[]> {
  const files = rows.filter(r => r.text !== undefined);
  const windows: SecretWindow[] = [];
  const items: [string, unknown][] = [];
  const spans = new Map<string, [string, number, number, number]>();
  for (const r of files) {
    if (whole.has(r.path) || noul(answers.get(r.path), 'embedded_secret') < SECRET_P) continue;
    const lines = (r.text ?? '').split('\n');
    if (lines.length <= WINDOW_LINES * 1.5) {
      windows.push({ path: r.path, start: 1, end: Math.max(lines.length, 1) });
      continue;
    }
    for (let a = 0; a < lines.length; a += WINDOW_LINES) {
      const b = Math.min(a + WINDOW_LINES, lines.length);
      const key = `${r.path}:${a + 1}`;
      items.push([
        key,
        { path: r.path, lines: `${a + 1}-${b}`, content: lines.slice(a, b).join('\n') },
      ]);
      spans.set(key, [r.path, a + 1, b, lines.length]);
    }
  }
  const { answers: windowAnswers } = await askMany(client, items, SECRET_QUESTION, log);
  // Adjacent flagged windows of one file merge; each keeps a few lines of context either side.
  const flagged = [...windowAnswers]
    .filter(([, a]) => noul(a, 'embedded_secret') >= SECRET_P)
    .map(([key]) => spans.get(key) as [string, number, number, number])
    .sort((x, y) => (x[0] === y[0] ? x[1] - y[1] : x[0] < y[0] ? -1 : 1));
  const merged: SecretWindow[] = [];
  for (const [path, a0, b0, n] of flagged) {
    const a = Math.max(a0 - WINDOW_PAD, 1);
    const b = Math.min(b0 + WINDOW_PAD, n);
    const last = merged[merged.length - 1];
    if (last && last.path === path && a <= last.end + 1) last.end = Math.max(last.end, b);
    else merged.push({ path, start: a, end: b });
  }
  return [...windows, ...merged].sort((x, y) =>
    x.path === y.path ? x.start - y.start : x.path < y.path ? -1 : 1
  );
}

// --------------------------------------------------------------------------- //
// 4. The digest and the packet design
// --------------------------------------------------------------------------- //

/** Functions that at least two entry points reach within two calls, by count then name. */
export function callGraphHubs(
  entries: Entry[],
  functions: FunctionNode[],
  calls: [string, string][]
): [string, number, string][] {
  const out = new Map<string, Set<string>>();
  for (const [a, b] of calls) if (a !== b) out.set(a, (out.get(a) ?? new Set()).add(b));
  const loc = new Map(functions.map(f => [f.qn, f]));
  const entryQns = new Set(entries.map(e => e.qn).filter(qn => loc.has(qn)));
  const reach = new Map<string, number>();
  for (const h of entryQns) {
    const seen = new Set(out.get(h) ?? []);
    for (const b of [...seen]) for (const c of out.get(b) ?? []) seen.add(c);
    for (const s of seen) if (!entryQns.has(s)) reach.set(s, (reach.get(s) ?? 0) + 1);
  }
  // A call can name a class or an unresolved symbol; only functions with a location are hubs.
  // Ties sort by name, so the digest is the same on every build of one snapshot.
  return [...reach]
    .filter(([qn, n]) => n >= 2 && loc.has(qn))
    .sort((x, y) => y[1] - x[1] || (x[0] < y[0] ? -1 : 1))
    .slice(0, MAX_HUBS)
    .map(([qn, n]) => [qn, n, (loc.get(qn) as FunctionNode).path]);
}

/**
 * The designer's input: identity, route table, hubs, one card per product file. The cards carry
 * every file's labels, so the digest holds no separate list of files to place: a list of the
 * files that decide access or run code and that the review names nowhere was one once, with a rule
 * that each be a seed. On a large repository that was more files than every brief together
 * prints, and each product file reaches a packet through the membership classifier anyway, where
 * its own labels rank it into the brief (briefing.ts).
 */
export function digest(
  repo: Repository,
  entries: Entry[],
  hubs: [string, number, string][],
  fileLabels: Map<string, Answers>,
  functionLabels: Map<string, Answers>
): string {
  const parts = ['## 1. Identity'];
  for (const name of ['README.md', 'README.rst', 'README', 'SECURITY.md']) {
    const row = repo.rows.find(r => r.path === name);
    if (row?.text !== undefined) parts.push(`### ${name}\n${row.text.slice(0, 6000)}`);
  }
  for (const r of repo.rows)
    if (MANIFESTS.has(basename(r.path)) && r.text && r.path.split('/').length <= 2)
      parts.push(`### ${r.path}\n${r.text.slice(0, 3000)}`);
  parts.push('## 2. Route table (entry point, handler, [entry-point probability] first line)');
  for (const e of entries.slice(0, MAX_ROUTES_IN_DIGEST))
    parts.push(`${e.path}:${e.line}  ${e.qn}  ${e.text}`);
  if (entries.length > MAX_ROUTES_IN_DIGEST)
    parts.push(`... ${entries.length - MAX_ROUTES_IN_DIGEST} more entry points not shown`);
  parts.push('## 3. Call-graph hubs (function, entry points reaching it within 2 calls, file)');
  for (const [qn, n, path] of hubs) parts.push(`${qn}  ${n}  ${path}`);
  parts.push(
    '## 4. File cards\npath | ~tokens | top functions | E=entry point I=untrusted input G=access control | most common sink of its functions'
  );
  const entryFiles = new Set(entries.map(e => e.path));
  const byFile = new Map<string, FunctionNode[]>();
  for (const f of [...repo.functions].sort((a, b) => a.start - b.start))
    byFile.set(f.path, [...(byFile.get(f.path) ?? []), f]);
  for (const r of repo.product) {
    const a = fileLabels.get(r.path);
    const codes =
      (entryFiles.has(r.path) ? 'E' : '-') +
      (noul(a, 'untrusted_input') >= 0.5 ? 'I' : '-') +
      (decidesAccess(a) ? 'G' : '-');
    const sinks = new Map<string, number>();
    for (const f of byFile.get(r.path) ?? []) {
      const kind = choice(functionLabels.get(f.qn), 'sink');
      if (kind !== 'none') sinks.set(kind, (sinks.get(kind) ?? 0) + 1);
    }
    const sink = [...sinks].sort((x, y) => y[1] - x[1])[0]?.[0] ?? '';
    const names = (byFile.get(r.path) ?? [])
      .slice(0, 6)
      .map(f => f.qn.split('.').pop())
      .join(',');
    parts.push(`${r.path} | ~${repo.tokens.get(r.path) ?? 0} | ${names} | ${codes} | ${sink}`);
  }
  return parts.join('\n');
}

/**
 * The design's packets, checked: every packet needs membership criteria, and the design needs at
 * least one seed that is a product file (the model sometimes answers with well-formed but empty
 * JSON: one packet, seed files given as numbers). Seeds that are not product files are dropped;
 * ids become unique slugs because they name files and helpers.
 *
 * No packet owns the controls an application lacks as a whole (rate limiting, CORS, security
 * headers). One did, and every other brief said "reported by packet X; do not report them here":
 * on one gateway the owner was a session plugin's packet, so the packet holding the admin API's CORS
 * filter was told to stay silent about it. A packet's perspective and attackers decide what it
 * reports.
 */
export function checkedDesign(design: unknown, maxPackets: number, product: Set<string>): Packet[] {
  const raw = ((design as { packets?: unknown[] } | null)?.packets ?? []).slice(0, maxPackets);
  const seen = new Set<string>([BASELINE]);
  const packets: Packet[] = [];
  for (const item of raw) {
    const p = (item ?? {}) as Record<string, unknown>;
    const files = (key: string, max: number): string[] =>
      (Array.isArray(p[key]) ? (p[key] as unknown[]) : [])
        .filter((f): f is string => typeof f === 'string')
        .map(f => f.replace(/^\.\//, ''))
        .filter(f => product.has(f))
        .slice(0, max);
    const criteria = p['membership_criteria'];
    if (typeof criteria !== 'string' || !criteria.trim())
      throw new Error(`packet ${JSON.stringify(p['id'])} has no membership criteria`);
    let id =
      String(p['id'] ?? '')
        .toLowerCase()
        .replace(/[^a-z0-9]+/g, '-') // one dash per run, so at most one at each end
        .replace(/^-|-$/g, '')
        .slice(0, 48) || `packet-${packets.length + 1}`;
    while (seen.has(id)) id += '-x';
    seen.add(id);
    packets.push({
      id,
      perspective: String(p['perspective'] ?? ''),
      attackers: (Array.isArray(p['attackers']) ? (p['attackers'] as unknown[]) : []).filter(
        (a): a is string => typeof a === 'string' && Boolean(a.trim())
      ),
      seeds: files('seed_review_files', MAX_SEEDS),
      criteria,
      context: files('context_files', MAX_CONTEXT),
    });
  }
  if (!packets.length) throw new Error('the design has no packets');
  if (!packets.some(p => p.seeds.length))
    throw new Error('no seed file of the design is a product file');
  return packets;
}

/** What the packets had to seed, and what of it the build placed (seedLeftOut). */
export interface Coverage {
  /** Trust boundaries of the review. */
  boundaries: number;
  /** Boundaries no packet seeded a cited file of: the file, and the packet the build gave it. */
  placed: { file: string; packet: string }[];
}

/** How many leading directories two paths share. */
function sharedDirectories(x: string, y: string): number {
  const a = x.split('/').slice(0, -1);
  const b = y.split('/').slice(0, -1);
  let n = 0;
  while (n < a.length && n < b.length && a[n] === b[n]) n += 1;
  return n;
}

/**
 * Seeds what the design left out. The designer is told that every boundary of the review needs a
 * packet, but its reply is a model's: one design left nine boundaries with no file among any
 * packet's seeds, and then no helper starts from the code that boundary names.
 *
 * `required` is one group of files per boundary: the files it cites, any one of them seeded
 * being enough. A group no packet seeds gets its first file
 * added to the packet whose seeds lie nearest by directory, the one with fewer seeds on a tie.
 * That is a guess at the right packet, so each placement is reported (coverageLine).
 */
export function seedLeftOut(
  designed: Packet[],
  required: string[][]
): { packets: Packet[]; placed: { file: string; packet: string }[] } {
  const packets = designed.map(p => ({ ...p, seeds: [...p.seeds] }));
  const seeded = new Set(packets.flatMap(p => p.seeds));
  const placed: { file: string; packet: string }[] = [];
  for (const group of required) {
    const file = group[0];
    if (file === undefined || group.some(f => seeded.has(f))) continue;
    const near = (p: Packet): number =>
      Math.max(0, ...p.seeds.map(s => sharedDirectories(s, file)));
    const [nearest] = [...packets].sort(
      (x, y) => near(y) - near(x) || x.seeds.length - y.seeds.length
    );
    if (!nearest) continue;
    nearest.seeds.push(file);
    seeded.add(file);
    placed.push({ file, packet: nearest.id });
  }
  return { packets, placed };
}

/**
 * One strong-model call designs the packets; a reply that fails the check is retried. The call goes
 * to cynos with router and judge off, like the architecture review's own calls.
 */
export async function designPackets(
  model: ReviewModel,
  text: string,
  maxPackets: number,
  product: Set<string>,
  log: (message: string) => void
): Promise<Packet[]> {
  let problem = '';
  for (let attempt = 1; attempt <= DESIGN_ATTEMPTS; attempt++) {
    const raw = await model.chatJson(
      DESIGN_MODEL,
      designSystem(maxPackets),
      `Repository digest follows.\n\n${text}`
    );
    try {
      return checkedDesign(JSON.parse(raw), maxPackets, product);
    } catch (error) {
      problem = error instanceof Error ? error.message : String(error);
      log(`packet design attempt ${attempt} rejected: ${problem}`);
    }
  }
  throw new Error(`no usable packet design after ${DESIGN_ATTEMPTS} attempts: ${problem}`);
}

// --------------------------------------------------------------------------- //
// 5-6. Membership and assembly
// --------------------------------------------------------------------------- //

/** The membership question that asks about one packet: a name Jev's answers can be keyed by. */
export const memberQuestion = (id: string): string => `in_${id.replace(/[^a-z0-9]/g, '_')}`;

/**
 * One yes/no question per packet. A single "which packet fits best" choice gave every file one
 * perspective: oauth2/discovery.go is OAuth code that makes outbound requests, went only to the
 * inbound OAuth packet, and its SSRF never reached the outbound reviewer. Asked per packet, a file
 * joins every packet whose criteria it meets.
 */
export function membershipQuestions(packets: Packet[]): Questions {
  return Object.fromEntries(
    packets.map(p => [
      memberQuestion(p.id),
      {
        type: 'noul',
        instructions: `Does this file belong in this review packet? Judge from what its code does. The packet: ${p.criteria}`,
        criteria: {
          true: 'The file meets the packet description.',
          false: 'The file does not meet the packet description.',
        },
      },
    ])
  );
}

/**
 * Review sets per packet.
 *
 * Each file joins every packet it meets at MEMBER_P or more. A file that meets none goes to the
 * packet it is likeliest to belong to, and a file with no usable answer to the smallest packet,
 * so every product file is reviewed. Seed files are always in their packet.
 */
export function assignFiles(
  packets: Packet[],
  member: Map<string, Answers>,
  filesTokens: Map<string, number>
): Map<string, Set<string>> {
  const review = new Map(packets.map(p => [p.id, new Set(p.seeds)]));
  const size = (id: string): number =>
    [...(review.get(id) ?? [])].reduce((sum, f) => sum + (filesTokens.get(f) ?? 0), 0);
  for (const path of filesTokens.keys()) {
    const answers = member.get(path);
    const ranked = packets
      .map(p => [p.id, noul(answers, memberQuestion(p.id))] as [string, number])
      .sort((x, y) => y[1] - x[1]);
    let chosen = ranked.filter(([, p]) => p >= MEMBER_P).map(([id]) => id);
    if (!chosen.length && (ranked[0]?.[1] ?? 0) > 0) chosen = [ranked[0]?.[0] as string];
    if (!chosen.length && ![...review.values()].some(files => files.has(path)))
      chosen = [packets.map(p => p.id).sort((x, y) => size(x) - size(y))[0] as string];
    for (const id of chosen) review.get(id)?.add(path);
  }
  return review;
}

/** The packets as the briefing renders them, each with its review set. */
export function packetSpec(packets: Packet[], review: Map<string, Set<string>>): PacketSpec[] {
  return packets
    .map(p => {
      const files = [...(review.get(p.id) ?? [])].sort();
      return {
        id: p.id,
        perspective: p.perspective,
        attackers: p.attackers,
        review: files,
        seeds: p.seeds,
        context: p.context.filter(c => !files.includes(c)),
      };
    })
    .filter(s => s.review.length);
}

// --------------------------------------------------------------------------- //
// The plan
// --------------------------------------------------------------------------- //

/**
 * The inventory, with each data file the file sweep gives a role in the architecture made the
 * product file its name makes it.
 *
 * The inventory sets a long configuration or SQL file aside as a dump by its length alone
 * (inventory.ts DATA_MAX_LINES): right for a translation table or seed data, wrong for a
 * 2,500-line release pipeline, a Helm chart's values or a schema with credential columns. Length
 * cannot tell them apart; the sweep's roles can, since a dump gets none. So the data files are
 * swept first, before anything reads the product files:
 *
 *   locales/en.json            no role                       stays data
 *   .github/workflows/ci.yml   ci_workflow, runs:build       config: a CI workflow
 *   helm/values.yaml           deployment                    config
 *
 * The full sweep sends the same requests later, so the cache answers them.
 */
export async function withRoleFiles(
  client: Pick<CynosDecisions, 'decide'>,
  rows: FileRow[],
  log: (message: string) => void
): Promise<FileRow[]> {
  const data = rows.filter(r => r.kind === 'data' && r.text !== undefined);
  if (!data.length) return rows;
  const { answers } = await askMany(
    client,
    data.map(r => [r.path, { path: r.path, content: r.text }] as [string, unknown]),
    FILE_SWEEP_QUESTIONS,
    log
  );
  const promoted = new Map(
    data.flatMap(r => {
      const row = hasArchitectureRole(answers.get(r.path)) ? asProduct(r) : undefined;
      return row ? [[r.path, row] as const] : [];
    })
  );
  if (promoted.size)
    log(
      `${promoted.size} data files have a role in the architecture, reviewed as product files: ${[...promoted.keys()].slice(0, 8).join(', ')}${promoted.size > 8 ? ', ...' : ''}`
    );
  return rows.map(r => promoted.get(r.path) ?? r);
}

/** Every label of a whole repository: what the architecture review and the packet design read. */
export interface RepositoryLabels {
  functionLabels: Map<string, Answers>;
  fileLabels: Map<string, Answers>;
  /** The file sweep's answers: every text file's architecture role and secret. */
  roles: Map<string, Answers>;
  entries: Entry[];
  sinks: Map<string, string>;
  /** Files with at least one entry point, and how many. */
  entryFiles: Map<string, number>;
}

/**
 * Steps 1-3's labels of every function and file: a full scan's, and a diff's that has no stored
 * threat model and reviews the whole repository itself (diff.ts buildThreatModel).
 *
 * Jev's answers are cached by exactly what a request sends (cache.ts), so both ask through this
 * one function: a diff that sends a full scan's requests is answered from the full scan's cache
 * for every file the change left alone.
 */
export async function labelRepository(
  client: CynosDecisions,
  repo: Repository,
  log: (message: string) => void
): Promise<RepositoryLabels> {
  const fileItems = repo.product.map(
    r => [r.path, { path: r.path, content: r.text }] as [string, unknown]
  );

  // 1. Per-function labels; entry points are trusted only when most were answered. Then the
  // hypothesis templates' follow-up questions, each of the functions whose answers make it matter.
  const states = functionStates(repo);
  const { answers: functionLabels, failed } = await askMany(
    client,
    states,
    { ...FUNCTION_QUESTIONS, ...decisionQuestions(HYPOTHESIS_QUESTIONS.filter(q => !q.askIf)) },
    log
  );
  if (states.length && failed / states.length > MAX_FAILED_SHARE)
    throw new Error(`Jev could not label ${failed} of ${states.length} functions`);
  for (const q of HYPOTHESIS_QUESTIONS.filter(q => q.askIf)) {
    const asked = states.filter(([qn]) => q.askIf?.(functionLabels.get(qn)));
    const { answers } = await askMany(client, asked, decisionQuestions([q]), log);
    for (const [qn, a] of answers) functionLabels.set(qn, { ...functionLabels.get(qn), ...a });
  }
  // 2. Per-file labels.
  const { answers: fileLabels } = await askMany(client, fileItems, FILE_QUESTIONS, log);
  const entries = entryPoints(repo, functionLabels, fileLabels);
  const sinks = sinkFunctions(functionLabels);
  log(
    `${entries.length} entry points, ${sinks.size} sink functions ($${client.cost.toFixed(4)} so far)`
  );

  // 3. The file sweep: every text file's architecture role and whether it holds a secret.
  const { answers: roles } = await askMany(
    client,
    repo.rows
      .filter(r => r.text !== undefined)
      .map(r => [r.path, { path: r.path, content: r.text }] as [string, unknown]),
    FILE_SWEEP_QUESTIONS,
    log
  );
  const entryFiles = new Map<string, number>();
  for (const e of entries) entryFiles.set(e.path, (entryFiles.get(e.path) ?? 0) + 1);
  return { functionLabels, fileLabels, roles, entries, sinks, entryFiles };
}

/** Steps 1-7 for one repository; `maintained` is the repository's own threat model, if any. */
export async function planScan(
  client: CynosDecisions,
  cynos: ReviewModel,
  repo: Repository,
  log: (message: string) => void,
  maintained?: { path: string; text: string },
  agent?: AgentPlan,
  maxPackets = MAX_PACKETS
): Promise<Plan> {
  const fileItems = repo.product.map(
    r => [r.path, { path: r.path, content: r.text }] as [string, unknown]
  );
  const progress = (step: string): void => log(`${step} ($${client.cost.toFixed(4)} so far)`);

  // 1-3. Every function's and file's labels, and the file sweep (labelRepository). Then the
  // baseline from the attack-path answers and the secret windows, with the architecture review
  // alongside, since both read only the labels and the sweep.
  const {
    functionLabels,
    fileLabels,
    roles: sweep,
    entries,
    sinks,
    entryFiles,
  } = await labelRepository(client, repo, log);
  const baseline = [...repo.tokens.keys()]
    .sort()
    .filter(p => !fileLabels.has(p) || noul(fileLabels.get(p), 'attack_path') >= ATTACK_PATH_P);
  const [windows, review] = await Promise.all([
    secretWindows(client, repo.rows, new Set(), sweep, log),
    // The agent reads by a map of the labelled files, then, in rounds, the role files it left
    // unopened (architecture-agent.ts): every statement of the review comes from code a
    // session printed, where file cards were another model's descriptions.
    Promise.resolve()
      .then(() =>
        reviewArchitecture(
          {
            rows: repo.rows,
            product: repo.product,
            functions: repo.functions,
            fileLabels,
            functionLabels,
            roles: sweep,
            entryFiles,
            maintained,
            agent,
            cynos,
          },
          log
        )
      )
      .catch(error => {
        // The scan can run without it: the lead then writes the threat model from the briefing.
        log(
          `architecture review failed, packets are designed without it: ${error instanceof Error ? error.message : String(error)}`
        );
        return undefined;
      }),
  ]);
  progress(`baseline ${baseline.length} files, ${windows.length} secret windows`);

  // 4. Digest and packet design, grounded in the architecture review. The design is a model's
  // reply, so what must be seeded (a cited file of each boundary) is checked after it.
  const hubs = callGraphHubs(entries, repo.functions, repo.calls);
  const text =
    (review
      ? `## 0. Architecture review (verified citations)\n${renderReview(review.review)}\n\n`
      : '') + digest(repo, entries, hubs, fileLabels, functionLabels);
  const product = new Set(repo.tokens.keys());
  const designed = await designPackets(cynos, text, maxPackets, product, log);
  const boundaries = (review?.review.threatModel.trustBoundaries ?? []).map(b =>
    [...namedPaths(b, product)].filter(p => product.has(p))
  );
  const { packets, placed } = seedLeftOut(designed, boundaries);
  const covered: Coverage = { boundaries: boundaries.length, placed };
  log(coverageLine(covered));
  // 5. Membership of every product file.
  const { answers: member } = await askMany(client, fileItems, membershipQuestions(packets), log);
  // 6. Assembly: one helper per packet, however large.
  const spec = packetSpec(packets, assignFiles(packets, member, repo.tokens));
  // 7. Hypotheses, from the labels and the code graph, for the hypothesis packets.
  const hypothesisInput: HypothesisInput = {
    files: repo.rows
      .filter(r => r.text !== undefined)
      .map(r => ({ path: r.path, text: r.text as string })),
    functions: repo.functions,
    calls: repo.calls,
    labels: functionLabels,
  };
  const hypotheses = computeHypotheses(TEMPLATES, hypothesisInput);
  progress(`${spec.length} packets, ${hypotheses.length} hypotheses`);
  return {
    review,
    entries,
    sinks,
    spec,
    baseline,
    secretWindows: windows,
    digest: text,
    fileLabels,
    functionLabels,
    roles: sweep,
    entryFiles,
    hypothesisInput,
    hypotheses,
    coverage: covered,
  };
}

/** The coverage report as one log line, naming what the build had to place. */
export function coverageLine(c: Coverage): string {
  const shown = c.placed.slice(0, 8).map(p => `${p.file} -> ${p.packet}`);
  return [
    `coverage: ${c.boundaries} boundaries`,
    c.placed.length
      ? `${c.placed.length} the design seeded nowhere, placed by the build: ${shown.join(', ')}${c.placed.length > shown.length ? `, +${c.placed.length - shown.length} more` : ''}`
      : 'the design seeded a cited file of each',
  ].join('; ');
}
