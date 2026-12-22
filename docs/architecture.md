# Architecture: the knowledge base

## Purpose

The knowledge base is the scan's prepared view of a repository. A build makes it once, before the
scan starts. It gives the scan four things:

- a threat model of the product, with every statement cited to source;
- a split of the product files into packets, one helper per packet;
- a brief for each helper, with its most important files printed and the rest one command away;
- an index of every file and function with its security labels.

The scan's lead starts every helper in its first two replies. Each helper starts from its brief.

## Terms

| Term                   | Meaning                                                                                                                 |
| ---------------------- | ----------------------------------------------------------------------------------------------------------------------- |
| build                  | One construction of the knowledge base, before the scan.                                                                |
| product file           | A code, template or configuration file. Vendored, generated, test, data and documentation files are not product files; a data file is one when the file sweep gives it an architecture role. |
| decision model         | A low-cost model that answers fixed questions about one file or function, with a probability for each answer.           |
| label                  | One answer of the decision model, with its probability.                                                                 |
| file sweep             | The questions asked of every text file in one request: its architecture roles, where it runs, its secret.               |
| labelled file          | A product file outside documentation, examples and tests that has an architecture role or a security label.            |
| role file              | A labelled file of the product's side, or a CI workflow, with an architecture role the rounds list.                    |
| round                  | One session after the first: it gets the threat model so far and the role files that no session has opened.             |
| threat model           | The product's assets, trust boundaries, attackers, security objectives and assumptions, each statement cited to source. |
| threat-modelling agent | The Codex agent that writes the threat model.                                                                           |
| session                | One run of the threat-modelling agent. A threat model takes several sessions.                                           |
| trust boundary         | One entry of the threat model: an actor, the values the actor controls, the control expected there, and its conditions. |
| attacker               | One entry of the threat model: a position, what it holds, what it lacks, where it enters.                               |
| packet                 | A group of files that one helper reviews, with a perspective and its attackers.                                         |
| seed                   | A file the packet design names for a packet. A seed is always in its packet.                                            |
| baseline               | The files the baseline auditor reads: an independent second look across packets.                                        |
| brief                  | The document a helper starts from: its core files, a map, the reader and the threat model.                              |
| core                   | The files printed in full in a prompt or a brief.                                                                       |
| reader                 | The command that prints a file, a line range or a function with the file's own line numbers.                            |

## Sequence

```mermaid
sequenceDiagram
    autonumber
    participant B as Build
    participant G as Code graph
    participant J as Decision model
    participant T as Threat-modelling agent
    participant D as Design model
    participant S as Scan (lead and helpers)

    Note over B: Inventory: every file and its kind
    B->>J: each data file (file sweep): a product file when it has an architecture role
    B->>G: index the checkout
    G-->>B: functions, line ranges, calls

    rect rgba(128,128,128,0.12)
    Note over B,J: Labelling
    B->>J: each function: entry point? which sensitive operation?
    B->>J: each product file: entry point? untrusted input? access control? attack path?
    B->>J: each text file (file sweep): each architecture role? where it runs? secret?
    J-->>B: labels with probabilities
    Note over B: Derive entry points, sinks, baseline,<br/>and the labelled files
    end

    rect rgba(128,128,128,0.12)
    Note over B,T: Threat modelling
    B->>T: session 1: core evidence, index, map of the labelled files
    T-->>B: draft threat model
    loop each round, while rounds change the threat model
        B->>T: new session: the threat model so far and the unopened role files
        T-->>B: its changes to the threat model
        Note over B: Apply each change. Refuse one that drops<br/>files the session did not open
    end
    Note over B: Cut citations no session was shown. Redact secret literals.
    end

    rect rgba(128,128,128,0.12)
    Note over B,D: Packet design
    B->>D: digest: threat model, route table, hubs, file cards
    D-->>B: packets: perspective, attackers, seeds, membership criteria
    Note over B: Check the design. Seed what it left out.
    end

    rect rgba(128,128,128,0.12)
    Note over B,J: Packet file selection
    B->>J: each product file: one yes/no question per packet
    J-->>B: membership probabilities
    Note over B: Assign each file to every packet it meets
    end

    Note over B: Briefs: one per packet, the baseline brief,<br/>the hypothesis packets, the lead's index
    B->>S: knowledge base, read-only
    S-->>B: findings and the submitted threat model
```

Every model call goes through cynos with the scan's key. The key stays in the build's process and
never reaches the scan's sandbox.

## Labelling

**Purpose.** Labelling gives every function and every file a small set of security facts, in any
language and any framework. All later stages read these labels.

**Input.** The product files, every text file, and the code graph's functions.

**Long data files first.** The inventory sets a configuration or SQL file of 1,000 lines or more
aside as data by its length alone: right for a translation table or seed data, wrong for a
2,500-line release pipeline or a Helm chart's values. So the file sweep is asked of the data files
before anything else, and one it gives an architecture role on the product's side or as a CI
workflow becomes the product file its name makes it. A dump gets no role and stays data. The later
sweep of every text file sends the same requests and is answered from the cache.

**Questions.** The decision model answers each question with a probability.

| Asked of          | Question                                                                                                                                               |
| ----------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------ |
| each function     | Can an outside caller invoke it directly?                                                                                                              |
| each function     | Which sensitive operation does it perform: none, database, filesystem, execution, network, rendering or cryptography?                                  |
| each function     | The questions of the hypothesis templates.                                                                                                             |
| each product file | Does it define or register an entry point?                                                                                                             |
| each product file | Does it read data an outside caller controls?                                                                                                          |
| each product file | Does it decide who is authenticated or allowed?                                                                                                        |
| each product file | Could an attacker's path to a vulnerability run through it?                                                                                            |
| each text file    | One yes/no question per architecture role (the table below). A file holds every role it is answered yes for: several, or none.                        |
| each text file    | Where does its code run: on the product's side, in a browser or other client, or only while the product is built?                                     |
| each text file    | Does it hold a hardcoded secret?                                                                                                                       |

All the file sweep's questions about a file go in one request: the decision model charges for its
input, and the input is the file. Each role question says what counts and names the cases that
look like the role and do not.

| Role                     | The file                                                                     |
| ------------------------ | ---------------------------------------------------------------------------- |
| startup                  | starts or assembles the product's process                                    |
| server routes            | registers, on the server side, the endpoints a caller reaches                |
| CI workflow              | is a pipeline a CI or CD system runs on events: a push, a PR, a comment      |
| identity check           | establishes who a caller is: sessions, tokens, keys, signatures              |
| permission and policy    | decides what a caller may do: roles, tenancy, ownership, quotas              |
| credential handling      | issues, stores or protects keys, tokens, passwords and secrets               |
| code execution host      | loads or runs code that is not fixed in the product: plugins, sandboxes      |
| request pipeline         | builds or orders the stages each request passes                              |
| input parser             | decodes a protocol or a file format from raw input                           |
| peer protocol            | talks to other instances or processes of the same product                    |
| messaging                | takes input that is not a request: queues, schedules, webhooks, signals      |
| outbound client          | calls another system and handles its reply                                   |
| data store               | defines or accesses the product's stored data                                |
| library API              | is part of an interface the repository publishes for other projects          |
| configuration            | loads or defines the settings the running product reads                      |
| deployment               | defines how the product is installed, exposed or run                         |
| observability            | produces or exports logs, audit, metrics or traces                           |
| build and release        | builds, packages or releases the product                                     |
| architecture docs        | explains the product's components, deployment or security posture            |

A CI workflow runs only while the product is built, yet an outside party starts it (a pull
request, a comment, a dispatch payload) with the repository's secrets. So it is the one build-time
file the architecture review reads, and CI directories are not set aside with documentation and
tests. Its question names the CI systems, since the decision model sees one file and recognises a
pipeline by its system's format and path.

A file that holds a secret is asked again in 40-line windows. The baseline auditor then reads a
few windows, not the whole file.

**Derived sets.** The build derives these from the labels. No model call makes them.

| Set            | Rule                                                                                                                     |
| -------------- | ------------------------------------------------------------------------------------------------------------------------ |
| entry points   | Functions with entry-point probability 0.3 or more. A file with the label and no such function is an entry point itself. |
| sinks          | Functions that perform a sensitive operation.                                                                            |
| baseline       | Product files with attack-path probability 0.3 or more, and product files with no answer.                                |
| labelled files | Product files outside documentation, examples and tests with a role, an access-control label, an entry point or a sink. |

**Checks.**

- The build fails when more than 20% of the function questions get no answer. The entry points
  are not reliable then.
- The build stops when the decision model's cost reaches its limit.
- An architecture role counts at its own probability: 0.7 for most roles, 0.8 for credential
  handling, 0.6 for code execution host and CI workflow, 0.5 for startup, library API, deployment, build and
  release and architecture documentation. The decision model says yes with a high probability to
  a file that only touches a role's subject.

**Properties.**

- A file with only an entry point is a labelled file but not a role file. That label alone marks
  most of the core
  of a server.
- An answer is cached by its exact request. An unchanged file costs nothing in the next build.

## Threat modelling

**Purpose.** Threat modelling produces the threat model: the product's assets, its trust
boundaries, its attackers, its security objectives and its assumptions. The packet design reads
it, every brief carries it, and the scan's lead submits it as the scan's threat model.

**Input.** The labels, the file sweep, the code graph, and the repository's own threat model when
it keeps one. The repository's own threat model is authoritative.

**Design.** One Codex agent writes the threat model over several sessions. It runs in a read-only
sandbox, with cynos's task routing and quality judge off and without Codex's web search tool: the
threat model describes this repository's code, and every statement in it cites that code.

1. **Core evidence.** The first prompt prints the repository's own threat model, when it keeps
   one, and its architecture documentation, up to about 5,000 tokens. It prints no code. The agent
   opens all code itself, so every line it cites is a line it chose to read.
2. **Index and reader.** The agent has an index of every file and function with its labels. The
   reader prints any file, range or function with the file's own line numbers. The agent runs
   each command in Codex's code mode, as the scan's helpers do, so that one command shows it up to
   60,000 tokens of output. With Codex's plain shell tool it was shown 10,000, and the rest was cut
   from the middle.
3. **First session.** The agent gets the core, the reader, and a map of the labelled files. The
   map lists each file with its size and labels (every role it holds, where it runs when that is
   not the product's side) and no description. The agent is told to start
   at the startup, server-routes and configuration files and to follow each flow from where input enters
   to what it reaches. What it opens is its own choice.
4. **Rounds.** After the first session, the build lists the role files that no session has
   opened. A file counts as opened when a session was shown at least half of its lines to read,
   wherever in the file they are. The lines to read are a file's labelled functions, or the whole
   file when it is an access control or has none, however long it is: the agent reads a long file
   by the functions it needs. A round lists a long file in ranges that one command prints. The
   list is ordered by role, in the order of the table below. A new session gets the threat model so far and the list. It reads the files the
   threat model needs and answers with its changes to the threat model, not with the whole of it.
   The next round lists what is still unopened.

   A round lists only files whose code runs on the product's side: a browser page that defines
   front-end routes, or a build script, is in the map and never in a round's list, and counts
   toward no role. A CI workflow is listed although it runs at build time. A file with several roles is listed once, under the first of its roles in the
   order below that is not yet covered, and once read counts toward every role it holds.

   Each listed role is covered when enough of its files are read. After that its other files
   leave the list. The agent chooses which files it reads, and no prompt names a number.

   | Role (in list order)  | Covered when                                              |
   | --------------------- | --------------------------------------------------------- |
   | startup               | all of its files are read                                 |
   | server routes         | all of its files are read                                 |
   | CI workflow           | all of its files are read                                 |
   | identity check        | all of its files are read                                 |
   | permission and policy | all of its files are read                                 |
   | credential handling   | all of its files are read                                 |
   | code execution host   | all of its files are read                                 |
   | outbound client       | half of its files are read                                |
   | data store            | 5 of its files are read, or all of them when it has fewer |
   | configuration         | 5 of its files are read, or all of them when it has fewer |
   | deployment            | 5 of its files are read, or all of them when it has fewer |

   The roles read in full are where a caller or an outside event enters, who it is taken to be, what it may do, which
   credentials the product holds and which supplied code it runs. A product has many data-store,
   configuration and deployment files that repeat one pattern (a table per entity, a manifest per
   environment), and the agent reaches the one it needs by following a value from its check. An
   outbound client is mostly one file per outside system, and one says little of another, so the
   agent reads half of them. The other roles (request pipeline, input parser, peer protocol,
   messaging, library API, observability, build and release) have no covering number: their files
   are labelled in the map, and a round lists one only when it also holds a role above.

   Every entry of the threat model the round is shown carries an identifier: its list's letter and
   its place, such as B1 for the first trust boundary or A1 for the first attacker. The answer
   holds only entries to add, under their list's name, entries to replace, each whole under its
   identifier, entries to remove, by identifier, and optionally a new summary. An empty answer is
   valid: the files fit what the threat model already says. The first session still writes the
   whole threat model. Rewritten whole every round, the answer took about half of a long review's
   time, sometimes lost entries about files the session had not read, and cut a few citations
   with each rewrite.

   The build applies the changes one at a time and refuses each bad one alone, keeping the rest:

   | A change                                                                                  | Is refused |
   | ----------------------------------------------------------------------------------------- | ---------- |
   | Names an identifier the threat model does not hold                                        | Always     |
   | Is not of the right type, or names a list that does not exist                             | Always     |
   | Adds or replaces a trust boundary or attacker not in its form                             | Always     |
   | Adds an entry the list already holds                                                      | Always     |
   | Both replaces and removes one entry                                                       | Both ways  |
   | Removes or replaces an entry, and so leaves a file the session did not open cited nowhere | Always     |

   The last rule keeps what the session has no evidence against. A citation carried into another
   entry still counts, so a merge is taken. An update's rounds, over the changed files, answer the
   same way.

   A diff scan updates the stored threat model only when a changed file is one it rests on: a file
   it cites, a file of the product's side or a CI workflow with a role the rounds list, architecture
   documentation, or a file with an entry point, an access control or a sensitive operation. A
   role the rounds do not list, or a browser file's, does not count: most files hold one, and a
   gate that opens for most changes gates nothing. A change to a helper the threat model never
   mentions leaves it as it is.

5. **Citations.** The build cuts every citation of a line that no session was shown.
   What a session was shown is taken from Codex's record of the session, not from what its
   commands printed: a line Codex cut from an output does not count, and neither do the lines
   after a cut up to the next file's header, since the cut may have taken the header that names
   their file.
6. **Secrets.** The build replaces every quoted literal that appears on a secret-bearing source
   line.

**The form of an entry.**

- A trust boundary has five parts:
  `<actor> -> <component>. Crosses: <...>. Expected: <...>. Depends on: <...>. <citations>`
- An attacker has four parts:
  `<who, by position>. Holds: <...>. Lacks: <...>. Enters at: <...>. Gains if a boundary fails: <...>`
- "Expected" states what the actor must not get, as the product's design allows it. It does not
  state what the check does, and it does not state that the check holds.
- "Depends on" states the conditions that decide whether the control applies and whom it
  believes, each with its default.
- "Holds" and "Lacks" state possession and position only.
- There is one attacker per position, not per component and not per kind of credential. The
  holder of a captured request is one attacker for every credential the product accepts.
- The threat model reports no vulnerability and clears none.

**Checks.**

| Check                                                                   | On failure                                                                               |
| ----------------------------------------------------------------------- | ---------------------------------------------------------------------------------------- |
| A session's final message is the threat model, or a round's its changes | The same session is asked once more. If it still cannot be read, the round is not taken. |
| A round's change keeps what its session did not open                    | The build refuses that change and takes the others.                                      |
| A citation is on a line a session was shown                             | The build cuts the citation to the file.                                                 |
| A round's session succeeds                                              | The rounds end. The threat model before that session stands.                             |

**When the rounds end.** The progress of a round is the number of files it read that a trust
boundary or an attacker of its revision cites, and none cited before. The packet design and the
helpers work from those two lists, so a file cited only in the assets, objectives or assumptions
does not count, and neither does an entry that is only reworded. The build records both of those
numbers beside the progress, and keeps each round's version of the threat model.

- A round is low when its progress is under 3 files, or under a quarter of the best round's.
- While a role is uncovered, low rounds do not end the rounds. A role is covered when every file
  of it is read, or the part of it that the table above gives.
- Once every role is covered, the rounds end after 2 low rounds in a row.
- A round whose answer is not taken is passed over: it is not a low round, and it does not break
  a run of low rounds. Its answer was lost, which shows nothing about progress.
- The rounds end when 2 rounds in a row read none of the listed files, because the next round
  would get the same list. One such round does not end them: a session can spend its turns
  revising entries without opening a listed file, and the next session, which starts anew, reads.
- The rounds end when every role is covered, since nothing is then left to list.
- The build records each round: files listed, files read, progress, entries changed, the changes
  added, replaced, removed and refused (with why), and seconds.

The list is in role order, so later rounds read less central files and progress falls. With the
covering numbers above, a review whose roles are all covered has nothing left to list, so today the
low-round rule decides nothing. It would apply if a role's covering number were set below its
files. What ends a long review in practice is the time limit, and the build then reports each
role that stayed uncovered.

**Limits.**

- One session stops after 20 minutes.
- All sessions together get 20 minutes, plus 1 minute for every 25 files the rounds have to list
  after the first session, up to 45 minutes. A round that this time would cut short is not started.
- One command prints about 3,000 lines. The reader then names the files it did not print, and the
  agent asks for them next. A file it has started it prints to its end, so a command prints under
  4,500 lines, which fits the 60,000 tokens Codex shows: about 5,000 lines of source. The agent is
  told that each command is costly and to read as many files as it can in one.
- The build reports, for each role, how many of its files were read. A role that stays under its
  covering number is reported and does not add a round.

**Degraded modes.**

- The agent returns no threat model: model calls over an evidence pack write it. A large pack is
  split into parts, and the parts are combined.
- Threat modelling fails completely: the packets are designed without a threat model. The scan's
  lead then writes the threat model from the briefs.

**Properties.**

- A round offers files; it does not assign them. Which files the threat model needs is the
  agent's judgement, as is what the threat model says of a file.
- A round may restructure the threat model and does not have to add to it. One more file of a
  pattern that an entry already describes joins that entry.
- A file with only an entry point or a sensitive operation is in the map and not in a round's
  list. A helper reviews each such file.
- No list in the threat model has a length limit or a target.
- An optional further pass tests each written trust boundary against the code, 8 at a time. It is
  off by default.

## Packet design

**Purpose.** Packet design splits the product files by attacker goal and trust boundary, so each
helper reviews one concern with the attackers that reach it.

**Input: the digest.**

| Section | Content                                                                                   |
| ------- | ----------------------------------------------------------------------------------------- |
| 0       | The threat model, with its checked citations.                                             |
| 1       | Identity: the README, the security policy, the top-level manifests.                       |
| 2       | The route table: each entry point with its handler and first line.                        |
| 3       | Call-graph hubs: functions that several entry points reach within two calls.              |
| 4       | File cards: one line per product file with its size, top functions, labels and main sink. |

**Design.**

1. One call to the design model returns the packets. Each packet has an id, a perspective, its
   attackers, its seed files, its context files and its membership criteria.
2. The build checks the reply. A reply that fails is asked again, 3 attempts in total.
3. The build seeds what the design left out: one cited file of each trust boundary.

The digest has no list of files that the threat model did not name. Every product file reaches
a packet through packet file selection, and its own labels rank it into the brief. The file cards
give the designer each file's labels.

**Rules of a design.**

- Packets group by attacker goal and trust boundary, not by directory. A route belongs with the
  control that protects it.
- There are as many packets as the repository's attacker goals need, at most 16.
- A packet names at most 15 seed files and 10 context files.
- Membership criteria describe what a file's code does, not its path. A classifier that sees one
  file alone can decide them.
- A packet's attackers are the threat model's attackers that reach its boundary. Each is written
  by what it holds and lacks. A packet has no actor that the threat model does not list.
- A packet seeds one cited file of every trust boundary.
- A concern with more than about six trust boundaries is split by mechanism.
- No packet owns the controls that an application lacks as a whole, such as rate limiting, CORS
  or security headers. A packet's perspective and attackers decide what it reports.
- The operator who writes the configuration is not a packet's attacker.

**Checks.**

| Check                                                           | On failure                                                                              |
| --------------------------------------------------------------- | --------------------------------------------------------------------------------------- |
| Every packet has membership criteria                            | The design is asked again.                                                              |
| At least one seed is a product file                             | The design is asked again.                                                              |
| A seed is a product file                                        | The seed is dropped.                                                                    |
| A packet id is a unique short name                              | The build rewrites it.                                                                  |
| Every trust boundary has a cited file among some packet's seeds | The build adds its first cited file to the packet whose seeds are nearest by directory. |

A placement by the build is a guess at the right packet. The build reports every placement.

**Capacity.** A scan runs up to 20 helpers at once: 16 packets, the baseline auditor and 3
hypothesis packets.

## Packet file selection

The decision model answers one yes/no question per packet for each product file: does the file
meet this packet's membership criteria? The build then assigns the files:

- A file joins every packet it meets at probability 0.5 or more. One file can be in several
  packets.
- A file that meets no packet joins the packet with its highest probability.
- A file with no usable answer joins the smallest packet.
- A seed is always in its packet.

There is one question per packet so that a file that belongs to two concerns reaches both
helpers.

## Briefs

Each packet has one brief. A brief holds:

- **The core:** the packet's most important files, printed with their own line numbers, up to
  50,000 tokens. Seeds come first, then files ranked by their labels: entry points, access control
  and sensitive operations, and the roles the rounds read in full (startup, server routes, CI
  workflow, identity check, permission and policy, credential handling, code execution host) when
  the file's code runs on the product's side or it is a CI workflow. A browser page that defines front-end routes is not
  where requests are served, so its role lifts nothing.
- **The map:** the packet's other labelled files with their labelled functions. Nothing obliges
  the helper to read them.
- **The reader** and its index, to load the rest on demand.
- **The threat model:** attackers first, then the trust boundaries. A trust boundary is printed
  as work: what the actor controls, the control to establish, and each condition as a case to
  test. The brief states that the controls are untested. Over the size limit, the entries that
  cite none of the packet's files are dropped first, so the attackers stay.

The build also writes the baseline brief (the riskiest files and the secret windows), the briefs
of the hypothesis packets, and the lead's index with one line per helper. A brief states facts
about the code. It does not say where a vulnerability is.
