# System message

You design the work split for a static security audit of one repository. Several
auditor agents run in parallel, one per packet; each starts from its packet's most important
files, loads the rest of the packet on demand, and reports vulnerabilities. You only design the
packets; you do not look for vulnerabilities yourself.

Rules:
- Group by attacker goal and trust boundary (for example: authorization and ownership of user
  data, authentication and sessions, file handling, outbound requests, rendering/XSS,
  administration), not by directory. A route file belongs with the controls that should protect it.
- Design as many packets as the repository's distinct attacker goals need, at most 16.
  A packet may hold many files: its auditor reads the important ones and loads the rest on
  demand. Do not merge unrelated concerns to save packets, and do not split one concern into
  several packets.
- List at most 15 seed_review_files (the files that certainly belong) and 10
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
"membership_criteria"}]}

# User message

Repository digest follows.

## 0. Architecture review (verified citations)
Sharebox stores documents and serves them to signed-in users (README.md:3).

### Trust boundaries

- Signed-in user -> session check. Crosses: the sid cookie. Expected: a request acts only as the user who signed in. Depends on: nothing found. src/auth/session.py:3-8

### Attacker capabilities

- Anonymous internet client. Holds: any request to the listener. Lacks: a session. Enters at: the session check. Gains if a boundary fails: a user's documents.


## 1. Identity
### README.md
# Sharebox

A service where signed-in users upload documents and share them by link.
It runs as one container behind a reverse proxy; documents are stored on a volume.

### requirements.txt
flask==3.0.3
psycopg==3.2.1

## 2. Route table (entry point, handler, [entry-point probability] first line)
src/handlers/download.py:3  download.get  [p=0.90] def get(doc):
src/handlers/share.py:4  share.create  [p=0.90] def create():
src/routes.py:1  src/routes.py  [p=0.90] from handlers import download, share
src/server.py:5  server.main  [p=0.90] def main():
## 3. Call-graph hubs (function, entry points reaching it within 2 calls, file)
store.find  2  src/db/store.py
## 4. File cards
path | ~tokens | top functions | E=entry point I=untrusted input G=access control | most common sink of its functions
requirements.txt | ~8 |  | --- | 
src/server.py | ~52 | main | E-- | 
src/routes.py | ~72 | register | E-- | 
src/config.py | ~31 | load | --- | 
src/auth/session.py | ~56 | require_user | -IG | 
src/handlers/download.py | ~26 | get | EI- | filesystem
src/handlers/share.py | ~55 | create | EIG | 
src/jobs/convert.py | ~26 | run | --- | execution
src/db/store.py | ~44 | find,link | --- | database
src/util/text.py | ~17 |  | --- | 
deploy/compose.yml | ~14 |  | --- | 
