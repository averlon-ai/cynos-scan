# Decisions

Decisions that shape this repository, each with its reason, so a later change can tell whether it
goes against one. Add an entry when a decision is made, newest last; change an entry only when the
decision is reversed, and say so in it.

Each entry:

```md
## <The decision, as a rule> (<YYYY-MM-DD>, #<pull request>)

<What was decided, and where it applies.>

**Why:** <the reason, and the failure or cost that settled it.>
```

## Every Codex session forwards its thinking and has no web search tool (2026-12-02, #100)

Every Codex session a run starts (the scan's lead and helpers, and the knowledge base's
architecture agent) sends `x-cy-eh-forward-reasoning: on` and starts with `web_search="disabled"`.
`CYNOS_SCAN_NO_FORWARD_REASONING=1` and `CYNOS_SCAN_WEB_SEARCH=1` turn each back, for a benchmark
or a comparison; they are not documented for users.

**Why:** cynos dropped the plain-text thinking a session sends back, so a DeepSeek session never
saw what it had thought and planned its work again every turn: one helper ran 84 minutes and 193
turns, and replaying one of its turns with the thinking forwarded cut the next turn's thinking from
about 28,600 characters to 3,000. The two settings belong together: a request that carries Codex's
web search tool has its forwarded thinking ignored upstream, and no session of 19 recorded had used
the tool, which Codex offers with external access off. A full scan of one gateway took 25 minutes
with both, against 54 before, with other changes in the same run.
