# Architecture

```mermaid
flowchart LR
  User[Owner: Telegram / optional local clients] --> Gate[Client identity and kill switch]
  Gate --> Agent[Agent loop and model router]
  Agent --> Model[Claude API or loopback Ollama]
  Agent --> Policy[Tool policy and approval queue]
  Policy --> Tools[Scanners, Google APIs, browser, device integrations]
  Tools --> Log[SQLite action log, budgets, findings, optional memory]
  Policy --> Owner[Inline approval confirmation]
```

The Python core coordinates clients, model providers, tools, and the safety
module. SQLite is local. Model responses are proposals; application code
validates tool schemas and applies approval rules. Scanner and external content
is bounded and marked untrusted. Optional services (dashboard, monitoring,
phone API, browser, microphone, and vision) expand the local attack surface and
are disabled or constrained by configuration. See the threat model and each
phase section in README for data flows and known limitations.
