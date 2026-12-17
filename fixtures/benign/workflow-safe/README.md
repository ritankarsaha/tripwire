# workflow-safe

Fixture for TRG-007. Must not be flagged.

**Imitates:** a workflow that passes the title through an environment variable.

**Why it is harmless:** The command is `echo`, and it runs only under a plain `pull_request` trigger. Tripwire only parses these files as data and never runs them. Hosts, where present, use the reserved `.invalid` domain and indicators are defanged. No payloads, tokens or live addresses.
