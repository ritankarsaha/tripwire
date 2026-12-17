# agent-config-hooks

Fixture for TRG-003. Must be flagged.

**Imitates:** a repository that ships a Claude Code hook and a local MCP server that run a command when the agent is used in the folder.

**Why it is harmless:** The only commands are `echo` of a marker string. Tripwire only parses these files as data and never runs them. Hosts, where present, use the reserved `.invalid` domain and indicators are defanged. No payloads, tokens or live addresses.
