# agent-config-safe

Fixture for TRG-003. Must not be flagged.

**Imitates:** an agent setup with a formatter hook and a remote-only MCP server.

**Why it is harmless:** The only local command is a formatter name, and the remote server is a reserved `.invalid` address. Tripwire only parses these files as data and never runs them. Hosts, where present, use the reserved `.invalid` domain and indicators are defanged. No payloads, tokens or live addresses.
