# vscode-settings-safe

Fixture for TRG-002. Must not be flagged.

**Imitates:** ordinary editor settings with automatic tasks off and Workspace Trust on.

**Why it is harmless:** It only sets editor settings. Tripwire only parses these files as data and never runs them. Hosts, where present, use the reserved `.invalid` domain and indicators are defanged. No payloads, tokens or live addresses.
