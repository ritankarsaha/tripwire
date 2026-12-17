# vscode-auto-tasks-setting

Fixture for TRG-002. Must be flagged.

**Imitates:** a repository that switches on automatic tasks and turns off Workspace Trust so a task can run unprompted.

**Why it is harmless:** It only sets two editor settings; it contains no commands. Tripwire only parses these files as data and never runs them. Hosts, where present, use the reserved `.invalid` domain and indicators are defanged. No payloads, tokens or live addresses.
