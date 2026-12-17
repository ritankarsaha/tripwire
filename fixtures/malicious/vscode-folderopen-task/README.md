# vscode-folderopen-task

Fixture for TRG-001. Must be flagged.

**Imitates:** the hidden `eslint-check` folderOpen task used by fake-recruiter repositories, in both `.vscode/tasks.json` and a `.code-workspace` file.

**Why it is harmless:** The only commands are `echo` of a marker string. Tripwire only parses these files as data and never runs them. Hosts, where present, use the reserved `.invalid` domain and indicators are defanged. No payloads, tokens or live addresses.
