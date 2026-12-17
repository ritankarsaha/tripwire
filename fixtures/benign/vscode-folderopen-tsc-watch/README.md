# vscode-folderopen-tsc-watch

Fixture for TRG-001. Must not be flagged.

**Imitates:** an ordinary TypeScript watch task that starts on folder open, next to an `echo` task that only runs on demand.

**Why it is harmless:** A plain `tsc --watch`, and `echo`. Tripwire only parses these files as data and never runs them. Hosts, where present, use the reserved `.invalid` domain and indicators are defanged. No payloads, tokens or live addresses.
