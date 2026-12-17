# workflow-script-injection

Fixture for TRG-007. Must be flagged.

**Imitates:** a workflow that puts a pull-request title straight into a shell command.

**Why it is harmless:** The command is `echo`, and GitHub only runs workflows under the repository root's `.github`, not inside a fixtures folder. Tripwire only parses these files as data and never runs them. Hosts, where present, use the reserved `.invalid` domain and indicators are defanged. No payloads, tokens or live addresses.
