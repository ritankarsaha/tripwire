# devcontainer-initialize-command

Fixture for TRG-008. Must be flagged.

**Imitates:** a dev container whose initializeCommand runs on the host.

**Why it is harmless:** The only commands are `echo` of a marker string. Tripwire only parses these files as data and never runs them. Hosts, where present, use the reserved `.invalid` domain and indicators are defanged. No payloads, tokens or live addresses.
