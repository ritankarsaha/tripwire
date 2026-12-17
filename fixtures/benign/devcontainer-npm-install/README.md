# devcontainer-npm-install

Fixture for TRG-008 and TRG-012. Must not be flagged.

**Imitates:** an ordinary dev container whose only lifecycle command is `npm install`.

**Why it is harmless:** The only command is `npm install` of nothing, and it is never run. Tripwire only parses these files as data and never runs them. Hosts, where present, use the reserved `.invalid` domain and indicators are defanged. No payloads, tokens or live addresses.
