# npm-postinstall-tsc

Fixture for TRG-004. Must not be flagged.

**Imitates:** ordinary packages with a TypeScript or husky install step.

**Why it is harmless:** The scripts are `tsc` and `husky install`. Tripwire only parses these files as data and never runs them. Hosts, where present, use the reserved `.invalid` domain and indicators are defanged. No payloads, tokens or live addresses.
