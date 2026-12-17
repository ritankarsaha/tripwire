# build-config-dynamic-exec

Fixture for TRG-005. Must be flagged.

**Imitates:** a `next.config.js` that spawns a process and calls eval, the shape of the loader chain in the fake-recruiter lure.

**Why it is harmless:** The strings are only text in a file nobody runs; the one command is `echo`. Tripwire only parses these files as data and never runs them. Hosts, where present, use the reserved `.invalid` domain and indicators are defanged. No payloads, tokens or live addresses.
