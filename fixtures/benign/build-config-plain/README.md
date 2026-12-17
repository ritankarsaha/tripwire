# build-config-plain

Fixture for TRG-005. Must not be flagged.

**Imitates:** a plain Next.js config and a Makefile that only builds.

**Why it is harmless:** No process is spawned and nothing is evaluated. Tripwire only parses these files as data and never runs them. Hosts, where present, use the reserved `.invalid` domain and indicators are defanged. No payloads, tokens or live addresses.
