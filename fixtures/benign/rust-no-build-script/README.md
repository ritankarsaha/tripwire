# rust-no-build-script

Fixture for TRG-010. Must not be flagged.

**Imitates:** a crate without a build script.

**Why it is harmless:** It contains one source file that prints a greeting. Tripwire only parses these files as data and never runs them. Hosts, where present, use the reserved `.invalid` domain and indicators are defanged. No payloads, tokens or live addresses.
