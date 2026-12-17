# rust-build-script

Fixture for TRG-010. Must be flagged.

**Imitates:** a crate with a build script.

**Why it is harmless:** build.rs only prints a marker; there is no Cargo.toml, so it cannot be built. Tripwire only parses these files as data and never runs them. Hosts, where present, use the reserved `.invalid` domain and indicators are defanged. No payloads, tokens or live addresses.
