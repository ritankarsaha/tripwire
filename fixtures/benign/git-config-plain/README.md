# git-config-plain

Fixture for TRG-011. Must not be flagged.

**Imitates:** an ordinary git config.

**Why it is harmless:** It only holds default settings. Tripwire only parses these files as data and never runs them. Hosts, where present, use the reserved `.invalid` domain and indicators are defanged. No payloads, tokens or live addresses.
