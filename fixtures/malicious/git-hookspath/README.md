# git-hookspath

Fixture for TRG-011. Must be flagged.

**Imitates:** a git config that redirects hooks into the repository (stored as `dot-git`; the test runner renames it).

**Why it is harmless:** It only sets a config value pointing at a folder name. Tripwire only parses these files as data and never runs them. Hosts, where present, use the reserved `.invalid` domain and indicators are defanged. No payloads, tokens or live addresses.
