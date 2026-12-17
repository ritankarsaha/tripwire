# git-hook-files

Fixture for TRG-006. Must be flagged.

**Imitates:** a committed `.husky` hook and a hook left in a zipped clone's `.git/hooks` (stored here as `dot-git` because git cannot commit a `.git` folder; the test runner renames it).

**Why it is harmless:** Both scripts only `echo` a marker. Tripwire only parses these files as data and never runs them. Hosts, where present, use the reserved `.invalid` domain and indicators are defanged. No payloads, tokens or live addresses.
