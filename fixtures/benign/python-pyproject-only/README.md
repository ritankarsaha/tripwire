# python-pyproject-only

Fixture for TRG-009. Must not be flagged.

**Imitates:** a modern Python project that declares its build in pyproject.toml only.

**Why it is harmless:** It contains no code. Tripwire only parses these files as data and never runs them. Hosts, where present, use the reserved `.invalid` domain and indicators are defanged. No payloads, tokens or live addresses.
