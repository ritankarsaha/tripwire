# python-install-hooks

Fixture for TRG-009. Must be flagged.

**Imitates:** a `setup.py` and a `.pth` file, the two places Python runs code at install or start-up.

**Why it is harmless:** setup.py only prints a marker, and the .pth file is a comment (real ones run lines that start with import). Tripwire only parses these files as data and never runs them. Hosts, where present, use the reserved `.invalid` domain and indicators are defanged. No payloads, tokens or live addresses.
