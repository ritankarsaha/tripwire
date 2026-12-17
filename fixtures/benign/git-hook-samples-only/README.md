# git-hook-samples-only

Fixture for TRG-006. Must not be flagged.

**Imitates:** a clone that only has the sample hooks git creates by default.

**Why it is harmless:** The sample is an inert text file. Tripwire only parses these files as data and never runs them. Hosts, where present, use the reserved `.invalid` domain and indicators are defanged. No payloads, tokens or live addresses.
