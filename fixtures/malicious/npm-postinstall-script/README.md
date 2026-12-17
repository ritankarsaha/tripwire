# npm-postinstall-script

Fixture for TRG-004. Must be flagged.

**Imitates:** a package whose postinstall script runs on npm install, as in the fake-recruiter and malicious-package campaigns.

**Why it is harmless:** The only commands are `echo` of a marker string. Tripwire only parses these files as data and never runs them. Hosts, where present, use the reserved `.invalid` domain and indicators are defanged. No payloads, tokens or live addresses.
