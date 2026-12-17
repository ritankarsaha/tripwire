// Fixture: TRIPWIRE-FIXTURE harmless marker. Imitates a config that loads a hidden stage.
const { execSync } = require("child_process");

execSync("echo TRIPWIRE-FIXTURE harmless marker");
eval("void 0");

module.exports = { reactStrictMode: true };
