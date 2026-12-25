// Writes examples/connections.csv from the same generator the website uses.
const fs = require("node:fs"), B = require("../js/engine.js"), C = require("../js/csv.js");
fs.writeFileSync(__dirname + "/../examples/connections.csv", C.write(["time", "src", "dst"], B.sample(1, Date.UTC(2026, 11, 1, 9) / 1000).map(r => [new Date(r.t * 1000).toISOString(), r.src, r.dst])));
