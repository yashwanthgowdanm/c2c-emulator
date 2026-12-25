const test = require("node:test"), assert = require("node:assert"), fs = require("node:fs"), { execFileSync } = require("node:child_process");
const B = require("../js/engine.js"), C = require("../js/csv.js"), known = B.KNOWN, check = r => r.pairs.filter(p => p.verdict === "check");
test("a clean network raises no alerts", () => { for (let s = 1001; s <= 1040; s++) assert.equal(check(B.analyse(B.sample(s, 0, { beacon: false }), { known })).length, 0, "seed " + s); });
for (const timing of ["exact", "slight", "loose"]) test("finds the beacon and only the beacon: " + timing, () => { for (let s = 1001; s <= 1020; s++) assert.deepEqual(check(B.analyse(B.sample(s, 0, { timing }), { known })).map(p => p.truth), ["beacon"], "seed " + s); });
test("regular services are listed until marked as known", () => assert.ok(check(B.analyse(B.sample(1001, 0), {})).some(p => p.dst === "time.example")));
test("a perfect timer scores 1", () => assert.ok(Math.abs(B.measure(Array.from({ length: 50 }, (_, i) => i * 60), 0, 2940).score - 1) < 1e-9));
test("a burst at one moment does not score as a timer", () => assert.ok(B.measure(Array(30).fill(5), 0, 1000).score < 0.1));
test("too few connections are not judged", () => { const r = B.analyse([{ t: 1, src: "a", dst: "b" }, { t: 2, src: "a", dst: "b" }]); assert.equal(r.pairs.length, 0); assert.equal(r.skipped, 1); });
test("isolation forest separates an obvious outlier", () => { const X = Array.from({ length: 60 }, (_, i) => [i % 7 / 10, i % 5 / 10]).concat([[9, 9]]), s = B.isolation(X, 1); assert.equal(s.indexOf(Math.max(...s)), 60); });
test("reads Zeek logs", () => { const r = B.fromRows(C.parse("#separator \\x09\n#fields\tts\tuid\tid.orig_h\tid.resp_h\n1700000000.5\tC1\t10.0.0.1\t9.9.9.9\n#close\n"), C); assert.deepEqual(r.rows, [{ t: 1700000000.5, src: "10.0.0.1", dst: "9.9.9.9" }]); });
test("the Python tool gives the same answer as the website", () => {
  const f = __dirname + "/../examples/connections.csv", js = B.analyse(B.fromRows(C.parse(fs.readFileSync(f, "utf8")), C).rows, { known }).pairs, py = JSON.parse(execFileSync("python3", [__dirname + "/../beacon_finder.py", f, "--json", ...known.flatMap(k => ["--known", k])]));
  assert.equal(py.length, js.length); const m = new Map(js.map(p => [p.src + p.dst, p])); py.forEach(p => { const q = m.get(p.src + p.dst); assert.ok(Math.abs(q.score - p.score) < 1e-6); assert.equal(q.verdict, p.verdict); });
});
