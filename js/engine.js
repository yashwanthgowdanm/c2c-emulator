/* Beacon Finder engine: scores how machine-like the timing of each source-to-destination pair is.
   It works on connection times only. It creates no network traffic. */
(function (root) {
  "use strict";
  const DEFAULTS = { min: 12, cutoff: 0.7, known: [] };
  function rng(seed) { let s = seed >>> 0; const u = () => { s = (s + 0x6D2B79F5) >>> 0; let t = Math.imul(s ^ (s >>> 15), 1 | s); t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t; return ((t ^ (t >>> 14)) >>> 0) / 4294967296; }; return { u, n: () => Math.sqrt(-2 * Math.log(1 - u())) * Math.cos(2 * Math.PI * u()) }; }
  const quant = (s, q) => { const i = (s.length - 1) * q, l = Math.floor(i); return s[l] + (s[Math.min(l + 1, s.length - 1)] - s[l]) * (i - l); };
  const sorted = a => Array.from(a).sort((x, y) => x - y), clamp = v => Math.min(1, Math.max(0, v));

  /* Three signs of a timer, each from 0 to 1:
     steady   - gaps stay close to the typical gap
     balanced - gaps are as often short as long, unlike human bursts and pauses
     constant - connections continue across the whole capture */
  function measure(times, from, to) {
    const t = sorted(times), gaps = []; for (let i = 1; i < t.length; i++) gaps.push(t[i] - t[i - 1]);
    const g = sorted(gaps), mid = quant(g, 0.5), q1 = quant(g, 0.25), q3 = quant(g, 0.75), mad = quant(sorted(g.map(v => Math.abs(v - mid))), 0.5);
    const steady = mid > 0 ? clamp(1 - mad / mid) : 0, balanced = q3 > q1 ? clamp(1 - Math.abs((q3 + q1 - 2 * mid) / (q3 - q1))) : mid > 0 ? 1 : 0;
    const slots = Math.max(1, Math.min(24, t.length)), span = Math.max(to - from, 1e-9), hit = new Set(t.map(v => Math.min(slots - 1, Math.floor((v - from) / span * slots))));
    const constant = hit.size / slots;
    return { gaps, typical: mid, steady, balanced, constant, score: 0.5 * steady + 0.2 * balanced + 0.3 * constant };
  }
  /* rows: {t, src, dst}. Returns pairs, highest score first. */
  function analyse(rows, options) {
    const o = Object.assign({}, DEFAULTS, options), known = new Set(o.known.map(k => k.toLowerCase())), m = new Map(); let from = Infinity, to = -Infinity;
    rows.forEach(r => { const k = r.src + "\u0000" + r.dst; if (!m.has(k)) m.set(k, { src: r.src, dst: r.dst, times: [], truth: r.truth }); m.get(k).times.push(r.t); from = Math.min(from, r.t); to = Math.max(to, r.t); });
    const all = [...m.values()], pairs = all.filter(p => p.times.length >= o.min).map(p => Object.assign(p, measure(p.times, from, to), { known: known.has(p.dst.toLowerCase()) }));
    pairs.forEach(p => { p.times = sorted(p.times); p.verdict = p.score < o.cutoff ? "human" : p.known ? "known" : "check"; });
    pairs.sort((a, b) => (b.verdict === "check") - (a.verdict === "check") || b.score - a.score);
    return { pairs, from, to, total: all.length, skipped: all.length - pairs.length };
  }

  /* Isolation Forest (Liu, Ting and Zhou, 2008), kept to compare with the first version of this project.
     Returns 0 to 1 for each row of features: higher means easier to separate from the rest. */
  function isolation(X, seed, trees) {
    if (X.length < 3) return X.map(() => 0.5); const r = rng(seed || 1), n = Math.min(256, X.length), lim = Math.ceil(Math.log2(n)), T = trees || 100, c = k => k <= 1 ? 0 : k === 2 ? 1 : 2 * (Math.log(k - 1) + 0.5772156649) - 2 * (k - 1) / k;
    const grow = (idx, d) => { if (d >= lim || idx.length <= 1) return { size: idx.length }; const f = Math.floor(r.u() * X[0].length), v = idx.map(i => X[i][f]), lo = Math.min(...v), hi = Math.max(...v); if (lo === hi) return { size: idx.length }; const s = lo + r.u() * (hi - lo); return { f, s, a: grow(idx.filter(i => X[i][f] < s), d + 1), b: grow(idx.filter(i => X[i][f] >= s), d + 1) }; };
    const path = (x, t, d) => t.size != null ? d + c(t.size) : path(x, x[t.f] < t.s ? t.a : t.b, d + 1), sum = X.map(() => 0);
    for (let k = 0; k < T; k++) { const idx = X.map((_, i) => i); for (let i = idx.length - 1; i > 0; i--) { const j = Math.floor(r.u() * (i + 1)); [idx[i], idx[j]] = [idx[j], idx[i]]; } const t = grow(idx.slice(0, n), 0); X.forEach((x, i) => { sum[i] += path(x, t, 0); }); }
    return sum.map(s => Math.pow(2, -s / T / c(n)));
  }

  /* ---------- made-up network, 8 hours ---------- */
  const SITES = ["news.example", "mail.example", "shop.example", "video.example", "docs.example", "maps.example", "wiki.example", "chat.example"], KNOWN = ["time.example", "updates.example"];
  const TIMING = { exact: 0, slight: 0.2, loose: 0.5 };
  function sample(seed, start, o) {
    o = Object.assign({ beacon: true, timing: "slight", every: 300 }, o); const r = rng(seed), rows = [], H = 8 * 3600, put = (t, src, dst, truth) => { if (t >= 0 && t < H) rows.push({ t: start + t, src, dst, truth }); };
    const pc = i => "192.0.2." + (10 + i);
    for (let i = 0; i < 24; i++) {
      const picks = SITES.map((_, k) => k).sort(() => r.u() - 0.5).slice(0, 3);
      picks.forEach(k => { let t = r.u() * 3600; while (t < H) { const burst = 2 + Math.floor(r.u() * 9); for (let b = 0; b < burst; b++) { put(t, pc(i), SITES[k], "human"); t += Math.exp(2.6 + 1.1 * r.n()); } t += Math.exp(7.2 + 0.9 * r.n()); } });
      for (let t = r.u() * 600; t < H; t += 600 + 6 * r.n()) put(t, pc(i), "time.example", "service");
      if (i % 3 === 0) for (let t = r.u() * 900; t < H; t += 900 + 20 * r.n()) put(t, pc(i), "updates.example", "service");
    }
    if (o.beacon) for (let t = r.u() * o.every; t < H; t += o.every * (1 + TIMING[o.timing] * (r.u() * 2 - 1))) put(t, pc(7), "203.0.113.80", "beacon");
    return rows.sort((a, b) => a.t - b.t);
  }
  function fromRows(rows, csv) {
    const g = csv.pick; let skipped = 0;
    const out = rows.map(r => { const e = { t: csv.seconds(g(r, ["time", "ts", "timestamp", "date", "frame.time_epoch"])), src: g(r, ["src", "source", "src_ip", "source_ip", "id.orig_h", "ip.src"]), dst: g(r, ["dst", "destination", "dst_ip", "destination_ip", "host", "id.resp_h", "ip.dst"]) }; if (!isFinite(e.t) || !e.src || !e.dst) { skipped++; return null; } return e; }).filter(Boolean);
    return { rows: out, skipped };
  }
  const api = { DEFAULTS, KNOWN, TIMING, measure, analyse, isolation, sample, fromRows };
  if (typeof module !== "undefined" && module.exports) module.exports = api; else root.BF = api;
})(typeof window !== "undefined" ? window : this);
