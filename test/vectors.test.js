// Checks pf.js against vectors.json. Node 20 or newer, no packages:
//   node test/vectors.test.js
"use strict";

const path = require("path");
const fs = require("fs");
const PF = require(path.join(__dirname, "..", "pf.js"));
const V = JSON.parse(fs.readFileSync(path.join(__dirname, "..", "vectors.json"), "utf8"));

let passed = 0;
let failed = 0;
const counts = {};

function check(group, label, got, want) {
  const ok = JSON.stringify(got) === JSON.stringify(want);
  counts[group] = (counts[group] || 0) + (ok ? 1 : 0);
  if (ok) passed++;
  else {
    failed++;
    console.log("FAIL " + group + " " + label + "\n  got  " + JSON.stringify(got) + "\n  want " + JSON.stringify(want));
  }
}

(async () => {
  for (const v of V.rfc4231) {
    const got = PF.toHex(await PF.hmacSha256(PF.fromHex(v.keyHex), PF.fromHex(v.dataHex)));
    check("hmac", "RFC 4231 case " + v.case, got, v.hmacSha256);
  }

  for (const t of V.templates) {
    const [d] = await PF.digests(t.serverSeed, t.clientSeed, t.nonce, 1, { template: t.template });
    check("template", t.template, PF.toHex(d), t.digest);
    const [n] = await PF.ints(t.serverSeed, t.clientSeed, t.nonce, 1, { template: t.template });
    check("template", t.template + " first int", n, t.firstInt);
  }

  for (const b of V.bets) {
    const id = b.serverSeed + " / " + b.clientSeed + " / " + b.nonce;
    const S = b.serverSeed, C = b.clientSeed, N = b.nonce;
    check("commitment", id, await PF.sha256Hex(S), b.commitment);
    check("dice", id, (await PF.dice(S, C, N)).text, b.dice);
    check("limbo", id, (await PF.limbo(S, C, N)).text, b.limbo + "x");
    check("limbo", id + " edge 3%", (await PF.limbo(S, C, N, { houseEdge: 3 })).text, b.limboEdge3 + "x");
    const cr = await PF.crash(S, C, N);
    check("crash", id + " digest", cr.hash, b.digestRound0);
    check("crash", id, cr.text, b.crash + "x");
    check("crash", id + " edge 3%", (await PF.crash(S, C, N, { houseEdge: 3 })).text, b.crashEdge3 + "x");
    for (const rows of [8, 16]) {
      const p = await PF.plinko(S, C, N, rows);
      check("plinko", id + " " + rows + " rows", { path: p.path, slot: p.slot }, b["plinko" + rows]);
    }
    for (const k of [3, 24]) {
      const m = await PF.mines(S, C, N, k);
      check("mines", id + " " + k + " mines", { order: m.order, sorted: m.mines }, b["mines" + k]);
    }
  }

  const chain = V.crashChain;
  let prev = chain.published;
  for (const r of chain.rounds) {
    check("crash chain", "round " + r.round + " multiplier", PF.crashFromHash(r.hash).text, r.crash + "x");
    check("crash chain", "round " + r.round + " links to previous", await PF.chainLinkOk(r.hash, prev), true);
    prev = r.hash;
  }

  for (const g of Object.keys(counts)) console.log(g.padEnd(12) + counts[g] + " passed");
  console.log((failed ? "FAILED " : "OK ") + passed + " of " + (passed + failed) + " checks passed");
  process.exit(failed ? 1 : 0);
})().catch((e) => { console.error(e); process.exit(1); });
