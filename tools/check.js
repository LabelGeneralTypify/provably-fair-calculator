// Print every game result for one bet from the command line. Node 20 or newer.
//   node tools/check.js <server seed> <client seed> <nonce>
// With no arguments it uses the demo seeds from vectors.json.
"use strict";

const path = require("path");
const PF = require(path.join(__dirname, "..", "pf.js"));

const [server = "demo-games-server-seed", client = "demo-games-client-seed", nonceArg = "0"] = process.argv.slice(2);
const nonce = Number(nonceArg);

(async () => {
  const [first] = await PF.floats(server, client, nonce, 1);
  const p8 = await PF.plinko(server, client, nonce, 8);
  const m3 = await PF.mines(server, client, nonce, 3);
  console.log("commitment   " + (await PF.sha256Hex(server)));
  console.log("first float  " + first);
  console.log("dice         " + (await PF.dice(server, client, nonce)).text);
  console.log("limbo        " + (await PF.limbo(server, client, nonce)).text);
  console.log("crash        " + (await PF.crash(server, client, nonce)).text);
  console.log("plinko 8     " + p8.path + " slot " + p8.slot);
  console.log("mines 3/25   " + m3.mines.join(", "));
})().catch((e) => { console.error(e.message); process.exit(1); });
