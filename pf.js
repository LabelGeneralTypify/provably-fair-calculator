/*
 * Provably fair calculator: result functions for dice, limbo, crash, plinko and mines.
 *
 * Scheme: HMAC-SHA256 with the server seed as the key and the message
 * "clientSeed:nonce:round" (round = 0, 1, 2 ... when one bet needs more numbers).
 * Every 4 bytes of a digest become one number n from 0 to 2^32 - 1,
 * and the float the games read is n / 2^32.
 *
 * This is a common layout, not a universal one. A casino may order the
 * inputs differently, drop the round, use another hash or another mapping.
 * Check the formula on its fairness page before trusting a mismatch or a match.
 *
 * Runs in browsers (window.PF) and in Node 20+ (module.exports), using only Web Crypto.
 */
(function (root) {
  "use strict";

  var subtle = (root.crypto && root.crypto.subtle) || null;
  var enc = new TextEncoder();
  var TWO32 = 4294967296;
  var TWO52 = 2n ** 52n;

  function requireSubtle() {
    if (!subtle) throw new Error("Web Crypto (crypto.subtle) is not available here. Open the page over https or localhost.");
    return subtle;
  }

  function toHex(bytes) {
    var out = "";
    for (var i = 0; i < bytes.length; i++) out += (bytes[i] < 16 ? "0" : "") + bytes[i].toString(16);
    return out;
  }

  function fromHex(hex) {
    var clean = String(hex).trim().toLowerCase();
    if (!/^([0-9a-f]{2})*$/.test(clean)) throw new Error("Not a hex string: " + hex);
    var out = new Uint8Array(clean.length / 2);
    for (var i = 0; i < out.length; i++) out[i] = parseInt(clean.substr(i * 2, 2), 16);
    return out;
  }

  // Seeds are read as UTF-8 text unless the caller passes "hex".
  function seedBytes(seed, encoding) {
    return encoding === "hex" ? fromHex(seed) : enc.encode(String(seed));
  }

  async function sha256Hex(data, encoding) {
    var bytes = typeof data === "string" ? seedBytes(data, encoding) : data;
    return toHex(new Uint8Array(await requireSubtle().digest("SHA-256", bytes)));
  }

  async function hmacSha256(keyBytes, messageBytes) {
    var s = requireSubtle();
    var key = await s.importKey("raw", keyBytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    return new Uint8Array(await s.sign("HMAC", key, messageBytes));
  }

  // "{client}:{nonce}:{round}" is the default. Some sites use "{client}:{nonce}" or "{nonce}:{client}".
  function buildMessage(template, clientSeed, nonce, round) {
    return String(template || "{client}:{nonce}:{round}")
      .split("{client}").join(String(clientSeed))
      .split("{nonce}").join(String(nonce))
      .split("{round}").join(String(round));
  }

  function makeOptions(o) {
    o = o || {};
    return {
      template: o.template || "{client}:{nonce}:{round}",
      seedEncoding: o.seedEncoding === "hex" ? "hex" : "text"
    };
  }

  // One digest per round. A template without {round} gives the same digest every time,
  // so it can only feed games that need 8 numbers or fewer.
  async function digests(serverSeed, clientSeed, nonce, rounds, options) {
    var o = makeOptions(options);
    var key = seedBytes(serverSeed, o.seedEncoding);
    if (key.length === 0) throw new Error("The server seed is empty.");
    var out = [];
    for (var r = 0; r < rounds; r++) {
      out.push(await hmacSha256(key, enc.encode(buildMessage(o.template, clientSeed, nonce, r))));
    }
    return out;
  }

  // Unsigned 32-bit integers, 8 per digest, big-endian. float = int / 2^32.
  async function ints(serverSeed, clientSeed, nonce, count, options) {
    var ds = await digests(serverSeed, clientSeed, nonce, Math.ceil(count / 8), options);
    var out = [];
    ds.forEach(function (d) {
      for (var i = 0; i < 32; i += 4) out.push(((d[i] << 24) >>> 0) + (d[i + 1] << 16) + (d[i + 2] << 8) + d[i + 3]);
    });
    return out.slice(0, count);
  }

  async function floats(serverSeed, clientSeed, nonce, count, options) {
    return (await ints(serverSeed, clientSeed, nonce, count, options)).map(function (n) { return n / TWO32; });
  }

  // floor(float * k) computed on integers, so no rounding surprises at the edges.
  function scale(n, k) {
    return Number((BigInt(n) * BigInt(k)) >> 32n);
  }

  function edgeBp(houseEdgePercent) {
    var e = houseEdgePercent === undefined ? 1 : Number(houseEdgePercent);
    if (!(e >= 0 && e < 100)) throw new Error("House edge must be from 0 to under 100 percent.");
    return Math.round(e * 100);
  }

  // ---- result functions on already derived numbers ----

  // Dice: floor(float * 10001) / 100, a roll from 0.00 to 100.00.
  function diceFromInt(n) {
    var hundredths = scale(n, 10001);
    return { roll: hundredths / 100, text: (hundredths / 100).toFixed(2) };
  }

  // Limbo: (1 - edge) / float, floored to hundredths, never below 1.00.
  // Exact form: floor((10000 - edgeBp) * 2^32 / (100 * n)) hundredths.
  function limboFromInt(n, houseEdgePercent) {
    if (n === 0) return { multiplier: null, text: "no result for a float of 0" };
    var num = BigInt(10000 - edgeBp(houseEdgePercent)) * BigInt(TWO32);
    var cents = num / (100n * BigInt(n));
    if (cents < 100n) cents = 100n;
    var m = Number(cents) / 100;
    return { multiplier: m, text: m.toFixed(2) + "x" };
  }

  // Crash: first 13 hex digits (52 bits) of a hash as r, X = r / 2^52,
  // crash point = floor((100 - edge) / (1 - X)) / 100, never below 1.00.
  function crashFromHash(hashHex, houseEdgePercent) {
    var hex = String(hashHex).trim().toLowerCase();
    if (!/^[0-9a-f]{13,}$/.test(hex)) throw new Error("Crash needs a hex hash of at least 13 digits.");
    var r = BigInt("0x" + hex.slice(0, 13));
    var cents = (BigInt(10000 - edgeBp(houseEdgePercent)) * TWO52) / (100n * (TWO52 - r));
    if (cents < 100n) cents = 100n;
    var m = Number(cents) / 100;
    return { multiplier: m, text: m.toFixed(2) + "x", r: r.toString() };
  }

  // Plinko: one number per row, floor(float * 2): 0 = left, 1 = right. Slot = number of rights.
  function plinkoFromInts(ns, rows) {
    var path = ns.slice(0, rows).map(function (n) { return n >= 2147483648 ? "R" : "L"; }).join("");
    return { path: path, slot: path.split("R").length - 1, rows: rows };
  }

  // Mines and keno style draw without repeats: floor(float * tiles left), remove that tile.
  // Tiles are numbered 1..size, left to right and top to bottom.
  function drawFromInts(ns, size, k) {
    var left = [], picked = [];
    for (var i = 1; i <= size; i++) left.push(i);
    for (var j = 0; j < k; j++) picked.push(left.splice(scale(ns[j], left.length), 1)[0]);
    return picked;
  }

  // ---- full checks from seeds ----

  function checkRange(value, lo, hi, name) {
    if (!(Number.isInteger(value) && value >= lo && value <= hi)) throw new Error(name + " must be a whole number from " + lo + " to " + hi + ".");
  }

  async function dice(serverSeed, clientSeed, nonce, options) {
    return diceFromInt((await ints(serverSeed, clientSeed, nonce, 1, options))[0]);
  }

  async function limbo(serverSeed, clientSeed, nonce, options) {
    return limboFromInt((await ints(serverSeed, clientSeed, nonce, 1, options))[0], options && options.houseEdge);
  }

  // Single-player crash: the 52 bits come from the round-0 digest of the bet.
  async function crash(serverSeed, clientSeed, nonce, options) {
    var d = (await digests(serverSeed, clientSeed, nonce, 1, options))[0];
    var res = crashFromHash(toHex(d), options && options.houseEdge);
    res.hash = toHex(d);
    return res;
  }

  async function plinko(serverSeed, clientSeed, nonce, rows, options) {
    checkRange(rows, 8, 16, "Rows");
    return plinkoFromInts(await ints(serverSeed, clientSeed, nonce, rows, options), rows);
  }

  async function mines(serverSeed, clientSeed, nonce, count, options) {
    var size = (options && options.tiles) || 25;
    checkRange(count, 1, size - 1, "Mines");
    var order = drawFromInts(await ints(serverSeed, clientSeed, nonce, count, options), size, count);
    return { mines: order.slice().sort(function (a, b) { return a - b; }), order: order, tiles: size };
  }

  // Hash chain check for multiplayer crash: SHA-256 of a game hash's raw bytes
  // should equal the hash of the round played just before it.
  async function chainLinkOk(gameHashHex, previousHashHex) {
    return (await sha256Hex(fromHex(gameHashHex))) === String(previousHashHex).trim().toLowerCase();
  }

  var api = {
    toHex: toHex, fromHex: fromHex, sha256Hex: sha256Hex, hmacSha256: hmacSha256,
    buildMessage: buildMessage, digests: digests, ints: ints, floats: floats,
    diceFromInt: diceFromInt, limboFromInt: limboFromInt, crashFromHash: crashFromHash,
    plinkoFromInts: plinkoFromInts, drawFromInts: drawFromInts,
    dice: dice, limbo: limbo, crash: crash, plinko: plinko, mines: mines, chainLinkOk: chainLinkOk
  };

  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.PF = api;
})(typeof globalThis !== "undefined" ? globalThis : this);
