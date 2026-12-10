# Provably Fair Calculator

A provably fair calculator for dice, limbo, crash, plinko and mines that runs as one static web page. Give it the revealed server seed, your client seed and the nonce, and it recomputes the bet with HMAC-SHA256 through the browser's Web Crypto API, without sending anything to a server.

![Provably fair calculator: a digest split into bytes that drive a plinko path, a mines grid and a crash curve](assets/banner.webp)

The formulas follow a layout that many in-house provably fair games publish, HMAC-SHA256 keyed with the server seed over `client_seed:nonce:round`. A given casino may order the inputs differently, drop the round, use another hash or map the number to a result its own way. Its fairness page has the final word, and the message template in the calculator can be changed to match it.

## Supported games

Dice, limbo, plinko and mines read 32-bit numbers from the digest, four bytes at a time, eight per digest. Divided by 2^32 (4,294,967,296), each one is a float from 0 up to 1. When a game needs more than eight, `round` goes up to 1, 2 and so on. Mines numbers the tiles 1 to 25, left to right and top to bottom.

| Game | Numbers used | Result | Options |
|---|---|---|---|
| Dice | 1 | `floor(float × 10001) / 100`, a roll from 0.00 to 100.00 | none |
| Limbo | 1 | `(1 − edge) / float`, floored to hundredths, at least 1.00x | house edge, default 1% |
| Crash | first 52 bits of the round-0 digest as X | `floor((100 − edge%) / (1 − X)) / 100`, at least 1.00x | house edge; separate check for hash-chain rounds |
| Plinko | 1 per row | `floor(float × 2)`: 0 left, 1 right; slot = number of rights | 8 to 16 rows |
| Mines | 1 per mine | `floor(float × tiles left)`, the picked tile is removed | 1 to 24 mines on 25 tiles |

Every mapping is computed on integers (BigInt in JavaScript), so a float that lands exactly on a rounding boundary cannot tip the result one hundredth either way. A 16-row plinko drop needs two digests and 24 mines need three, which is why the tests cover both.

Seed-based crash takes its 52 bits from the bet's own round-0 digest. Single-player crash games vary more than the other four, so this is the row most likely to need comparing with the site's formula.

On the demo seeds `demo-games-server-seed` and `demo-games-client-seed` with nonce 0 the calculator shows:

| Game | Result |
|---|---|
| First float | 0.03757683536969125 |
| Dice | 3.75 |
| Limbo, 1% edge | 26.34x |
| Crash, 1% edge | 1.02x |
| Plinko, 8 rows | LLRRLRRR, slot 5 |
| Mines, 3 of 25 | 1, 9, 14 |

What the slot or the multiplier pays is a separate table set by each game. The [plinko slot odds and expected return](https://labelgeneraltypify.github.io/provably-fair-guide/plinko/?utm_source=github&utm_medium=readme&utm_campaign=LabelGeneralTypify) and the [mines probabilities and payout math](https://labelgeneraltypify.github.io/provably-fair-guide/mines-game/?utm_source=github&utm_medium=readme&utm_campaign=LabelGeneralTypify) work through that part.

## How verification works

1. Before you bet, the site shows the SHA-256 hash of a secret server seed. Save it.
2. Set your own client seed. The nonce counts your bets on that seed pair.
3. Rotate the seed pair. The old server seed is revealed.
4. Paste the revealed seed and the saved hash. The first line of the result says whether SHA-256 of the seed matches.
5. Compare each game result with your bet history.

The keyed hash is HMAC as defined in RFC 2104, and the page computes it with `crypto.subtle.sign("HMAC", ...)` from the [W3C Web Cryptography API](https://www.w3.org/TR/WebCryptoAPI/).

```js
const key = await crypto.subtle.importKey(
  "raw", new TextEncoder().encode(serverSeed),
  { name: "HMAC", hash: "SHA-256" }, false, ["sign"]
);
const digest = new Uint8Array(await crypto.subtle.sign(
  "HMAC", key, new TextEncoder().encode(`${clientSeed}:${nonce}:${round}`)
));
const n = ((digest[0] << 24) >>> 0) + (digest[1] << 16) + (digest[2] << 8) + digest[3];
const float = n / 2 ** 32;
```

When the numbers disagree with the site, check these before anything else:

| Symptom | Likely cause |
|---|---|
| Hash matches, results don't | Different message layout. Try `{client}:{nonce}` or `{nonce}:{client}` in the template |
| Off by one bet | The site counts nonces from 1 |
| Hash doesn't match a seed you copied correctly | The seed is meant to be read as hex bytes, or a space came along with it |
| Crash differs on every round | The game uses a hash chain, not your seeds (see below) |

Multiplayer crash games often take each round from a chain of SHA-256 hashes published in advance. The second form on the page takes a round's game hash, applies the same 52-bit formula and checks that SHA-256 of its raw bytes equals the hash of the round before. The demo chain built from the secret `not-a-real-round` gives 1.82x, 11.56x and 5.15x for rounds 1 to 3.

## Run it locally

The calculator is `index.html` plus `pf.js`, with no build step and no dependencies. GitHub Pages serves it from the repository root as it is.

```bash
git clone https://github.com/LabelGeneralTypify/provably-fair-calculator.git
cd provably-fair-calculator
python3 -m http.server 8000
# open http://localhost:8000
```

A local server is needed for the "Run test vectors" button, which loads `vectors.json`. Web Crypto itself works on `https` and `localhost` pages.

From a terminal, with Node 20 or newer:

```bash
node tools/check.js demo-games-server-seed demo-games-client-seed 0
```

```text
commitment   392454757e38b001fa5c24101842f4825334f4459d4190d97b6c1a9648d05f7b
first float  0.03757683536969125
dice         3.75
limbo        26.34x
crash        1.02x
plinko 8     LLRRLRRR slot 5
mines 3/25   1, 9, 14
```

`pf.js` also works as a Node module:

```js
const PF = require("./pf.js");
PF.mines("server seed", "client seed", 7, 5).then((r) => console.log(r.mines));
// [ 1, 3, 12, 18, 20 ]  tiles 1–25, sorted
```

## Test vectors

`vectors.json` is written by `tools/make_vectors.py`, a second implementation in plain Python with integer math. The JavaScript is tested against it, so an error would have to be made the same way twice to pass.

| Group | What it pins down | Checks |
|---|---|---|
| hmac | RFC 4231 test cases 1 and 2 | 2 |
| template | Four message layouts on one seed pair, digest and first number | 8 |
| commitment | SHA-256 of each server seed | 8 |
| dice | 2 seed pairs × nonces 0, 1, 2, 41 | 8 |
| limbo | same bets at 1% and 3% edge | 16 |
| crash | digest, 1% and 3% edge | 24 |
| plinko | 8 and 16 rows | 16 |
| mines | 3 and 24 mines, draw order and sorted | 16 |
| crash chain | three linked rounds, multiplier and link | 6 |

```bash
python3 tools/make_vectors.py   # optional, rewrites vectors.json
node test/vectors.test.js       # or: npm test
```

```text
hmac        2 passed
template    8 passed
commitment  8 passed
dice        8 passed
limbo       16 passed
crash       24 passed
plinko      16 passed
mines       16 passed
crash chain 6 passed
OK 104 of 104 checks passed
```

The RFC 4231 cases are the official HMAC-SHA256 vectors from [RFC 4231](https://www.rfc-editor.org/rfc/rfc4231) (IETF, December 2005). On the page, the "Run test vectors" button runs 45 of these checks through the same `pf.js` the calculator uses.

## Privacy: nothing leaves the browser

The page makes no network requests after it loads, apart from reading `vectors.json` from its own folder when you run the self-test. There are no analytics, cookies or third-party scripts. Seeds stay in the form fields and disappear when you close the tab. You can save the page and open it offline over `localhost`, or read the whole of `pf.js` in a few minutes before you trust it.

Only paste server seeds that have already been revealed. A seed still in use is the casino's secret, and no checker needs it.

## FAQ

### What does a provably fair calculator check?

Whether SHA-256 of the revealed server seed equals the hash you were shown before betting, and whether the bet's result follows from the seeds and nonce under the published formula.

### Why does my result differ from the casino's verifier?

Usually the message layout, the nonce starting at 1, or a seed that should be read as hex. Fix the commitment check first. If the hash matches and nothing else does, the site most likely uses a different formula, which on its own is not proof of cheating.

### Does a verified bet mean the game has no house edge?

No. The edge is inside the formula. With a 1% edge, the chance that limbo reaches a target t is about 0.99 / t, so any target returns at most 0.99 per 1 staked, verified or not.

### Can it verify Aviator or slots?

No. Aviator combines a server seed with the client seeds of the first three players in a round through SHA-512, and studio slots do not publish seeds at all. More on which games can be checked and how is on the [Provably Fair Guide](https://labelgeneraltypify.github.io/provably-fair-guide/?utm_source=github&utm_medium=readme&utm_campaign=LabelGeneralTypify).

### Is it safe to paste my seeds here?

The calculation happens on your device and the code is in this repository. A revealed server seed no longer decides any future bet, so pasting it here gives nothing away.

## License

MIT, see [LICENSE](LICENSE). The test vectors are generated by the code in this repository; the two HMAC cases are copied from RFC 4231.

Updated 9 December 2026.

18+. Gambling involves risk, and a verified result is still a bet with a negative expected value. If it stops being fun, [Gambling Therapy](https://gamblingtherapy.org/) offers free support.
