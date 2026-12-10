"""Build vectors.json with a second, independent implementation (Python standard library only).

The JavaScript in pf.js is tested against the file this script writes, so a mistake
would have to be made twice, in two languages, to slip through.

    python3 tools/make_vectors.py
"""
import hashlib
import hmac
import json
import os

TWO32 = 2 ** 32
TWO52 = 2 ** 52


def ints(server, client, nonce, count, template="{client}:{nonce}:{round}"):
    out, rnd = [], 0
    while len(out) < count:
        msg = template.replace("{client}", client).replace("{nonce}", str(nonce)).replace("{round}", str(rnd))
        d = hmac.new(server.encode(), msg.encode(), hashlib.sha256).digest()
        out += [int.from_bytes(d[i:i + 4], "big") for i in range(0, 32, 4)]
        rnd += 1
    return out[:count]


def digest_hex(server, client, nonce, rnd=0, template="{client}:{nonce}:{round}"):
    msg = template.replace("{client}", client).replace("{nonce}", str(nonce)).replace("{round}", str(rnd))
    return hmac.new(server.encode(), msg.encode(), hashlib.sha256).hexdigest()


def dice(n):
    return f"{(n * 10001 // TWO32) / 100:.2f}"


def limbo(n, edge_bp=100):
    cents = max(100, (10000 - edge_bp) * TWO32 // (100 * n))
    return f"{cents / 100:.2f}"


def crash_from_hash(h, edge_bp=100):
    r = int(h[:13], 16)
    cents = max(100, (10000 - edge_bp) * TWO52 // (100 * (TWO52 - r)))
    return f"{cents / 100:.2f}"


def plinko(ns, rows):
    path = "".join("R" if n >= 2 ** 31 else "L" for n in ns[:rows])
    return path, path.count("R")


def draw(ns, size, k):
    left, picked = list(range(1, size + 1)), []
    for n in ns[:k]:
        picked.append(left.pop(n * len(left) // TWO32))
    return picked


SEEDS = [
    # The demo pair used on the Provably Fair Guide site, so the numbers can be compared there.
    ("demo-games-server-seed", "demo-games-client-seed"),
    # A second invented pair for this repository.
    ("calculator-demo-server-7f3a", "my-own-client-seed"),
]
NONCES = [0, 1, 2, 41]


def bet_vectors():
    out = []
    for server, client in SEEDS:
        for nonce in NONCES:
            ns = ints(server, client, nonce, 24)
            h = digest_hex(server, client, nonce)
            v = {
                "serverSeed": server,
                "clientSeed": client,
                "nonce": nonce,
                "commitment": hashlib.sha256(server.encode()).hexdigest(),
                "digestRound0": h,
                "firstInt": ns[0],
                "dice": dice(ns[0]),
                "limbo": limbo(ns[0]),
                "limboEdge3": limbo(ns[0], 300),
                "crash": crash_from_hash(h),
                "crashEdge3": crash_from_hash(h, 300),
                "plinko8": dict(zip(("path", "slot"), plinko(ns, 8))),
                "plinko16": dict(zip(("path", "slot"), plinko(ns, 16))),
                "mines3": {"order": draw(ns, 25, 3), "sorted": sorted(draw(ns, 25, 3))},
                "mines24": {"order": draw(ns, 25, 24), "sorted": sorted(draw(ns, 25, 24))},
            }
            out.append(v)
    return out


def chain_vectors():
    # Demo chain from the secret "not-a-real-round": each link is SHA-256 of the raw bytes of the one below it.
    h = hashlib.sha256(b"not-a-real-round").digest()
    chain = [h]
    for _ in range(3):
        chain.append(hashlib.sha256(chain[-1]).digest())
    # chain[0] is played last. Order of play: chain[2] (round 1), chain[1] (round 2), chain[0] (round 3).
    published = chain[3].hex()
    rounds = []
    for i, link in enumerate([chain[2], chain[1], chain[0]], start=1):
        rounds.append({"round": i, "hash": link.hex(), "crash": crash_from_hash(link.hex())})
    return {"secret": "not-a-real-round", "published": published, "rounds": rounds}


def template_vectors():
    server, client = "demo-server-seed-not-a-real-bet", "demo-client-seed"
    out = []
    for template in ["{client}:{nonce}", "{client}:{nonce}:{round}", "{nonce}:{client}", "{client}-{nonce}"]:
        h = digest_hex(server, client, 0, 0, template)
        out.append({"serverSeed": server, "clientSeed": client, "nonce": 0, "template": template,
                    "digest": h, "firstInt": int(h[:8], 16)})
    return out


RFC4231 = [
    # Test cases 1 and 2 of RFC 4231, section 4.
    {"case": 1, "keyHex": "0b" * 20, "dataHex": b"Hi There".hex(),
     "hmacSha256": "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"},
    {"case": 2, "keyHex": b"Jefe".hex(), "dataHex": b"what do ya want for nothing?".hex(),
     "hmacSha256": "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"},
]


def main():
    for v in RFC4231:
        got = hmac.new(bytes.fromhex(v["keyHex"]), bytes.fromhex(v["dataHex"]), hashlib.sha256).hexdigest()
        assert got == v["hmacSha256"], v["case"]
    data = {
        "scheme": "HMAC-SHA256(key = server seed, message = clientSeed:nonce:round), 4 bytes per number, float = n / 2^32",
        "houseEdgeDefault": "1% unless the field name ends in Edge3 (3%)",
        "rfc4231": RFC4231,
        "templates": template_vectors(),
        "bets": bet_vectors(),
        "crashChain": chain_vectors(),
    }
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "vectors.json")
    with open(path, "w") as f:
        json.dump(data, f, indent=2)
        f.write("\n")
    print("wrote", os.path.normpath(path), "with", len(data["bets"]), "bets,",
          len(data["templates"]), "templates,", len(data["crashChain"]["rounds"]), "chain rounds")


if __name__ == "__main__":
    main()
