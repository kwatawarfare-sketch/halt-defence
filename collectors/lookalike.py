"""Look-alike (phishing / typosquat) domain scanner for .bw domains.

Generates permutations of a client domain (typos, homoglyphs, IDN, combosquats, zone and TLD swaps)
and optionally checks which ones resolve in DNS. Passive: only standard DNS lookups.

    python3 -m collectors.lookalike demobank.co.bw
    python3 -m collectors.lookalike demobank.co.bw --resolve --json
"""
from __future__ import annotations

import argparse
import json
import socket
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass

BW_ZONES = ["co.bw", "org.bw", "net.bw", "ac.bw", "bw"]
SWAP_TLDS = ["com", "net", "org", "co", "info", "online", "site", "app", "co.za", "africa"]
COMBO_WORDS = ["login", "secure", "online", "portal", "verify", "update", "ebanking", "ib", "my", "bw",
               "botswana", "support", "account", "pay", "mobile", "app"]
HOMOGLYPHS = {"o": ["0"], "0": ["o"], "l": ["1", "i"], "i": ["1", "l"], "1": ["l", "i"], "e": ["3"], "a": ["4"],
              "s": ["5"], "b": ["8", "6"], "g": ["9", "q"], "m": ["rn", "nn"], "w": ["vv"], "d": ["cl"], "u": ["v"],
              "n": ["m"], "c": ["e"], "rn": ["m"]}
IDN_GLYPHS = {"a": "\u0430", "e": "\u0435", "o": "\u043e", "p": "\u0440", "c": "\u0441", "x": "\u0445", "i": "\u0456"}
QWERTY = {
    "q": "wa", "w": "qeas", "e": "wrds", "r": "etdf", "t": "ryfg", "y": "tugh", "u": "yihj", "i": "uojk", "o": "ipkl",
    "p": "ol", "a": "qwsz", "s": "awedxz", "d": "serfcx", "f": "drtgvc", "g": "ftyhbv", "h": "gyujnb", "j": "huikmn",
    "k": "jiolm", "l": "kop", "z": "asx", "x": "zsdc", "c": "xdfv", "v": "cfgb", "b": "vghn", "n": "bhjm", "m": "njk",
}
RISK = {"homoglyph": 9, "idn-homoglyph": 10, "combosquat": 8, "zone-swap": 8, "tld-swap": 7, "dotted-combo": 9,
        "omission": 6, "transposition": 6, "replacement": 5, "insertion": 5, "repetition": 5, "hyphenation": 6,
        "vowel-swap": 5, "bitsquat": 3}


@dataclass
class Candidate:
    domain: str
    fuzzer: str
    risk: int
    unicode: str = ""
    resolves: bool | None = None
    ips: list[str] | None = None


def split_domain(domain: str) -> tuple[str, str]:
    d = domain.lower().strip().rstrip(".")
    for zone in sorted(BW_ZONES, key=len, reverse=True):
        if d.endswith("." + zone):
            label = d[: -(len(zone) + 1)]
            return label.split(".")[-1], zone
    label, _, zone = d.partition(".")
    return label, zone


def _valid(label: str) -> bool:
    return 0 < len(label) <= 63 and not label.startswith("-") and not label.endswith("-") and \
        all(c.isalnum() or c == "-" for c in label)


def generate(domain: str) -> list[Candidate]:
    label, zone = split_domain(domain)
    out: dict[str, Candidate] = {}

    def add(lbl: str, fuzzer: str, z: str = zone, unicode: str = ""):
        if lbl == label and z == zone:
            return
        if not unicode and not _valid(lbl):
            return
        full = f"{lbl}.{z}"
        if full not in out:
            out[full] = Candidate(full, fuzzer, RISK[fuzzer], unicode)

    n = len(label)
    for i in range(n):
        add(label[:i] + label[i + 1:], "omission")
        add(label[:i] + label[i] + label[i:], "repetition")
        if i < n - 1:
            add(label[:i] + label[i + 1] + label[i] + label[i + 2:], "transposition")
        for k in QWERTY.get(label[i], ""):
            add(label[:i] + k + label[i + 1:], "replacement")
            add(label[:i] + k + label[i:], "insertion")
        if label[i] in "aeiou":
            for v in "aeiou":
                if v != label[i]:
                    add(label[:i] + v + label[i + 1:], "vowel-swap")
        for bit in range(8):
            c = chr(ord(label[i]) ^ (1 << bit))
            if c.isalnum() and c.isascii():
                add(label[:i] + c.lower() + label[i + 1:], "bitsquat")
        if 0 < i:
            add(label[:i] + "-" + label[i:], "hyphenation")
    for src, reps in HOMOGLYPHS.items():
        start = label.find(src)
        while start != -1:
            for r in reps:
                add(label[:start] + r + label[start + len(src):], "homoglyph")
            start = label.find(src, start + 1)
    for i, ch in enumerate(label):
        if ch in IDN_GLYPHS:
            uni = label[:i] + IDN_GLYPHS[ch] + label[i + 1:]
            try:
                puny = uni.encode("idna").decode()
            except UnicodeError:
                continue
            add(puny, "idn-homoglyph", unicode=f"{uni}.{zone}")
    for w in COMBO_WORDS:
        add(f"{label}-{w}", "combosquat")
        add(f"{w}-{label}", "combosquat")
        add(f"{label}{w}", "combosquat")
        add(f"{label}-{w}", "combosquat", "com")      # demobank-login.com
    for z in BW_ZONES:
        add(label, "zone-swap", z)
    for t in SWAP_TLDS:
        add(label, "tld-swap", t)
        add(f"{label}-{zone.replace('.', '-')}", "dotted-combo", t)   # demobank-co-bw.com
        add(f"{label}{zone.replace('.', '')}", "dotted-combo", t)       # demobankcobw.com
    return sorted(out.values(), key=lambda c: (-c.risk, c.domain))


def _resolve(c: Candidate, timeout: float) -> Candidate:
    socket.setdefaulttimeout(timeout)
    try:
        infos = socket.getaddrinfo(c.domain, None)
        c.ips = sorted({i[4][0] for i in infos})[:4]
        c.resolves = True
    except (socket.gaierror, socket.timeout, UnicodeError, OSError):
        c.resolves, c.ips = False, []
    return c


def resolve_all(cands: list[Candidate], workers: int = 32, timeout: float = 3.0) -> list[Candidate]:
    with ThreadPoolExecutor(max_workers=workers) as ex:
        return list(ex.map(lambda c: _resolve(c, timeout), cands))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Look-alike domain scanner (.bw aware)")
    ap.add_argument("domain")
    ap.add_argument("--resolve", action="store_true", help="check DNS for each candidate")
    ap.add_argument("--only-live", action="store_true", help="with --resolve, print only resolving domains")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    cands = generate(a.domain)
    if a.resolve:
        cands = resolve_all(cands)
        if a.only_live:
            cands = [c for c in cands if c.resolves]
    if a.json:
        print(json.dumps([asdict(c) for c in cands], indent=2, ensure_ascii=False))
    else:
        for c in cands:
            live = "" if c.resolves is None else ("LIVE " + ",".join(c.ips or []) if c.resolves else "-")
            print(f"{c.risk:>2}  {c.fuzzer:<14} {c.domain:<40} {c.unicode:<28} {live}")
        print(f"\n{len(cands)} candidates for {a.domain}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
