"""Turns a scan into a page a person can act on: what will break, then what to replace, in order."""
from __future__ import annotations

from collections import defaultdict

from . import rules

SECTIONS = [
    (rules.SECRECY, "REPLACE FIRST: secrets someone can record today and read later",
     "Move to ML-KEM-768, run together with X25519. TLS 1.3 calls the pair X25519MLKEM768."),
    (rules.SIGNATURE, "REPLACE NEXT: signatures, which can be forged once a large quantum computer exists",
     "Move to ML-DSA-65. Ask whoever verifies your signatures first: both sides have to understand it."),
    (rules.KEYS, "KEYS: what they're used for decides which group they belong in",
     "A key that encrypts or agrees on secrets goes in the first group. A key that only signs goes in the second."),
]


def _group(items, key):
    groups = defaultdict(list)
    for item in items: groups[key(item)].append(item)
    return sorted(groups.items(), key=lambda kv: (-len(kv[1]), kv[0]))


def _places(items, most):
    seen = list(dict.fromkeys(f"{x.path}:{x.line}" for x in items))
    lines = [f"      {p}" for p in seen[:most]]
    return lines + ([f"      and {len(seen) - most} more"] if len(seen) > most else [])


def text(result: dict, tests: bool = False, most: int = 5) -> str:
    uses = [u for u in result["uses"] if tests or not u.test]
    breaks = [b for b in result["breaks"] if tests or not b.test]
    todo = [u for u in uses if u.job != rules.DONE]
    count = lambda n, one, many: f"{n:,} {one if n == 1 else many}"
    out = [f"{count(result['files'], 'file', 'files')} read. {count(len(todo), 'use', 'uses')} of encryption that quantum computers break. "
           f"{count(len(breaks), 'place', 'places')} that won't fit the replacement.", ""]
    if hidden := 0 if tests else sum(x.test for x in result["uses"] if x.job != rules.DONE) + sum(x.test for x in result["breaks"]):
        out[1:1] = [f"{count(hidden, 'more finding is', 'more findings are')} in test, example or documentation folders. Add --tests to see {'it' if hidden == 1 else 'them'}."]
    if unread := result["unread"]:
        out[1:1] = [f"{count(len(unread), 'file was', 'files were')}n't read (over 2 MB, no permission, or a notebook saved in an unusual way): {', '.join(unread[:most])}{f' and {len(unread) - most} more' if len(unread) > most else ''}."]
    if other := result["unsupported"]:
        names = ", ".join(f"{name} ({count(n, 'file', 'files')})" for name, n in other.items())
        out[1:1] = [f"Not checked, because quantum-safe-scan can't read these languages yet: {names}."]
    if breaks:
        out += ["FIX BEFORE YOU SWITCH: the new values are bigger, and these places assume the old size", ""]
        for (what, has, needs), items in _group(breaks, lambda b: (b.what, b.has, b.needs)):
            out += [f"  {what}: {has:,} now, about {needs:,} needed"] + _places(items, most)
        out.append("")
    for job, title, advice in SECTIONS:
        items = [u for u in uses if u.job == job]
        if not items: continue
        out += [title, f"  {advice}", ""]
        for name, group in _group(items, lambda u: u.algorithm): out += [f"  {name} ({len(group)})"] + _places(group, most)
        out.append("")
    done = [u for u in uses if u.job == rules.DONE]
    if done: out += [f"ALREADY QUANTUM-SAFE: {len(done)} uses ({', '.join(sorted({u.algorithm.upper() for u in done})[:6])})", ""]
    if todo: out += ["NIST's dates for RSA, ECDSA, EdDSA and Diffie-Hellman: deprecated after 2030, not allowed after 2035 (NIST IR 8547)."]
    return "\n".join(out).rstrip() + "\n"
