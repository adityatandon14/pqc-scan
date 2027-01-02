"""Writes the findings as a CBOM (cryptography bill of materials) in CycloneDX 1.6, the format security teams already collect."""
from __future__ import annotations

from collections import defaultdict

from . import __version__, rules

PRIMITIVE = {rules.SECRECY: "key-agree", rules.SIGNATURE: "signature", rules.KEYS: "unknown"}


def primitive(u) -> str:
    if u.job == rules.DONE: return "kem" if "kem" in u.algorithm.lower() or "sntrup" in u.algorithm.lower() else "signature"
    return "pke" if u.job == rules.SECRECY and u.algorithm.startswith("RSA") else PRIMITIVE[u.job]


def level(u) -> int:
    """NIST's 1 to 5 scale. 0 means a quantum computer breaks it. Left at 1 when a safe name doesn't give its size."""
    if u.job != rules.DONE: return 0
    n = u.algorithm.replace("-", "").upper()
    return 5 if "1024" in n or "DSA87" in n else 3 if "768" in n or "DSA65" in n else 2 if "DSA44" in n else 1


def build(result: dict, tests: bool = False) -> dict:
    groups = defaultdict(list)
    for u in result["uses"]:
        if tests or not u.test: groups[(u.algorithm, primitive(u), level(u))].append(u)
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "metadata": {"tools": {"components": [{"type": "application", "name": "quantum-safe-scan", "version": __version__}]}},
            "components": [{"type": "cryptographic-asset", "bom-ref": f"crypto/{i}", "name": name,
                            "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": prim, "nistQuantumSecurityLevel": lvl}},
                            "evidence": {"occurrences": [{"location": u.path, "line": u.line} for u in items]}}
                           for i, ((name, prim, lvl), items) in enumerate(sorted(groups.items()), 1)]}
