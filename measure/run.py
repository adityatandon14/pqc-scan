"""How much does quantum-safe-scan miss? Checks it against a second method that works differently.

Python: parse each file, follow its imports from `cryptography`, and list every public-key call.
Go: read which names each file imports the crypto packages under, and list every public-key call on them.
Then see how many of those lines quantum-safe-scan also reported. Run: python measure/run.py FOLDER (projects are cloned there).
"""
from __future__ import annotations

import ast
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
from quantum_safe_scan.scan import SKIP, scan  # noqa: E402

CALLS = {"generate_private_key", "derive_private_key", "ECDH", "ECDSA", "OAEP", "PSS", "PKCS1v15", "generate_parameters", "DHParameterNumbers"}
KEY_CLASSES = {"X25519PrivateKey", "X448PrivateKey", "Ed25519PrivateKey", "Ed448PrivateKey"}
GO = {"crypto/rsa": r"(?:Encrypt|Decrypt|Sign|Verify|Generate)\w*", "crypto/ecdsa": r"(?:Sign|Verify|Generate)\w*", "crypto/ed25519": r"(?:Sign|Verify|Generate)\w*",
      "crypto/ecdh": r"(?:P256|P384|P521|X25519)", "golang.org/x/crypto/curve25519": r"(?:X25519|ScalarMult|ScalarBaseMult)"}


def python_calls(text: str) -> set[int]:
    try: tree = ast.parse(text)
    except (SyntaxError, ValueError): return set()
    modules, names = set(), {}
    for n in ast.walk(tree):
        if isinstance(n, ast.ImportFrom) and n.module and "asymmetric" in n.module:
            for a in n.names:
                if n.module.endswith("asymmetric"): modules.add(a.asname or a.name)
                else: names[a.asname or a.name] = a.name
    lines = set()
    for n in (x for x in ast.walk(tree) if isinstance(x, ast.Call)):
        f = n.func
        if isinstance(f, ast.Name) and names.get(f.id) in CALLS: lines.add(f.end_lineno)
        if isinstance(f, ast.Attribute):
            base = f.value; name = base.attr if isinstance(base, ast.Attribute) else base.id if isinstance(base, ast.Name) else None
            if (isinstance(base, ast.Name) and base.id in modules and f.attr in CALLS) or (names.get(name, name) in KEY_CLASSES and f.attr in ("generate", "from_private_bytes")): lines.add(f.end_lineno)
    return lines


def go_calls(text: str) -> set[int]:
    text, lines = re.sub(r"(?m)^[ \t]*//.*$", "", text), set()
    for package, operations in GO.items():
        if m := re.search(r'(?m)^\s*(?:import\s+)?(\w+\s+)?"' + re.escape(package) + '"', text):
            name = (m[1] or package.split("/")[-1]).strip()
            lines |= {n for n, line in enumerate(text.split("\n"), 1) if re.search(rf"\b{name}\.{operations}\(", line)}
    return lines


def main(folder: str) -> None:
    totals: dict[tuple[str, str], list[int]] = {}
    for row in (Path(__file__).parent / "projects.txt").read_text().splitlines():
        if row.startswith("#") or not row.strip(): continue
        name, commit, seen = row.split(); root = Path(folder) / name.replace("/", "__")
        if not root.exists():
            root.mkdir(parents=True)
            for c in (["init", "-q"], ["fetch", "-q", "--depth", "1", f"https://github.com/{name}", commit], ["checkout", "-q", "FETCH_HEAD"]): subprocess.run(["git", *c], cwd=root, check=True)
        reported = {(u.path, u.line) for u in scan(root)["uses"]}
        for language, suffix, calls in (("Python", ".py", python_calls), ("Go", ".go", go_calls)):
            real = {(p.relative_to(root).as_posix(), n) for p in root.rglob(f"*{suffix}") if p.is_file() and not SKIP & set(p.relative_to(root).parts) for n in calls(p.read_text(errors="ignore"))}
            if not real: continue
            t = totals.setdefault((seen, language), [0, 0]); t[0] += len(real & reported); t[1] += len(real)
            missed = sorted(real - reported); print(f"{name:45} {language:7} {len(real & reported):4} of {len(real):4}" + (f"   missed {missed[0][0]}:{missed[0][1]}" if missed else ""))
    print()
    for (seen, language), (hit, n) in sorted(totals.items()): print(f"{seen:8} {language:7} {hit} of {n} ({hit / n:.1%})")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "measured-projects")
