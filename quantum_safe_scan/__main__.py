"""quantum-safe-scan PATH: find encryption that quantum computers break, and the code that breaks when you replace it."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import cbom, report, rules
from .scan import as_dict, scan


def main(argv: list[str] | None = None) -> int:
    a = argparse.ArgumentParser(prog="quantum-safe-scan", description=__doc__)
    a.add_argument("path")
    a.add_argument("--tests", action="store_true", help="include test, example and documentation folders")
    a.add_argument("--all", action="store_true", help="list every place instead of the first five")
    a.add_argument("--json", metavar="FILE", help="write every finding as JSON")
    a.add_argument("--cbom", metavar="FILE", help="write a CycloneDX 1.6 cryptography inventory")
    a.add_argument("--fail-on", choices=["secrecy", "breaks", "any"], help="exit with 1 if any are found, to stop new ones in CI")
    o = a.parse_args(argv)
    try: result = scan(o.path)
    except FileNotFoundError: print(f"quantum-safe-scan: no such file or folder: {o.path}", file=sys.stderr); return 2
    print(report.text(result, o.tests, 10**9 if o.all else 5), end="")
    for file, content in ((o.json, lambda: as_dict(result)), (o.cbom, lambda: cbom.build(result, o.tests))):
        if not file: continue
        try: Path(file).write_text(json.dumps(content(), indent=1))
        except OSError as e: print(f"quantum-safe-scan: can't write {file}: {e.strerror}", file=sys.stderr); return 2
    uses = [u for u in result["uses"] if (o.tests or not u.test) and u.job != rules.DONE]
    breaks = [b for b in result["breaks"] if o.tests or not b.test]
    bad = {None: False, "secrecy": any(u.job == rules.SECRECY for u in uses), "breaks": bool(breaks), "any": bool(uses or breaks)}[o.fail_on]
    return int(bad)


if __name__ == "__main__":
    raise SystemExit(main())
