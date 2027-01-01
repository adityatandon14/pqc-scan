"""Reads a folder and returns two lists: encryption to replace, and code that won't survive the replacement."""
from __future__ import annotations

import os
import re
from dataclasses import asdict, dataclass
from pathlib import Path

from . import rules, sizes

SKIP = {".git", "node_modules", "vendor", "dist", "build", "target", ".venv", "venv", "__pycache__", ".tox", "site-packages", "third_party"}
TESTS = re.compile(r"(?:^|/)(?:(?:[\w-]*[._-])?tests?|__tests__|[\w-]*testdata|[\w-]*test-?suite[\w-]*|fixtures|spec|examples?|docs?|demos?|tap|test-d|cookbook|testhelpers?|benchmarks?|mocks?)(?:/|$)|(?:^|/)tests?\.\w+$|(?:^|/)test_[^/]+$|[-_.](?:tests?|spec)\.\w+$|Test\.(?:java|kt)$", re.I)
MAX_BYTES = 2_000_000


@dataclass(frozen=True)
class Use:
    path: str; line: int; algorithm: str; job: str; code: str; test: bool


@dataclass(frozen=True)
class Break:
    path: str; line: int; what: str; has: int; needs: int; code: str; test: bool


def strip_comments(text: str, lang: str) -> list[str]:
    """Blanks out comments but keeps line numbers. Strings survive, because 'RS256' in a string is a real finding."""
    if lang in ("java", "js", "go"):
        token = re.compile(r"\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'|`(?:\\.|[^`\\])*`|//[^\n]*|/\*.*?\*/", re.S)
        text = token.sub(lambda m: re.sub(r"[^\n]", " ", m[0]) if m[0].startswith("/") else m[0], text)
    elif lang == "python":
        token = re.compile(r"(?P<doc>^[ \t]*[rRbBuU]{0,2}(?:\"\"\".*?\"\"\"|'''.*?'''))|\"\"\".*?\"\"\"|'''.*?'''|\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'|(?P<hash>#[^\n]*)", re.S | re.M)
        text = token.sub(lambda m: re.sub(r"[^\n]", " ", m[0]) if m["doc"] or m["hash"] else m[0], text)
    elif lang == "sql":
        token = re.compile(r"'(?:''|[^'])*'|--[^\n]*|/\*.*?\*/", re.S)
        text = token.sub(lambda m: re.sub(r"[^\n]", " ", m[0]) if m[0][0] in "-/" else m[0], text)
    elif lang == "config":
        text = re.sub(r"(?m)^[ \t]*[#;][^\n]*", "", text)
        token = re.compile(r"\"(?:\\.|[^\"\\\n])*\"|'[^'\n]*'|(?<=[ \t])#[^\n]*")      # a # after a space starts a comment, unless it's in quotes
        text = token.sub(lambda m: "" if m[0][0] == "#" else m[0], text)
    return text.split("\n")


STRING = re.compile(r"\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|`[^`]*`")


def is_prose(line: str, at: int) -> bool:
    """True if the match sits in a sentence, such as an error message or help text. That's a mention, not a use."""
    for s in STRING.finditer(line):
        if s.start() <= at < s.end():
            return len(re.findall(r"[^\W\d_]{2,}", re.sub(r"[\w-]*\d[\w-]*", "", s[0]))) >= 3
    return False


def uses(lines: list[str], lang: str, path: str, test: bool) -> list[Use]:
    out, text = [], "\n".join(lines)
    active = [rule for rule in rules.RULES if lang in rule.langs and rule.needs in text]
    for n, line in enumerate(lines, 1):
        seen, first = set(), len(out)
        for rule in active:
            for m in rule.pattern.finditer(line):
                if is_prose(line, m.start(1) if m.groups() and m[1] else m.start()):
                    continue
                name = rule.algorithm.replace("$1", m.group(1).strip() if m.groups() else "")
                if rule.job == rules.SECRECY and re.search(r"mlkem|ml-kem|sntrup", name, re.I):
                    continue                                            # a hybrid list: the DONE rule reports it
                if (name, rule.job) not in seen:
                    seen.add((name, rule.job)); out.append(Use(path, n, name, rule.job, line.strip()[:160], test))
        lists = [u for u in out[first:] if u.job == rules.SECRECY and re.search(r"[,:]", u.algorithm)]
        out[first:] = [u for u in out[first:] if not any(u is not x and u.algorithm in re.split(r"[,:]", x.algorithm) for x in lists)]   # one setting, one finding
    return out


def breaks(lines: list[str], lang: str, path: str, test: bool) -> list[Break]:
    out = []
    def add(n, what, has, needs): out.append(Break(path, n, what, has, needs, lines[n - 1].strip()[:160], test))
    for n, line in enumerate(lines, 1):
        for kind, name in rules.NAMES.items():
            for langs, pattern in rules.COLUMNS:
                if lang in langs and (m := re.search(pattern.replace("{name}", name), line, re.I)) and not rules.NOT_PUBLIC_KEY.search(m[1]) and not (kind == "signature" and re.search(r"primary key|unique", line, re.I)) and int(m[m.lastindex]) < sizes.need(kind):
                    add(n, f"{kind} column too small", int(m[m.lastindex]), sizes.need(kind)); break
        if lang in rules.LENGTH_CHECKS and (m := re.search(rules.LENGTH_CHECKS[lang], line, re.I) or re.search(rules.REVERSED_CHECKS[lang], line, re.I)):
            add(n, "code expects the old signature length", int(m[1]), sizes.ML_DSA_65["signature"])
        if lang in rules.BUFFERS and (m := re.search(rules.BUFFERS[lang], line)) and 32 < int(m[2]) < sizes.ML_DSA_65["signature"]:
            add(n, "signature buffer too small", int(m[2]), sizes.ML_DSA_65["signature"])
        if lang in ("python", "js", "java", "go") and rules.COOKIE.search(line):
            add(n, "signed token in a cookie (browsers stop at 4,096 bytes)", 4096, sizes.need("token"))
        if lang == "config":
            for pattern in rules.HEADER_LIMITS:
                if m := re.search(pattern, line, re.I):
                    limit = int(m[1]) * (1024 if m[2] else 1)
                    if limit < sizes.need("token"): add(n, "request header limit is smaller than one signed token", limit, sizes.need("token"))
    return out


def scan(root: str | Path) -> dict:
    root = Path(root); found, broken, files = [], [], 0
    if not root.exists(): raise FileNotFoundError(root)
    paths = [root] if root.is_file() else [Path(d, f) for d, dirs, names in os.walk(root) for f in sorted(names) if not (dirs.__setitem__(slice(None), sorted(x for x in dirs if x not in SKIP)))]
    for p in paths:
        lang = rules.LANGUAGE.get(p.suffix.lower()) or ("config" if p.name in ("sshd_config", "ssh_config") else "pem" if re.fullmatch(r"id_(?:rsa|dsa|ecdsa|ed25519)", p.name) else None)
        if not lang or p.is_symlink() or p.stat().st_size > MAX_BYTES or ".min." in p.name or re.search(r"(?:^|[._-])(?:messages|i18n|locale)", p.name): continue
        rel = p.name if root.is_file() else p.relative_to(root).as_posix(); test = bool(TESTS.search(rel)); files += 1
        lines = strip_comments(p.read_text(encoding="utf-8", errors="ignore"), lang)
        found += uses(lines, lang, rel, test); broken += breaks(lines, lang, rel, test)
    return {"root": str(root), "files": files, "uses": found, "breaks": broken}


def as_dict(r: dict) -> dict:
    return {**r, "uses": [asdict(u) for u in r["uses"]], "breaks": [asdict(b) for b in r["breaks"]]}
