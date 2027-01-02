"""Reads a folder and returns two lists: encryption to replace, and code that won't survive the replacement."""
from __future__ import annotations

import base64
import json
import os
import re
from collections import Counter
from dataclasses import asdict, dataclass, replace
from pathlib import Path

from . import rules, sizes

SKIP = {".git", "node_modules", "vendor", "dist", "build", "target", ".venv", "venv", "__pycache__", ".tox", "site-packages", "third_party"}
TESTS = re.compile(r"(?:^|/)(?:(?:[\w-]*[._-])?tests?|__tests__|\.snapshots|__snapshots__|[\w-]*testdata|[\w-]*test-?suite[\w-]*|fixtures|spec|examples?|docs?|demos?|tap|test-d|cookbook|testhelpers?|benchmarks?|mocks?)(?:/|$)|(?:^|/)tests?\.\w+$|(?:^|/)test_[^/]+$|[-_.](?:tests?|spec)\.\w+$|Test\.(?:java|kt)$", re.I)
MAX_BYTES = 2_000_000


@dataclass(frozen=True)
class Use:
    path: str; line: int; algorithm: str; job: str; code: str; test: bool


@dataclass(frozen=True)
class Break:
    path: str; line: int; what: str; has: int; needs: int; code: str; test: bool


def strip_comments(text: str, lang: str) -> list[str]:
    """Blanks out comments but keeps line numbers. Strings survive, because 'RS256' in a string is a real finding."""
    if lang in ("java", "js", "go", "csharp", "prisma"):
        pattern = r"(?<=[(,=:\[!&|?{};])[ \t]*/(?![*/])(?:\\.|\[(?:\\.|[^\]\\\n])*\]|[^/\\\n\[])+/|" if lang == "js" else ""      # in /\/*$/ the /* doesn't start a comment
        token = re.compile(pattern + r"\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'|`(?:\\.|[^`\\])*`|(?P<comment>//[^\n]*|/\*.*?\*/)", re.S)
        text = token.sub(lambda m: re.sub(r"[^\n]", " ", m[0]) if m["comment"] else m[0], text)
    elif lang == "rust":      # 'a is a lifetime, not the start of a string
        token = re.compile(r"r(#*)\".*?\"\1|\"(?:\\.|[^\"\\])*\"|'(?:\\[^\n']+|\\'|[^'\\\n])'|//[^\n]*|/\*.*?\*/", re.S)
        text = token.sub(lambda m: re.sub(r"[^\n]", " ", m[0]) if m[0].startswith("/") else m[0], text)
    elif lang == "python":
        token = re.compile(r"(?P<doc>^[ \t]*[rRbBuU]{0,2}(?:\"\"\".*?\"\"\"|'''.*?'''))|\"\"\".*?\"\"\"|'''.*?'''|\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'|(?P<hash>#[^\n]*)", re.S | re.M)
        text = token.sub(lambda m: re.sub(r"[^\n]", " ", m[0]) if m["doc"] or m["hash"] else m[0], text)
    elif lang == "sql":
        token = re.compile(r"'(?:''|[^'])*'|--[^\n]*|/\*.*?\*/", re.S)
        text = token.sub(lambda m: re.sub(r"[^\n]", " ", m[0]) if m[0][0] in "-/" else m[0], text)
    elif lang in ("config", "shell"):
        if lang == "config": text = re.sub(r"(?s)<!--.*?-->", lambda m: re.sub(r"[^\n]", " ", m[0]), text)
        text = re.sub(r"(?m)^[ \t]*[#;][^\n]*", "", text)
        token = re.compile(r"\"(?:\\.|[^\"\\\n])*\"|'[^'\n]*'|(?<=[ \t])#[^\n]*")      # a # after a space starts a comment, unless it's in quotes
        text = token.sub(lambda m: "" if m[0][0] == "#" else m[0], text)
    return text.split("\n")


TURNED_AWAY = "over the limit an input check allows"
STRING = re.compile(r"\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|`[^`]*`")


def is_prose(line: str, at: int, strict: bool = False) -> bool:
    """True if the match sits in a sentence, such as an error message or help text. That's a mention, not a use.
    `strict` also counts text without spaces, such as the path /truststores-ml-dsa/roots.pem."""
    if re.match(r"(?:ssh-|ecdsa-sha2-)[\w-]+ AAAA", line[at:]): return False      # a whole SSH key, not words
    for s in STRING.finditer(line):
        if s.start() <= at < s.end():
            return (strict or " " in s[0]) and len(re.findall(r"[^\W\d_]{2,}", re.sub(r"[\w-]*\d[\w-]*", "", s[0]))) >= 3
    return False


SAYS = re.compile(r"\s*(?:echo|printf|log\w*|info|warn\w*|die|fail|error)\b(?!.*[|>])")      # a message on screen, unless it's piped into something
SWITCHED_OFF = re.compile(r"exclu|insecure|disab|weak|deny|denied|block|forbid|banned|unsupported|disallow", re.I)


def list_around(lines: list[str], n: int, most: int = 60) -> tuple[str, str]:
    """For line n inside a list written over several lines: the line that opens the list, and everything in it."""
    depth = lambda x: len(x) - len(x.lstrip())
    own = depth(lines[n - 1]); inside = lambda x: not x.strip() or depth(x) >= own
    top = n - 1
    while top >= 0 and n - top < most and inside(lines[top]): top -= 1
    if top < 0 or not lines[top].rstrip().endswith(("{", "[", "(")) or re.match(r"[\s}]*(?:if|else|for|func|function|while|switch|case|def|class|try)\b", lines[top]): return "", lines[n - 1]
    end = n
    while end < len(lines) and end - n < most and inside(lines[end]): end += 1
    return lines[top], "\n".join(lines[top:end])


def uses(lines: list[str], lang: str, path: str, test: bool) -> list[Use]:
    out, text = [], "\n".join(lines)
    active = [rule for rule in rules.RULES if lang in rule.langs and rule.applies(text)]
    renamed = {new: old for imports, pair in [rules.RENAMED[lang]] for m in imports.finditer(text) for old, new in pair.findall(m[m.lastindex]) if not re.match(r"_?generate_(?:rsa|ec|dsa)_", new)} if lang in rules.RENAMED else {}
    if lang == "go": renamed = {m[1]: m[m.lastgroup] for m in rules.GO_RENAMED.finditer(text) if m[1] != m[m.lastgroup]}
    if lang == "rust": renamed = rules.rust_renamed(text)
    if lang == "js": renamed = {**renamed, **rules.js_renamed(text)}
    other_names = re.compile(rf"(?<![\w.:])({'|'.join(map(re.escape, renamed))})(?=[.(]|::)") if renamed else None
    joined = set()                                                          # what the line before already reported from this one
    nothing = set()                                                         # lines no rule matches. Generated code repeats the same ones thousands of times
    for n, line in enumerate(lines, 1):
        seen, first, own = joined, len(out), len(line); joined = set()
        if not line or line.isspace(): continue
        if lang in ("java", "js", "csharp") and line.rstrip().endswith("(") and n < len(lines): line = line.rstrip() + lines[n].strip(); joined = seen      # the name is often on the next line
        shown = line
        if lang in ("shell", "config") and line.rstrip().endswith("\\"):      # a command that carries on below
            end = n
            while end < len(lines) and end - n < 30 and lines[end - 1].rstrip().endswith("\\"): end += 1
            line = " ".join(x.rstrip().removesuffix("\\") for x in lines[n - 1:end]); joined = seen
        if lang == "js": line = re.sub(r"\(0,\s*([\w$.]+)\)\(", r"\1(", line); line = re.sub(r"\b(\w+?)_\d+(?:\.default)?\.(?=\w)", r"\1.", line)      # TypeScript turns crypto.sign() into (0, crypto_1.sign)()
        if other_names: line = other_names.sub(lambda m: renamed[m[1]], line)
        if line in nothing: continue
        matched = False
        for rule in active:
            for m in rule.pattern.finditer(line):
                matched = True
                if m.start() >= own: continue
                if lang == "shell" and SAYS.match(line): continue
                if lang not in ("json", "shell") and is_prose(line, m.start(1) if m.groups() and m[1] else m.start(), rule.job == rules.DONE):
                    continue
                if rule.job == rules.SECRECY and lang in ("go", "java", "js", "python", "csharp", "rust") and re.search(r"TLS_|DHE|tls\.|kx_group|NamedGroup", m[0]):
                    opens, whole = list_around(lines, n)
                    if SWITCHED_OFF.search(opens) or ("tls.C" in m[0] or "tls.X" in m[0] or "kx_group" in m[0] or "NamedGroup" in m[0]) and "MLKEM" in whole: continue      # turned off, or already paired with ML-KEM
                name = rule.algorithm.replace("$1", m.group(1).strip() if m.groups() else "")
                if lang in ("shell", "config", "go", "csharp", "rust", "java", "python"): name = rules.SPELLING.get(name, name)
                if rule.job == rules.SECRECY and re.search(r"mlkem|ml-kem|sntrup", name, re.I):
                    continue                                            # a hybrid list: the DONE rule reports it
                if (name, rule.job) not in seen:
                    seen.add((name, rule.job)); out.append(Use(path, n, name, rule.job, shown.strip()[:160], test))
        if not matched: nothing.add(line); continue
        lists = [u for u in out[first:] if u.job == rules.SECRECY and re.search(r"[,:]", u.algorithm)]
        out[first:] = [u for u in out[first:] if not any(u is not x and u.algorithm in re.split(r"[,:]", x.algorithm) for x in lists)]   # one setting, one finding
    for m in rules.CURVE_LIST.finditer(text) if lang == "config" else ():
        names = re.findall(r"[\w-]*\w", re.sub(r"(?m)^[ ]*-", "", m["items"]))
        if "mlkem" not in m["items"].lower(): out.append(Use(path, text.count("\n", 0, m.start("items")) + 1, ",".join(names), rules.SECRECY, lines[text.count("\n", 0, m.start("items"))].strip()[:160], test))
    return out


def key_files(lines: list[str], path: str, test: bool, pasted: bool = False) -> list[Use]:
    """Keys that don't say what they are on their first line. The algorithm is a number near the start of the contents.
    `pasted` is for keys inside code or settings, where quotes and "\\n" come between the lines."""
    out, text = [], "\n".join(lines)
    for m in rules.PASTED_KEY.finditer(text) if pasted else ():
        out.append(Use(path, text.count("\n", 0, m.start()) + 1, rules.SPELLING.get(m["kind"], m["kind"]), rules.KEYS, m[0].split("\n")[0][:160], test))
    for m in (rules.KEY_IN_CODE if pasted else rules.KEY_FILE).finditer(text):
        body = re.sub(r"\\[nr]|[\"'`]\s*\+\s*[\"'`]|[\s\"',`]", "", m[1]) if pasted else re.sub(r"\s", "", m[1])
        if pasted and len(body) < 40: continue      # only the first line of a key, to check what a file holds
        try: start = base64.b64decode(body[:80] + "==")
        except ValueError: start = b""
        if "OPENSSH" in m[0]:
            try: start = base64.b64decode(body[:400])
            except ValueError: start = b""
            name, job = next((v for k, v in rules.SSH_TYPES.items() if k in start), ("SSH key, type not readable", rules.KEYS))
        else: name, job = next((v for k, v in rules.KEY_TYPES.items() if bytes([6, len(k) // 2]) + bytes.fromhex(k) in start), (("public" if "PUBLIC" in m[0] else "private") + " key, type not readable", rules.KEYS))
        if pasted and "not readable" in name and "ENCRYPTED" not in m[0]: continue      # made-up text in a test or a guide
        out.append(Use(path, text.count("\n", 0, m.start()) + 1, name, job, m[0].split("\n")[0][:160], test))
    return out


def whole_call(lines: list[str], n: int, most: int = 8) -> str:
    """Line n, joined with the ones after it until its brackets close. Columns are often written over several lines."""
    out = lines[n - 1]
    for line in lines[n:n + most]:
        if sum(map(out.count, "({")) <= sum(map(out.count, ")}")): break
        out += " " + line.strip()
    return out


def one_call(lines: list[str], n: int, start: int, most: int = 12) -> str:
    """The call that starts at `start` on line n, up to the bracket that closes it, even if that is some lines below."""
    text, depth = " ".join([lines[n - 1][start:], *(x.strip() for x in lines[n:n + most])]), 0
    for at, c in enumerate(text):
        depth += (c == "(") - (c == ")")
        if c == ")" and not depth: return text[:at + 1]
    return lines[n - 1][start:]


def tests_start(lines: list[str]) -> int | None:
    """Rust keeps its tests at the end of the file they test. The line they start on, if there are any."""
    text = "\n".join(lines)
    m = re.search(r"(?m)^\s*#\[cfg\(test\)\]\s*(?:#\[[^\]]*\]\s*)*(?:pub\s+)?mod\s+\w+\s*\{", text)
    return text.count("\n", 0, m.start()) + 1 if m else None


def looked_up_by(text: str) -> list[tuple[int, int]]:
    """Tables in a SQL file whose key is a signature, as (first line, last line). A value that rows are looked up by is a hash or an HMAC.
    The key can be at the end of the table, or in a statement of its own after it."""
    out, key = [], r"(?:PRIMARY\s+KEY|UNIQUE(?:\s+(?:KEY|INDEX))?)\s*(?:[\"`\[]?\w+[\"`\]]?\s*)?\(\s*[\"`\[]?\w*signature\b"
    for m in re.finditer(r"\bCREATE\s+(?:\w+\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([^\s(]+)\s*\(.*?(?:;|\Z)", text, re.I | re.S):
        name = re.escape(re.split(r"\.", m[1])[-1].strip("\"`[]"))
        later = rf"\bALTER\s+TABLE\s+(?:ONLY\s+)?(?:[\w\"`]+\.)?[\"`\[]?{name}[\"`\]]?\s[^;]*?{key}|\bCREATE\s+UNIQUE\s+INDEX\s[^;(]*\bON\s+(?:ONLY\s+)?(?:[\w\"`]+\.)?[\"`\[]?{name}[\"`\]]?\s*(?:USING\s+\w+\s*)?\(\s*[\"`\[]?\w*signature\b"
        if re.search(key, m[0], re.I) or re.search(later, text, re.I): out.append((text.count("\n", 0, m.start()) + 1, text.count("\n", 0, m.end()) + 1))
    return out


SIZED = re.compile(r"sig|key|jwt|token|column|field|cookie|header|buffer", re.I)      # every size rule needs one of these in the line, so the rest can be skipped


def breaks(lines: list[str], lang: str, path: str, test: bool) -> list[Break]:
    out, keyed = [], looked_up_by("\n".join(lines)) if lang == "sql" else []
    whole = "\n".join(lines).lower()
    hmacs = "hmac" in whole and not re.search(r"ed25519|eddsa|ecdsa|secp\d|schnorr|\brsa|rsa[_-]|\b[erp]s256|p-?256", whole)      # a file that only makes secret-key codes
    macs = {m[1].lower() for line in lines if "hmac" in line.lower() and "sig" in line.lower() for m in re.finditer(r"\b(\w*sig(?:nature)?\w*)\s*(?::\s*\w+\s*)?:?=(?!=)[^=].*hmac", line, re.I)}      # const signature = createHmac(...): its length won't change
    def add(n, what, has, needs): out.append(Break(path, n, what, has, needs, lines[n - 1].strip()[:160], test))
    def column(n, kind, name, has, raw, rest, what="column too small"):
        needs = sizes.need(kind, raw)
        if has < sizes.SMALLEST[kind]: return      # too short even for today's, so it holds something else: key_signature VARCHAR(16) in a music library
        if has < needs and not rules.NOT_PUBLIC_KEY.search(name) and not rules.DESCRIBES.search(name) and not (kind == "signature" and (re.search(r"primary key|unique", rest, re.I) or any(a <= n <= b for a, b in keyed))): add(n, f"{kind} {what}", has, needs)
    for n, line in enumerate(lines if lang != "json" else [], 1):
        if not SIZED.search(line): continue
        named = re.search(r"sig|key|jwt|token|column|(?:add|alter)field", line, re.I)
        own = len(line); call = whole_call(lines, n) if named and lang in ("python", "js", "csharp") else line
        for kind, name in rules.NAMES.items() if named else ():
            for langs, pattern in rules.COLUMNS + rules.INPUT_LIMITS:
                if lang not in langs: continue
                what = TURNED_AWAY if (langs, pattern) in rules.INPUT_LIMITS else "column too small"
                for m in re.finditer(pattern.replace("{name}", name), call, re.I):
                    if m.start() > own: continue
                    rest = line[m.end():].split(",")[0] if lang == "sql" else call      # in SQL, "primary key" may belong to another column
                    column(n, kind, m[1], int(m[m.lastindex]), bool(rules.RAW.search(m[0])), rest, what)
        if lang in rules.LENGTH_CHECKS and (m := re.search(rules.LENGTH_CHECKS[lang], line, re.I) or re.search(rules.REVERSED_CHECKS[lang], line, re.I)) and not rules.NOT_SIG.search(m[0]) and not rules.SEVERAL.search(m[0]) and not macs & set(re.findall(r"\w+", m[0].lower())):
            add(n, "code expects the old signature length", int(m[1]) if m[1].isdigit() else 64, sizes.ML_DSA_65["signature"])
        elif lang in rules.LENGTH_CHECKS and not hmacs and (m := rules.LENGTH_CONSTANT.search(line)) and not rules.NOT_SIG.search(m[1]) and not rules.NOT_PUBLIC_KEY.search(m[1]):
            add(n, "code expects the old signature length", int(m[2]), sizes.ML_DSA_65["signature"])
        elif lang in rules.HALVES and re.search(rules.HALVES[lang], line, re.I):
            add(n, "code splits an old signature into two halves", 64, sizes.ML_DSA_65["signature"])
        elif lang in rules.CUT_OUT and (m := re.search(rules.CUT_OUT[lang], line)) and not (hmacs and ".read" in m[0]) and not rules.NOT_SIG.search(m[0].split("=")[0]):
            add(n, "code expects the old signature length", int(m[m.lastindex]), sizes.ML_DSA_65["signature"])
        elif lang in rules.CUT_FROM and (m := re.search(rules.CUT_FROM[lang], line)) and rules.cut_size(*m.groups()[1:]) == 64 and not rules.NOT_SIG.search(m[1]):
            add(n, "code expects the old signature length", 64, sizes.ML_DSA_65["signature"])
        elif lang in rules.LENGTH_CHECKS and not any(b.line == n for b in out) and re.search(r"(?<![a-z])sig(?:nature)?|[a-z]Sig(?:nature)?", line, re.I) and (m := rules.FIXED_PATTERN.search(line)) and not rules.NOT_SIG.search(line) and not rules.NOT_PUBLIC_KEY.search(line) and not macs & set(re.findall(r"\w+", line.lower())):
            hexed = not re.search(r"[g-zG-Z+/_]|\\w", m[1].replace("a-f", "").replace("A-F", ""))
            add(n, "code expects the old signature length", int(m[2]), sizes.ML_DSA_65["signature"] * 2 if hexed else sizes.need("signature"))
        if lang in rules.KEY_CHECKS and (m := re.search(rules.KEY_CHECKS[lang], line, re.I)) and not rules.NOT_PUBLIC_KEY.search(m[0]) and not re.search(r"_?(?:ids?|name|path|url)\b", m[0], re.I):
            add(n, "code expects the old public key length", int(m[m.lastindex]), sizes.ML_DSA_65["public key"])
        for m in rules.TINY.finditer(line) if lang == "sql" else ():
            kind = next((k for k, name in rules.NAMES.items() if re.fullmatch(name, m["name"], re.I)), None)
            if kind: column(n, kind, m["name"], 255, m["type"].upper() == "BLOB", line[m.end():].split(",")[0])
        if lang in rules.HEADER_LIMITS_IN_CODE and (m := re.search(rules.HEADER_LIMITS_IN_CODE[lang], line)) and int(m[1]) < sizes.need("token"):
            add(n, "request header limit is smaller than one signed token", int(m[1]), sizes.need("token"))
        if lang in rules.BUFFERS and (m := re.search(rules.BUFFERS[lang], line)) and 32 < int(m[m.lastindex]) < sizes.ML_DSA_65["signature"] and not rules.NOT_SIG.search(m[0]):
            add(n, "signature buffer too small", int(m[m.lastindex]), sizes.ML_DSA_65["signature"])
        if lang in ("python", "js", "java", "go", "csharp") and (rules.COOKIE.search(line) or (m := rules.SETS_COOKIE.search(line)) and rules.COOKIE.search(one_call(lines, n, m.start()))):
            add(n, "signed token in a cookie (browsers stop at 4,096 bytes)", 4096, sizes.need("token"))
        if lang == "config":
            for pattern, what in [(p, "request header limit") for p in rules.HEADER_LIMITS] + [(rules.RESPONSE_BUFFER, "response header buffer")]:
                if m := re.search(pattern, line, 0 if pattern is rules.RESPONSE_BUFFER else re.I):
                    limit = int(m[1]) * {"k": 1024, "m": 1024 ** 2}.get(m[2].lower(), 1)
                    if limit < sizes.need("token"): add(n, f"{what} is smaller than one signed token", limit, sizes.need("token"))
    if lang in rules.SCHEMA_LIMITS and "maxLength" in (text := "\n".join(lines)):
        for kind, name in rules.NAMES.items():
            for m in re.finditer(rules.SCHEMA_LIMITS[lang].replace("{name}", name), text, re.M):
                column(text.count("\n", 0, m.start("size")) + 1, kind, m["name"], int(m["size"]), False, "", TURNED_AWAY)
    if lang == "csharp":
        text = "\n".join(lines)
        for pattern, what in ((rules.ATTRIBUTE, TURNED_AWAY), (rules.FLUENT, "column too small")):
            for m in pattern.finditer(text):
                kind = next((k for k, name in rules.NAMES.items() if re.fullmatch(name, m["name"], re.I)), None)
                if kind: column(text.count("\n", 0, m.start("size")) + 1, kind, m["name"], int(m["size"]), bool(rules.RAW.search((m["type"] or "") + m[0][-30:])), "", what)
    if lang in ("java", "js"):
        text = "\n".join(lines)
        for m in rules.ANNOTATED.finditer(text):
            plain = rules.ANNOTATED_PLAIN.get(m["by"]) if lang == "js" else None
            size, name = plain and plain.match(m["args"]) or rules.ANNOTATED_SIZE.search(m["args"]), m["name"] or m["name2"]
            kind = next((k for k, pattern in rules.NAMES.items() if re.fullmatch(pattern, name, re.I)), None)
            if size and kind: column(text.count("\n", 0, m.start("args") + size.start()) + 1, kind, name, int(size[size.lastindex]), bool(rules.RAW.search((m["type"] or m["type2"]) + size[0])), m["args"], "column too small" if m["by"] == "Column" else TURNED_AWAY)
    return out


def is_test(path: str) -> bool:
    """A Java package can be called com.example.demo without being an example, so only the folders above src/main and the file name count."""
    return bool(TESTS.search(re.sub(r"(^|/)src/main/(?:java|kotlin|scala)/(?:.*/)?", r"\1src/main/", path)))


COPIES = re.compile(r"\.(?:template|tmpl|tpl|j2|jinja2?|erb|in|dist|example|sample)$", re.I)      # nginx.conf.template is read like nginx.conf
SERVER_FOLDERS = re.compile(r"(?:^|/)(?:sites-(?:enabled|available)|sshd?_config\.d)/[^/.]+$")      # nginx and Apache keep these without a file ending
SHEBANG = re.compile(r"#!.*\b(?:(?P<shell>(?:ba|z|da|k)?sh)|(?P<python>python)[\d.]*|(?P<js>node))\b")


def language(name: str) -> str | None:
    if re.fullmatch(r"(?:[\w.-]+)?\.env(?:\.[\w.-]+)?|sshd?_config|\.htaccess|Caddyfile", name): return "config"
    if re.fullmatch(r"(?:Dockerfile|Containerfile|GNUmakefile|[Mm]akefile|Jenkinsfile)(?:\.[\w.-]+)?", name): return "shell"
    if re.fullmatch(r"id_(?:rsa|dsa|ecdsa|ed25519)|ssh_host_\w+_key|authorized_keys", name): return "pem"
    return rules.LANGUAGE.get(Path(name).suffix.lower()) or (language(COPIES.sub("", name)) if COPIES.search(name) else None)


def language_inside(path: Path) -> str | None:
    """Scripts often have no file ending. Their first line says what runs them."""
    try:
        with open(path, "rb") as f: first = f.read(2) == b"#!" and "#!" + f.readline(200).decode("utf-8", "ignore")
    except OSError: return None
    return m.lastgroup if first and (m := SHEBANG.match(first)) else None


def notebook(text: str) -> str | None:
    """The code in a Jupyter notebook, on the line numbers of the file itself. Text cells and saved output are left blank.
    None if it isn't written the usual way, one line of code per line."""
    out, code, source = [], False, False
    for line in text.split("\n"):
        if m := re.match(r'\s*"cell_type":\s*"(\w+)"', line): code = m[1] == "code"
        inside = source and re.fullmatch(r'\s*("(?:\\.|[^"\\])*"),?\s*', line)
        out.append(json.loads(inside[1], strict=False).rstrip("\n").replace("\n", " ") if inside and code else "")
        source = bool(re.match(r'\s*"source":\s*\[\s*$', line) or inside)
    return None if not any(out) and re.search(r'"cell_type":\s*"code"', text) and not re.search(r'"source":\s*\[\s*\]', text) else "\n".join(out)


def read(path: Path) -> str:
    text = path.read_text(encoding="utf-8", errors="ignore")
    return path.read_text(encoding="utf-16", errors="ignore") if "\0" in text[:200] and path.read_bytes()[:2] in (b"\xff\xfe", b"\xfe\xff") else text      # SQL Server saves its scripts as UTF-16


def scan(root: str | Path) -> dict:
    root = Path(root); found, broken, unread, unsupported, files = [], [], [], Counter(), 0
    if not root.exists(): raise FileNotFoundError(root)
    paths = [root] if root.is_file() else [Path(d, f) for d, dirs, names in os.walk(root) for f in sorted(names) if not (dirs.__setitem__(slice(None), sorted(x for x in dirs if x not in SKIP)))]
    for p in paths:
        if p.exists() and not p.is_file(): continue      # a named pipe would wait for ever
        rel = p.name if root.is_file() else p.relative_to(root).as_posix()
        lang = language(p.name) or ("config" if SERVER_FOLDERS.search(rel) else language_inside(p) if "." not in p.name and p.is_file() and not p.is_symlink() else None)
        if not lang and (other := rules.UNSUPPORTED.get(p.suffix.lower())) and not p.is_symlink(): unsupported[other] += 1
        if not lang or p.is_symlink() or ".min." in p.name or re.search(r"(?:^|[._-])(?:messages|i18n|locale)", p.name): continue
        test = is_test(rel)
        try:
            content = None if p.stat().st_size > MAX_BYTES else read(p)
            if content and p.suffix.lower() == ".ipynb": content = notebook(content)
        except (OSError, ValueError): content = None
        if content is None: unread.append(rel); continue
        files += 1; lines = strip_comments(content, lang)
        keys = key_files(lines, rel, test, pasted=lang != "pem") if lang == "pem" or " KEY-----" in content else []
        here, small = keys + uses(lines, lang, rel, test), breaks(lines, lang, rel, test)
        if lang == "rust" and (starts := tests_start(lines)):
            here, small = ([replace(x, test=True) if x.line >= starts else x for x in group] for group in (here, small))
        found += here; broken += small
    return {"root": str(root), "files": files, "uses": found, "breaks": broken, "unread": unread, "unsupported": dict(unsupported.most_common())}


def as_dict(r: dict) -> dict:
    return {**r, "uses": [asdict(u) for u in r["uses"]], "breaks": [asdict(b) for b in r["breaks"]]}
