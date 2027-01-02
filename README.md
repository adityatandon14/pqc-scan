# pqc-scan

[![tests](https://github.com/adityatandon14/pqc-scan/actions/workflows/test.yml/badge.svg)](https://github.com/adityatandon14/pqc-scan/actions/workflows/test.yml)

**Someone can record your encrypted traffic today and read it once quantum computers can break it. Do you know which lines of your code let them?**

![pqc-scan lists the columns and cookies that are too small, then what to replace first](docs/demo.svg)

Large quantum computers will break the encryption most software uses. Nobody has built one big enough yet, but recorded data can wait. NIST has set the dates: RSA, ECDSA, EdDSA and Diffie-Hellman are deprecated after 2030 and not allowed after 2035 ([NIST IR 8547](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf)).

**The part that catches people out: the fix breaks things too.** A signature goes from 64 bytes to 3,309. Your database column, your cookie and your header limit were all built for the small one. Auth.js, a popular login library, keeps its login tokens in a MySQL column of 2,048 characters. One new signature needs 4,412.

**Run it on your own code. It's one command and nothing to install.**

**What this does.** It reads a codebase and gives you two lists:

1. **What to replace**, in order. Secrets come first, because someone can record them today and read them later.
2. **What breaks when you replace it**, with the file and line.

**How well it works.** On projects kept aside until the end, it found 187 of 188 calls that a second method found. 100 random findings from them were read one by one, and all 100 were real. The list of what breaks is less exact: 6 of its 11 findings were right.

[Try it](#try-it) · [Use it in CI](#stop-new-ones-in-ci) · [The evidence](#how-good-is-it) · [Limits](#what-it-cant-do)

## Try it

```
git clone https://github.com/adityatandon14/pqc-scan && cd pqc-scan
python -m pqc_scan example/shop
```

Then swap `example/shop` for your own folder. Or install it with `pip install git+https://github.com/adityatandon14/pqc-scan` and run `pqc-scan your-folder`. No dependencies. Python 3.10 or newer. This is the output for the example:

```
4 files read. 5 uses of encryption that quantum computers break. 5 places that won't fit the replacement.

FIX BEFORE YOU SWITCH: the new values are bigger, and these places assume the old size

  code expects the old signature length: 72 now, about 3,309 needed
      receipts.py:12
  public key column too small: 255 now, about 2,604 needed
      schema.sql:3
  request header limit is smaller than one signed token: 4,096 now, about 4,712 needed
      nginx.conf:4
  signature column too small: 512 now, about 4,412 needed
      schema.sql:4
  signed token in a cookie (browsers stop at 4,096 bytes): 4,096 now, about 4,712 needed
      login.ts:5

REPLACE FIRST: secrets someone can record today and read later
  Move to ML-KEM-768, run together with X25519. TLS 1.3 calls the pair X25519MLKEM768.

  X25519 (1)
      receipts.py:19
  X25519:prime256v1 (1)
      nginx.conf:3

REPLACE NEXT: signatures, which can be forged once a large quantum computer exists
  Move to ML-DSA-65. Ask whoever verifies your signatures first: both sides have to understand it.

  ECDSA (2)
      receipts.py:8
      receipts.py:14
  RS256 token (1)
      login.ts:4

NIST's dates for RSA, ECDSA, EdDSA and Diffie-Hellman: deprecated after 2030, not allowed after 2035 (NIST IR 8547).
```

It reads Python, Jupyter notebooks, Java, Kotlin, Gradle files, JavaScript, TypeScript, Go, C#, Rust, shell scripts, Makefiles, Dockerfiles, SQL, Prisma, Terraform, YAML, JSON, `.env` files, nginx, Apache and HAProxy settings, SSH settings and key files. Templates such as `nginx.conf.template` and scripts with no file ending count too. It can't read C, PHP, Ruby or Swift yet. If it meets them, it says how many files it didn't check. It skips comments, sentences in error messages, HMACs and other things quantum computers don't break.

## Stop new ones in CI

```yaml
- uses: adityatandon14/pqc-scan@main
  with:
    fail-on: secrecy      # or breaks, or any
```

`--cbom inventory.json` writes the findings in CycloneDX 1.6, the format security teams already collect. `--json` writes everything.

## How good is it?

It was checked against a second method that works differently: follow each file's imports from the standard crypto libraries and list every public-key call. The table shows how many of those pqc-scan also found.

| | Projects used while writing the rules | Projects kept aside until the end |
|---|---|---|
| Python | 111 of 117 | 26 of 26 |
| Go | 124 of 124 | 161 of 162 |

`python measure/run.py` repeats this on the same commits of the same 30 open-source projects.

For false alarms, 100 random findings from the projects kept aside were read one by one, and all 100 pointed at a real use or setting of the algorithm. The first version did worse: about 20 in 100 were only mentions in help text, so sentences are now skipped.

<details>
<summary><b>Every rule added since then, and how each was checked</b></summary>

Every rule added since then was checked the same way, on all of its new findings or a random sample. Four of those findings weren't real: a mention in API docs, a name in an error message, a cipher on a list to exclude, and a line that only handles ML-DSA keys.

Key files that only say `PRIVATE KEY` or `PUBLIC KEY` are opened to see which algorithm they're for. There are 89 in those projects. OpenSSL gave the same answer for all 79 it could read. The rest are six ML-DSA keys, which that version doesn't know, and four locked with a password.

**What hasn't been measured:** how much it misses in Java, JavaScript, C# and Rust. None of the 30 projects uses libsodium, age or WireGuard in a way these rules look for, so only the unit tests back those.

**The size list is less exact.** In the same 30 projects it has 11 findings outside test folders. All 11 were read. Six are right: two length checks on Ed25519 signatures, three columns for login tokens and one for a public key. Five are wrong, all in one project (Ory Hydra): its `signature` column holds a secret-key code (an HMAC), which quantum computers don't break. Eight more like those are now skipped, because the table uses the column as its key. So look at each one before you change anything.

**A real example.** Auth.js stores login tokens in MySQL through its Drizzle adapter (version 1.11.3). The `id_token` column holds [2,048 characters](https://github.com/nextauthjs/next-auth/blob/a1a16a5a7780488c7449feece410033f445d0b31/packages/adapter-drizzle/src/lib/mysql.ts#L62). An ML-DSA-65 signature alone takes 4,412. Nothing is wrong today. It stops fitting when a login provider starts signing with ML-DSA.

</details>

## Open problems

1. **Is that column really a signature?** Five of its 11 size warnings were wrong, all because a column called `signature` held a secret-key code. Can you tell the two apart from the code alone?
2. **What does it miss in Java, JavaScript, C# and Rust?** I've only measured Python and Go. Build the second method for one of them and you'll know before I do.
3. **Find the next Auth.js.** Run it on a library many people use. If something won't fit, tell them, then [tell me](https://github.com/adityatandon14/pqc-scan/issues).

## What it can't do

- It reads text. It doesn't run your code, so it can't tell whether a line is ever used.
- It skips files over 2 MB, and lists the ones it skipped.
- It can't see encryption inside libraries, or an algorithm name that arrives from a database or a user.
- A column called `signature` might hold something else. Each size finding needs a person to look at it.
- It finds and orders the work. It doesn't change your code.

## Other tools

[CBOMkit](https://github.com/cbomkit/cbomkit), started by IBM, parses Java, Python and Go properly instead of matching text. It's the better choice if you only need an inventory. pqc-scan is for planning the change: what to do first, and what will stop working.

MIT licence.
