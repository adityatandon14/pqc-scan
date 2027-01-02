# pqc-scan

[![tests](https://github.com/adityatandon14/pqc-scan/actions/workflows/test.yml/badge.svg)](https://github.com/adityatandon14/pqc-scan/actions/workflows/test.yml)

**Find the encryption that quantum computers will break, and the code that stops working when you replace it.**

**The problem.** Quantum computers will break the encryption most software uses today. NIST has set the dates: RSA, ECDSA, EdDSA and Diffie-Hellman are deprecated after 2030 and not allowed after 2035 ([NIST IR 8547](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf)). Swapping them isn't a find-and-replace, because the new values are much bigger. An ECDSA signature is 64 bytes, and its replacement is 3,309. Columns, length checks, cookies and header limits that fit the old size won't fit the new one.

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

No dependencies. Python 3.10 or newer. This is the output:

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

It reads Python, Jupyter notebooks, Java, Kotlin, JavaScript, TypeScript, Go, C#, Rust, shell scripts, Makefiles, Dockerfiles, SQL, Prisma, Terraform, YAML, JSON, `.env` files, nginx, Apache and HAProxy settings, SSH settings and key files. Templates such as `nginx.conf.template` and scripts with no file ending count too. It can't read C, PHP, Ruby or Swift yet. If it meets them, it says how many files it didn't check. It skips comments, sentences in error messages, HMACs and other things quantum computers don't break.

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

In January 2027, rules were added for common token, TLS and SSH libraries in Java, Go and Python. They find 750 more places in the same 30 projects. 45 of those, picked at random, were read: 44 were real, and the rule behind the other one was fixed. Later rules for cipher lists, more settings files and columns written over several lines added 35. All 35 were read, and all were real. Reading JSON files added 313 more, almost all in test data. 45 of those, picked at random, were read, and all were real. Rules for encrypted tokens (JWE), cipher lists written in code and more libraries added 790, of which 196 are outside test folders. 88 were read: 60 uses picked at random, both new size findings, and all 26 that use RSA key exchange. Two weren't real. One named the algorithm in a test's error message. The other was in a list of ciphers to exclude, so lists like that are now skipped. So are curve lists that already include ML-KEM, which removed 11 older false alarms. Rules for shell scripts, AWS and Google Cloud key services, and Java signature names kept in constants added 120, of which 58 are outside test folders. All 120 were read, and each one names the algorithm that code or test uses. Two of them are made-up replies inside one test. Private keys pasted into code, certificate requests, public key files and file types that used to be skipped added 272, of which 23 are outside test folders. Those 23 and 45 of the others, picked at random, were read, and all were real. Rules for public keys loaded from bytes, more Node and browser calls, and nginx's `ssl_dhparam` added 11. All 11 were read, and all were real.

Key files that only say `PRIVATE KEY` or `PUBLIC KEY` are opened to see which algorithm they're for. There are 89 in those projects. OpenSSL gave the same answer for all 79 it could read. The rest are six ML-DSA keys, which that version of OpenSSL doesn't know, and four locked with a password.

C# was added in January 2027. One of the 30 projects is written in it. pqc-scan finds 36 uses there, all 36 were read, and all were real. Rust was added the same month. It finds 37 places in those projects, all in one of them, and all 37 were read and are real. In five well-known Rust packages (jsonwebtoken, rcgen, rsa, josekit and russh), 88 findings were read. All were real, and one had the wrong name, which is fixed.

The same kind of look at the Java projects among the 30 turned up key generators, certificate signers and names written with other capitals, such as `SHA256WithECDSA`. Rules for those added 81 there, of which 29 are outside test folders. All 81 were read, and 80 were real. The other one only handles ML-DSA keys, which are already safe.

XML signatures and XML encryption, which SAML logins and many e-invoices use, were missed entirely until January 2027. They name the algorithm with a web address such as `xmldsig-more#rsa-sha256`. Rules for those, and for Python keys built from their numbers, added 365 in the 30 projects, of which 172 are outside test folders. Those 172 and 45 of the others, picked at random, were read, and all were real. Many are lists of the algorithms a login page lets you choose.

Tools for encrypted email, files and VPNs were missed until January 2027: OpenPGP (`gpg` commands and the JavaScript, Go and Python libraries), libsodium, age and WireGuard. Rules for those, and for more Go and SSH key calls, added 65 in the 30 projects, of which 22 are outside test folders. All 65 were read, and all were real. None of those projects uses libsodium, age or WireGuard in a way these rules look for, so only the unit tests back that part.

There's no such check of what it misses in Java, JavaScript, C# or Rust. For JavaScript, calls it missed in 42 npm packages were looked for by eye in January 2027. It missed Node calls that take the algorithm from a variable, such as `crypto.createSign('RSA-SHA' + bits)`. Those are now found: 20 in the npm packages and one in the 30 projects, all read and all real.

</details>

**The size list is less exact.** In the same 30 projects it has 11 findings outside test folders. All 11 were read. Six are right: two length checks on Ed25519 signatures, three columns for login tokens and one for a public key. Five are wrong, all in one project (Ory Hydra): its `signature` column holds a secret-key code (an HMAC), which quantum computers don't break. Eight more like those are now skipped, because the table uses the column as its key. So look at each one before you change anything.

**A real example.** Auth.js stores login tokens in MySQL through its Drizzle adapter (version 1.11.3). The `id_token` column holds [2,048 characters](https://github.com/nextauthjs/next-auth/blob/a1a16a5a7780488c7449feece410033f445d0b31/packages/adapter-drizzle/src/lib/mysql.ts#L62). An ML-DSA-65 signature alone takes 4,412. Nothing is wrong today. It stops fitting when a login provider starts signing with ML-DSA.

## What it can't do

- It reads text. It doesn't run your code, so it can't tell whether a line is ever used.
- It skips files over 2 MB, and lists the ones it skipped.
- It can't see encryption inside libraries, or an algorithm name that arrives from a database or a user.
- A column called `signature` might hold something else. Each size finding needs a person to look at it.
- It finds and orders the work. It doesn't change your code.

## Other tools

[CBOMkit](https://github.com/cbomkit/cbomkit), started by IBM, parses Java, Python and Go properly instead of matching text. It's the better choice if you only need an inventory. pqc-scan is for planning the change: what to do first, and what will stop working.

Built with Claude Code, which also did the 100-finding read. MIT licence.
