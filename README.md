# quantum-safe-scan

[![tests](https://github.com/adityatandon14/quantum-safe-scan/actions/workflows/test.yml/badge.svg)](https://github.com/adityatandon14/quantum-safe-scan/actions/workflows/test.yml)

Finds encryption in your code that quantum computers could break, and what may stop working when you replace it.

![A signature is 64 bytes today and 3,309 bytes in the quantum-safe version](docs/size.png)

Future quantum computers will be able to break the encryption most software uses. NIST, the US standards body, wants the old methods phased out after 2030 and gone after 2035 ([NIST IR 8547](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf)). Anyone recording traffic now can wait and read it then.

Replacing it is the hard part. The new signatures are about 50 times bigger, so database columns, cookies and length checks built for the old ones stop working. Auth.js, a popular login library, keeps its login tokens in a MySQL column of [2,048 characters](https://github.com/nextauthjs/next-auth/blob/a1a16a5a7780488c7449feece410033f445d0b31/packages/adapter-drizzle/src/lib/mysql.ts#L62). One new signature, written as text inside a token, takes 4,412.

quantum-safe-scan gives you both lists: what to replace, in order, and what will break, with the file and line.

## Results

Measured on open-source projects I kept aside until the end:

| What I checked | Result |
|---|---|
| Encryption calls found | **187 of 188** in Python and Go |
| Random findings that were real | **100 of 100** |
| Size warnings that were right | **6 of 11**, so check each one |

[How it was measured](docs/evidence.md)

## Try it

```
git clone https://github.com/adityatandon14/quantum-safe-scan && cd quantum-safe-scan
python -m quantum_safe_scan example/shop
```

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

To run it on your own code: `pip install git+https://github.com/adityatandon14/quantum-safe-scan`, then `quantum-safe-scan your/folder`. It needs Python 3.10 and nothing else.

It reads Python, Jupyter notebooks, Java, Kotlin, Gradle files, JavaScript, TypeScript, Go, C#, Rust, shell scripts, Makefiles, Dockerfiles, SQL, Prisma, Terraform, YAML, JSON, `.env` files, nginx, Apache and HAProxy settings, SSH settings and key files. Templates such as `nginx.conf.template` and scripts with no file ending count too. It can't read C, PHP, Ruby or Swift yet. If it meets them, it says how many files it didn't check. It skips comments, sentences in error messages, HMACs and other things quantum computers don't break.

## Stop new ones in CI

```yaml
- uses: adityatandon14/quantum-safe-scan@main
  with:
    fail-on: secrecy      # or breaks, or any
```

`--cbom inventory.json` writes the findings in CycloneDX 1.6, the format security teams already collect. `--json` writes everything.

## What it can't do

- It reads text. It doesn't run your code, so it can't tell whether a line is ever used.
- It skips files over 2 MB, and lists the ones it skipped.
- It can't see encryption inside libraries, or an algorithm name that arrives from a database or a user.
- A column called `signature` might hold something else. Each size finding needs a person to look at it.
- It finds and orders the work. It doesn't change your code.

## Other tools

[CBOMkit](https://github.com/cbomkit/cbomkit), started by IBM, parses Java, Python and Go properly instead of matching text. It's the better choice if you only need an inventory. quantum-safe-scan is for planning the change: what to do first, and what will stop working.

Problems I haven't solved are in the [issues](https://github.com/adityatandon14/quantum-safe-scan/issues).

MIT licence.
