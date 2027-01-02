# How it was measured

It was checked against a second method that works differently: follow each file's imports from the standard crypto libraries and list every public-key call. The table shows how many of those quantum-safe-scan also found.

| | Projects used while writing the rules | Projects kept aside until the end |
|---|---|---|
| Python | 111 of 117 | 26 of 26 |
| Go | 124 of 124 | 161 of 162 |

`python measure/run.py` repeats this on the same commits of the same 30 open-source projects.

For false alarms, 100 random findings from the projects kept aside were read one by one, and all 100 pointed at a real use or setting of the algorithm. The first version did worse: about 20 in 100 were only mentions in help text, so sentences are now skipped.

## Every rule added since then, and how each was checked

Every rule added since then was checked the same way, on all of its new findings or a random sample. Five of those findings weren't real: a mention in API docs, a name in an error message, a cipher on a list to exclude, a line that only handles ML-DSA keys, and a library's own definition of a function, which is now skipped.

Key files that only say `PRIVATE KEY` or `PUBLIC KEY` are opened to see which algorithm they're for. There are 89 in those projects. OpenSSL gave the same answer for all 79 it could read. The rest are six ML-DSA keys, which that version doesn't know, and four locked with a password.

**What hasn't been measured on those projects:** how much it misses in Java, JavaScript, C# and Rust. A rough check on 72 released JavaScript and Rust packages followed each file's imports and listed every public-key call. It showed that more than half of the Rust calls were missed, mostly keys written with a full path, such as `p256::SecretKey::from_slice`. Those are now found. On the same packages it finds 121 of 139 calls in JavaScript and at least 554 of 738 in Rust. Most of the rest that were read are a package's own types with the same names. Java and C# are still unchecked. Until 2 January 2027 it also missed a key loaded from a file, such as `load_pem_private_key`, because the code doesn't say which kind it is. Those are now listed as "key, type not in the code". On 70 released Python and JavaScript packages that added 117 findings. Every different line was read. All load a public-key key, and one does it only to turn that key away. None of the 30 projects uses libsodium, age or WireGuard in a way these rules look for, so only the unit tests back those. The same goes for the strongSwan and OpenVPN settings added on 2 January 2027. HPKE, a newer way to encrypt a message to someone's public key, wasn't found at all until that day. On about 50 released packages (about 5,700 files), many picked because they use it, the HPKE and related rules added 357 findings. Every different line was read, and all are real. Most are in the HPKE libraries themselves, but they also include the encryption in Privy and TON Connect.

**The size list is less exact.** In the same 30 projects it has 11 findings outside test folders. All 11 were read. Six are right: two length checks on Ed25519 signatures, three columns for login tokens and one for a public key. Five are wrong, all in one project (Ory Hydra): its `signature` column holds a secret-key code (an HMAC), which quantum computers don't break. Eight more like those are now skipped, because the table uses the column as its key. So look at each one before you change anything.

The size rules changed after that count, on 2 January 2027, and the 30 projects haven't been scanned again since. Columns that only describe a signature or key, such as `signature_status` or `public_key_id`, are now skipped. So are length checks on the signature of a function, such as `methodSignature.length`. A length kept in a constant, such as `SIGNATURE_LENGTH = 64`, is now listed. So is a check for 65 bytes, the length of an Ethereum signature. So are login cookies set over several lines, columns in Django migrations, hex signatures cut in two, exactly 64 bytes read into a signature, and SQL checks that a signature is between two lengths. On 46 released packages from PyPI and npm the constant rule added seven findings, all read and all real. Checks on the length of a public key, such as `len(public_key) != 32`, are now listed too, and so are MySQL's `TINYTEXT` and NestJS's `@MaxLength`. On about 180 released packages the public key rule added 61 findings on 31 different lines. Every line was read, and all are real. Limits written with Drizzle's `text`, Exposed, ent, marshmallow, express-validator and TypeBox are listed too, and a count of signatures, such as `len(signatures) != 64`, is skipped. None of those turned up in 36 more packages, so only the unit tests back them.

**A real example.** Auth.js stores login tokens in MySQL through its Drizzle adapter (version 1.11.3). The `id_token` column holds [2,048 characters](https://github.com/nextauthjs/next-auth/blob/a1a16a5a7780488c7449feece410033f445d0b31/packages/adapter-drizzle/src/lib/mysql.ts#L62). An ML-DSA-65 signature alone takes 4,412. Nothing is wrong today. It stops fitting when a login provider starts signing with ML-DSA.
