import json
from pathlib import Path

import pytest

from quantum_safe_scan import cbom, report, rules, sizes
from quantum_safe_scan.__main__ import main
from quantum_safe_scan.scan import scan

SHOP = Path(__file__).parent.parent / "example" / "shop"


def put(tmp_path, name, text):
    p = tmp_path / name; p.parent.mkdir(parents=True, exist_ok=True); p.write_text(text); return scan(tmp_path)


def found(result): return [(u.algorithm, u.job) for u in result["uses"]]


@pytest.mark.parametrize("name, code, algorithm, job", [
    ("a.py", "key = rsa.generate_private_key(public_exponent=65537, key_size=2048)", "RSA", "keys"),
    ("a.py", "c = pub.encrypt(m, padding.OAEP(mgf=x, algorithm=y, label=None))", "RSA", "secrecy"),
    ("a.py", "s = key.sign(m, ec.ECDSA(hashes.SHA256()))", "ECDSA", "signature"),
    ("a.py", "from cryptography.hazmat.primitives.asymmetric.ec import ECDSA\ns = key.sign(m, ECDSA(h))", "ECDSA", "signature"),
    ("a.py", "k = X25519PrivateKey.generate()", "X25519", "secrecy"),
    ("A.java", 'KeyAgreement a = KeyAgreement.getInstance("ECDH");', "ECDH", "secrecy"),
    ("A.java", 'Signature s = Signature.getInstance("SHA256withRSA");', "SHA256withRSA", "signature"),
    ("A.java", "Signature s = Signature.getInstance(name);", "chosen at runtime", "keys"),
    ("a.ts", "const e = crypto.createECDH('prime256v1')", "ECDH", "secrecy"),
    ("a.ts", "new SignJWT(c).setProtectedHeader({ alg: 'ES256' })", "ES256 token", "signature"),
    ("a.go", "sig, err := rsa.SignPSS(rand.Reader, key, h, sum, nil)", "RSA", "signature"),
    ("a.go", "k, err := ecdh.X25519().GenerateKey(rand.Reader)", "ECDH", "secrecy"),
    ("nginx.conf", "ssl_ecdh_curve prime256v1;", "prime256v1", "secrecy"),
    ("main.tf", '  algorithm = "RSA"', "RSA", "keys"),
])
def test_finds(tmp_path, name, code, algorithm, job):
    assert (algorithm, job) in found(put(tmp_path, name, code))


@pytest.mark.parametrize("name, code", [
    ("a.py", "# we used to call rsa.generate_private_key(65537, 2048) here"),
    ("a.py", '"""Signs with RS256.\n\nec.ECDSA(x)\n"""'),
    ("a.py", 'raise ValueError("Only RS256 tokens are supported by this client")'),
    ("A.java", '/* Signature.getInstance("SHA256withRSA") */ int x = 1;'),
    ("a.ts", "// alg: 'RS256'"),
    ("a.ts", "jwt.sign(claims, secret, { algorithm: 'HS256' })"),
    ("a.py", "h = hmac.new(key, body, hashlib.sha256)"),
    ("a.py", "cipher = AES.new(key, AES.MODE_GCM)"),
    ("messages_fr.properties", "help=alg, RS256, ES256"),
])
def test_ignores(tmp_path, name, code):
    r = put(tmp_path, name, code); assert found(r) == [] and r["breaks"] == []


@pytest.mark.parametrize("name, code, has", [
    ("s.sql", "  public_key VARCHAR(255) NOT NULL,", 255),
    ("s.sql", "  `signature` varbinary(512),", 512),
    ("m.py", "signature = Column(String(255))", 255),
    ("m.py", "public_key = models.CharField(max_length=500)", 500),
    ("m.ts", 'id_token: varchar("id_token", { length: 2048 }),', 2048),
    ("v.py", "if len(signature) != 64: raise ValueError", 64),
    ("v.go", "if len(sig) != 64 {", 64),
    ("v.go", "var signature [64]byte", 64),
    ("V.java", "byte[] signature = new byte[256];", 256),
    ("nginx.conf", "large_client_header_buffers 4 4k;", 4096),
])
def test_finds_what_will_not_fit(tmp_path, name, code, has):
    assert [b.has for b in put(tmp_path, name, code)["breaks"]] == [has]


@pytest.mark.parametrize("name, code", [
    ("s.sql", "  webhook_signature VARCHAR(64) NOT NULL,"),                 # HMAC
    ("s.sql", "  signature varchar(255) NOT NULL PRIMARY KEY,"),            # used to look rows up, so it's a hash
    ("s.sql", "  public_key TEXT NOT NULL,"),                               # no limit
    ("s.sql", "  public_key VARCHAR(8000) NOT NULL,"),                      # already big enough
    ("s.sql", "  design VARCHAR(64) NOT NULL,"),                            # only looks like "sig"
    ("nginx.conf", "large_client_header_buffers 4 16k;"),
])
def test_leaves_alone_what_fits(tmp_path, name, code):
    assert put(tmp_path, name, code)["breaks"] == []


def test_a_hybrid_list_is_reported_as_done_not_as_a_problem(tmp_path):
    assert {j for _, j in found(put(tmp_path, "nginx.conf", "ssl_ecdh_curve X25519MLKEM768:X25519;"))} == {"done"}


def test_line_numbers_survive_comment_removal(tmp_path):
    r = put(tmp_path, "a.go", "/* one\n\ntwo */\n\n// three\nx := rsa.GenerateKey(r, 2048)\n"); assert [u.line for u in r["uses"]] == [6]


@pytest.mark.parametrize("path, is_test", [("tests/a.py", True), ("src/a_test.go", True), ("src/a.test.ts", True), ("src/a-tests.ts", True), ("src/latest.py", False), ("src/contest/a.py", False), ("src/attestation.py", False)])
def test_knows_which_files_are_tests(tmp_path, path, is_test):
    assert [u.test for u in put(tmp_path, path, "x = [\n 'RS256',\n]")["uses"]] == [is_test]


def test_sizes_match_the_standards():
    assert sizes.need("signature") == 4412 and sizes.need("public key") == 2604      # 3309 and 1952 bytes in base64


def test_the_example():
    r = scan(SHOP); assert len([u for u in r["uses"] if u.job != rules.DONE]) == 5 and len(r["breaks"]) == 5
    page = report.text(r); assert page.index("FIX BEFORE YOU SWITCH") < page.index("REPLACE FIRST") < page.index("REPLACE NEXT")


def test_exit_codes(tmp_path, capsys):
    (tmp_path / "ok.py").write_text("x = 1\n"); assert main([str(tmp_path), "--fail-on", "any"]) == 0
    assert main([str(SHOP)]) == 0 and main([str(SHOP), "--fail-on", "secrecy"]) == 1 and main([str(SHOP), "--fail-on", "breaks"]) == 1
    assert main([str(tmp_path / "nowhere")]) == 2


def test_inventory_follows_the_cyclonedx_standard(tmp_path):
    validation = pytest.importorskip("cyclonedx.validation.json"); from cyclonedx.schema import SchemaVersion
    bom = json.dumps(cbom.build(scan(SHOP)))
    assert validation.JsonStrictValidator(SchemaVersion.V1_6).validate_str(bom) is None
    assert {c["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"] for c in json.loads(bom)["components"]} == {0}


@pytest.mark.parametrize("name, code", [
    ("s.sql", "/* signature VARCHAR(64),\n   public_key VARCHAR(64) */"),
    ("a.yml", "alg: HS256   # was RS256"),
])
def test_ignores_block_and_trailing_comments(tmp_path, name, code):
    r = put(tmp_path, name, code); assert found(r) == [] and r["breaks"] == []


def test_a_hash_inside_quotes_is_not_a_comment(tmp_path):
    assert found(put(tmp_path, "a.yml", 'note: "ticket #12", alg: "RS256"')) == [("RS256 token", "signature")]


def test_finds_a_token_setting_at_the_end_of_a_line(tmp_path):
    assert found(put(tmp_path, "a.yml", "jwt:\n  alg: RS256\n")) == [("RS256 token", "signature")]


def test_finds_a_private_key_with_no_file_ending(tmp_path):
    assert found(put(tmp_path, "id_rsa", "-----BEGIN " + "RSA PRIVATE KEY-----\n")) == [("RSA", "keys")]


def test_says_when_findings_are_hidden_in_test_folders(tmp_path):
    r = put(tmp_path, "docs/a.py", "s = key.sign(m, ec.ECDSA(h))\n")
    assert "1 more finding is in test" in report.text(r) and "--tests" not in report.text(r, tests=True)


@pytest.mark.parametrize("name, code, algorithm, job", [
    ("A.java", "JWSAlgorithm a = JWSAlgorithm.RS256;", "RS256 token", "signature"),
    ("A.java", "b.signWith(key, SignatureAlgorithm.ES256);", "ES256 token", "signature"),
    ("a.go", "tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)", "RS256 token", "signature"),
    ("a.go", "c := &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}}", "X25519", "secrecy"),
    ("a.py", 'ctx.set_ecdh_curve("prime256v1")', "ECDH", "secrecy"),
    ("a.py", "import paramiko\nk = paramiko.RSAKey.generate(2048)", "RSA", "keys"),
    ("a.ts", "const alg = `RS256`;", "RS256 token", "signature"),
])
def test_finds_common_library_names(tmp_path, name, code, algorithm, job):
    assert found(put(tmp_path, name, code)) == [(algorithm, job)]


@pytest.mark.parametrize("name, code", [
    ("A.java", "b.signWith(key, SignatureAlgorithm.HS256);"),
    ("a.go", "c := []tls.CurveID{tls.X25519MLKEM768, tls.X25519}"),
    ("a.py", "k = cache.RSAKey.generate(1)"),
])
def test_leaves_safe_library_names_alone(tmp_path, name, code):
    assert [f for f in found(put(tmp_path, name, code)) if f[1] != "done"] == []


@pytest.mark.parametrize("name, code", [("v.py", "if 64 != len(signature): raise E"), ("v.ts", "if (64 !== signature.length) {}"), ("V.java", "if (64 != signature.length) {}"), ("v.go", "if 64 != len(sig) {")])
def test_finds_a_length_check_with_the_number_first(tmp_path, name, code):
    assert [b.has for b in put(tmp_path, name, code)["breaks"]] == [64]


def test_one_ssh_setting_is_one_finding(tmp_path):
    assert found(put(tmp_path, "sshd_config", "KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256")) == [("curve25519-sha256,ecdh-sha2-nistp256", "secrecy")]


def test_backticks_in_api_docs_are_text_not_settings(tmp_path):
    assert found(put(tmp_path, "openapi.yaml", "description: Supports `RS256`, `ES256` and `HS512`")) == []


@pytest.mark.parametrize("name, code, algorithm, job", [
    ("A.java", 'Signature s = Signature.getInstance(\n    "SHA256withRSA");', "SHA256withRSA", "signature"),
    ("A.java", 'KeyPairGenerator.getInstance(\n    "RSA", "BC");', "RSA", "keys"),
    ("A.java", 'KeyPairGenerator.getInstance("Ed448");', "Ed448", "keys"),
    ("A.java", 'Cipher.getInstance("RSA/ECB/OAEPPadding");', "RSA", "secrecy"),
    ("a.js", "crypto.createSign('sha256')", "RSA or ECDSA with sha256", "signature"),
    ("a.js", "crypto.createVerify('sha256WithRSAEncryption')", "RSA or ECDSA with sha256", "signature"),
    ("a.js", 'generateKey({"name": "ECDH"})', "ECDH", "secrecy"),
])
def test_finds_other_ways_to_write_the_same_call(tmp_path, name, code, algorithm, job):
    r = put(tmp_path, name, code); assert found(r) == [(algorithm, job)] and r["uses"][0].line == 1


@pytest.mark.parametrize("name, code", [
    ("n.conf", 'ssl_ciphers "HIGH:!DHE:!ECDHE";'),
    ("a.xml", '<!-- used to be "RS256"\n or "ES256" -->\n<x a="HS256"/>'),
])
def test_leaves_switched_off_settings_alone(tmp_path, name, code):
    assert found(put(tmp_path, name, code)) == []


def test_a_file_path_is_not_proof_of_being_quantum_safe(tmp_path):
    assert found(put(tmp_path, "A.java", 'load("/truststores-ml-dsa/roots.pem");')) == []


def test_finds_a_cipher_list_that_is_switched_on(tmp_path):
    assert found(put(tmp_path, "n.conf", "ssl_ciphers 'ECDHE+AESGCM:HIGH:!aNULL:!DHE';")) == [("ECDHE", "secrecy")]


def sizes_found(r): return [(b.what, b.has, b.needs) for b in r["breaks"]]


@pytest.mark.parametrize("code, want", [
    ("CREATE TABLE t (id INT PRIMARY KEY, signature VARCHAR(64), old_signature VARCHAR(128));", [("signature column too small", 64, 4412), ("signature column too small", 128, 4412)]),
    ("signature VARCHAR(64) NOT NULL UNIQUE,", []),
    ("signature VARBINARY(3500),", []),                                     # raw bytes: 3,309 are enough
    ("signature VARBINARY(64),", [("signature column too small", 64, 3309)]),
    ("public_key BINARY(65),", [("public key column too small", 65, 1952)]),
])
def test_sql_columns(tmp_path, code, want): assert sizes_found(put(tmp_path, "a.sql", code)) == want


def test_a_raw_python_column_needs_the_raw_size(tmp_path):
    assert sizes_found(put(tmp_path, "a.py", "signature = Column(LargeBinary(64))")) == [("signature column too small", 64, 3309)]


@pytest.mark.parametrize("name, code", [("a.yml", "max-http-request-header-size: 1MB"), ("n.conf", "large_client_header_buffers 4 1m;")])
def test_a_limit_in_megabytes_is_big_enough(tmp_path, name, code): assert put(tmp_path, name, code)["breaks"] == []


def test_a_go_signature_made_with_a_fixed_size(tmp_path):
    assert sizes_found(put(tmp_path, "a.go", "sig := make([]byte, 64)")) == [("signature buffer too small", 64, 3309)]


def pem(kind, oid):        # the start of a PKCS#8 key: a header, then the number that names the algorithm
    import base64
    return f"-----BEGIN {kind}-----\n{base64.b64encode(bytes.fromhex('302e020100300506') + bytes([len(oid) // 2]) + bytes.fromhex(oid) + bytes(34)).decode()}\n-----END {kind}-----\n"


@pytest.mark.parametrize("kind, oid, want", [
    ("PRIVATE KEY", "2a864886f70d010101", [("RSA", "keys")]), ("PRIVATE KEY", "2a8648ce3d0201", [("elliptic curve", "keys")]), ("PUBLIC KEY", "2b6570", [("Ed25519", "signature")]),
    ("PRIVATE KEY", "2b656e", [("X25519", "secrecy")]), ("PRIVATE KEY", "608648016503040312", [("ML-DSA-65", "done")]),
])
def test_reads_which_algorithm_a_key_file_is_for(tmp_path, kind, oid, want): assert found(put(tmp_path, "k.pem", pem(kind, oid))) == want


def test_a_locked_or_unknown_key_is_still_reported(tmp_path):
    assert found(put(tmp_path, "k.pem", "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n")) == [("private key, type not readable", "keys")]


def test_says_when_a_file_could_not_be_read(tmp_path, monkeypatch):
    (tmp_path / "big.js").write_text("x" * 2_000_001); (tmp_path / "a.py").write_text("ec.ECDH()"); (tmp_path / "b.py").write_text("")
    real = Path.read_text
    def read(self, *a, **k):
        if self.name == "b.py": raise PermissionError(self)
        return real(self, *a, **k)
    monkeypatch.setattr(Path, "read_text", read)
    r = scan(tmp_path); assert found(r) == [("ECDH", "secrecy")] and r["files"] == 1 and r["unread"] == ["b.py", "big.js"]
    assert "2 files weren't read" in report.text(r) and "big.js" in report.text(r)


@pytest.mark.parametrize("name, code, has, line", [
    ("a.sql", "CREATE TABLE [t] ([Signature] [nvarchar](64) NOT NULL)", 64, 1),                     # as SQL Server writes it
    ("a.py", "signature = Column(\n    String(64),\n    nullable=False)", 64, 1),
    ("a.py", "signature = models.CharField(\n    max_length=128,\n)", 128, 1),
    ("a.py", "op.add_column('t', sa.Column(\n    'signature',\n    sa.String(length=64)))", 64, 1),
    ("A.java", '@Column(name = "sig", length = 64)\n@NotNull\nprivate String signature;', 64, 1),
    ("A.java", '@Column(\n    nullable = false,\n    length = 255)\nprivate String publicKey;', 255, 3),
    ("A.kt", "@Column(length = 64)\nlateinit var signature: String", 64, 1),
    ("a.ts", '@Column({ type: "varchar", length: 64 })\nsignature: string;', 64, 1),
    ("a.ts", 'credentialPublicKey: varchar("credentialPublicKey", {\n  length: 255,\n}).notNull(),', 255, 1),
    ("a.ts", "signature: {\n  type: DataTypes.STRING(64),\n},", 64, 1),
    ("a.js", "table.string('signature', 64)", 64, 1),
    ("a.go", 'Signature string `gorm:"size:64"`', 64, 1),
    ("a.prisma", "model A {\n  signature String @db.VarChar(64)\n}", 64, 2),
    ("a.py", "if len(sig) not in (64, 65): raise E", 64, 1),
])
def test_finds_sizes_however_the_column_is_written(tmp_path, name, code, has, line):
    assert [(b.has, b.line) for b in put(tmp_path, name, code)["breaks"]] == [(has, line)]


@pytest.mark.parametrize("name, code", [
    ("a.py", "Table('t', m,\n  Column('signature', Text),\n  Column('name', String(20)))"),          # the 20 belongs to another column
    ("A.java", '@Column(length = 64)\nprivate String name;\nprivate String signature;'),
    ("A.java", '@Column(length = 64, unique = true)\nprivate String signature;'),
    ("a.ts", "signature: {\n  type: DataTypes.TEXT,\n},\nname: {\n  type: DataTypes.STRING(20),\n},"),
    ("a.prisma", "signature String @db.VarChar(5000)\n// signature String @db.VarChar(64)"),
    ("a.go", 'Signature []byte `gorm:"size:3500"`'),
])
def test_does_not_borrow_a_size_from_another_column(tmp_path, name, code): assert put(tmp_path, name, code)["breaks"] == []


def test_reads_sql_saved_as_utf16(tmp_path):
    (tmp_path / "a.sql").write_text("signature varchar(64)", encoding="utf-16"); assert [b.has for b in scan(tmp_path)["breaks"]] == [64]


@pytest.mark.parametrize("name, code, algorithm, job", [
    ("A.java", 'KeyPairGenerator.getInstance("ECDSA", "BC");', "ECDSA", "keys"),
    ("a.ts", "generateKeyPairSync(\n  'rsa', {})", "rsa", "keys"),
    ("a.js", "crypto.sign('sha256', data, key)", "RSA, ECDSA or Ed25519", "signature"),
    (".env", "JWT_ALGORITHM=RS256", "RS256 token", "signature"), (".env.production", "JWT_ALGORITHM=RS256", "RS256 token", "signature"),
    ("a.tf", 'key_algorithm = "RSA_2048"', "RSA_2048", "keys"), ("a.tf", 'algorithm = "EC_SIGN_P256_SHA256"', "EC_SIGN_P256_SHA256", "signature"),
    ("a.yaml", "privateKey:\n  algorithm: ECDSA\n  size: 256", "ECDSA", "keys"),
    ("a.conf", "SSLCipherSuite ECDHE-RSA-AES128-GCM-SHA256", "ECDHE", "secrecy"),
    ("a.properties", "server.ssl.ciphers=TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "ECDHE", "secrecy"),
    ("n.conf", "ssl_ciphers\n  ECDHE-RSA-AES128-GCM-SHA256;", "ECDHE", "secrecy"),
    ("sshd_config", "KexAlgorithms=curve25519-sha256", "curve25519-sha256", "secrecy"),
    ("sshd_config", "HostKeyAlgorithms rsa-sha2-512", "rsa-sha2-512", "signature"),
])
def test_finds_more_settings(tmp_path, name, code, algorithm, job): assert found(put(tmp_path, name, code)) == [(algorithm, job)]


@pytest.mark.parametrize("name, code", [("sshd_config", "KexAlgorithms -diffie-hellman-group14-sha1"), ("a.conf", "SSLCipherSuite HIGH:!ECDHE-RSA-AES128-SHA"), ("a.js", "crypto.sign(payload, secret)")])
def test_leaves_removed_algorithms_alone(tmp_path, name, code): assert found(put(tmp_path, name, code)) == []


def test_an_ssh_key_names_its_algorithm(tmp_path):
    import base64
    body = base64.b64encode(b"openssh-key-v1\0" + bytes(40) + b"\0\0\0\x0bssh-ed25519" + bytes(60)).decode()
    assert found(put(tmp_path, "ssh_host_ed25519_key", f"-----BEGIN OPENSSH PRIVATE KEY-----\n{body}\n-----END OPENSSH PRIVATE KEY-----\n")) == [("Ed25519", "keys")]


@pytest.mark.parametrize("path, hidden", [("src/main/java/com/example/demo/A.java", False), ("api/src/main/kotlin/com/example/A.kt", False),
                                          ("examples/api/src/main/java/com/acme/A.java", True), ("src/test/java/com/acme/A.java", True), ("cmd/.snapshots/A.java", True)])
def test_a_package_called_example_is_not_an_example(tmp_path, path, hidden):
    p = tmp_path / path; p.parent.mkdir(parents=True); p.write_text('Cipher.getInstance("RSA/ECB/OAEPPadding");')
    assert [u.test for u in scan(tmp_path)["uses"]] == [hidden]


@pytest.mark.parametrize("name, code, want", [
    ("appsettings.json", '{"Jwt": {"Algorithm": "RS256"}}', [("RS256 token", "signature")]),
    ("jwks.json", '{"keys": [{"kty": "RSA", "alg": "PS256"}]}', [("PS256 token", "signature"), ("RSA", "keys")]),
    ("jwks.json", '{"kty": "OKP", "crv": "X25519"}', [("X25519", "secrecy")]),
    ("a.json", '{"alg": "HS256", "note": "We moved off RS256 last year", "RS256": true}', []),
    ("a.json", '{"alg": "ML-DSA-65"}', [("ML-DSA-65", "done")]),
])
def test_json_settings_and_published_keys(tmp_path, name, code, want): assert sorted(found(put(tmp_path, name, code))) == sorted(want)


def test_a_big_json_file_on_one_line_is_quick(tmp_path):
    import time
    start = time.time(); r = put(tmp_path, "a.json", '{"k": [' + ", ".join(['{"kty": "RSA", "alg": "RS256", "n": "abc def"}'] * 30_000) + "]}")
    assert len(r["uses"]) == 2 and time.time() - start < 5


@pytest.mark.parametrize("name, code, algorithm, job", [
    ("a.go", "CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256},", "ECDHE", "secrecy"),
    ("A.java", 'String[] s = {"TLS_DHE_RSA_WITH_AES_256_GCM_SHA384"};', "DHE", "secrecy"),
    ("a.py", 'ctx.set_ciphers("ECDHE+AESGCM:!aNULL")', "ECDHE", "secrecy"),
    ("a.ts", "https.createServer({ ciphers: 'ECDHE-RSA-AES128-GCM-SHA256' })", "ECDHE", "secrecy"),
    ("a.ts", "new CompactEncrypt(p).setProtectedHeader({ alg: 'RSA-OAEP-256', enc: 'A256GCM' })", "RSA-OAEP-256", "secrecy"),
    ("a.py", 'jwe.encrypt(p, key, algorithm="ECDH-ES+A256KW")', "ECDH-ES+A256KW", "secrecy"),
    ("a.json", '{"alg": "RSA-OAEP", "enc": "A256GCM"}', "RSA-OAEP", "secrecy"),
    ("A.java", 'Cipher c = Cipher.getInstance("ECIES");', "ECIES", "secrecy"),
    ("A.java", "JWSSigner s = new RSASSASigner(key);", "RSA", "signature"),
    ("A.java", "jwe.encrypt(new ECDHEncrypter(pub));", "ECDH", "secrecy"),
    ("a.ts", "import { ed25519 } from '@noble/curves/ed25519';\nconst s = ed25519.sign(m, k);", "ed25519", "signature"),
    ("a.ts", "import { secp256k1 } from '@noble/curves/secp256k1';\nconst s = secp256k1.getSharedSecret(a, b);", "secp256k1", "secrecy"),
    ("a.js", "const ec = new EC('secp256k1');", "secp256k1", "keys"),
    ("a.js", "import nacl from 'tweetnacl';\nconst k = nacl.box.keyPair();", "X25519", "secrecy"),
    ("a.js", "import nacl from 'tweetnacl';\nconst s = nacl.sign.detached(m, k);", "Ed25519", "signature"),
    ("a.js", "const key = new NodeRSA({ b: 2048 });", "RSA", "keys"),
    ("a.js", "forge.pki.rsa.generateKeyPair(2048);", "RSA", "keys"),
    ("a.js", "await crypto.subtle.sign('RSASSA-PKCS1-v1_5', key, data);", "RSASSA-PKCS1-v1_5", "signature"),
    ("a.py", "import rsa\nc = rsa.encrypt(m, pub)", "RSA", "secrecy"),
    ("a.py", "import rsa\ns = rsa.sign(m, priv, 'SHA-256')", "RSA", "signature"),
    ("a.py", "from Crypto.Signature import eddsa\ns = eddsa.new(key, 'rfc8032')", "EdDSA", "signature"),
    ("a.go", "SignatureAlgorithm: x509.ECDSAWithSHA256,", "ECDSA", "signature"),
    ("a.go", 'import "golang.org/x/crypto/nacl/box"\nout := box.Seal(nil, m, &n, pk, sk)', "X25519", "secrecy"),
    ("docker.env", "JWT_ALG=RS256", "RS256 token", "signature"),
])
def test_finds_more_libraries_and_cipher_lists(tmp_path, name, code, algorithm, job): assert found(put(tmp_path, name, code)) == [(algorithm, job)]


@pytest.mark.parametrize("name, code", [
    ("a.py", 'ctx.set_ciphers("HIGH:!ECDHE:!DHE")'),
    ("a.py", "import rsa_tools\nx = tool.sign(m, k)"),
    ("a.js", "const box = nacl.secretbox(m, n, k);"),                  # a shared key, which is safe
    ("a.go", "return box.Seal(x)"),                                    # some other box
    ("a.go", "suite := tls.TLS_AES_128_GCM_SHA256"),
])
def test_leaves_lookalikes_alone(tmp_path, name, code): assert found(put(tmp_path, name, code)) == []


@pytest.mark.parametrize("name, code, has", [
    ("a.sql", "ALTER TABLE t ALTER COLUMN signature TYPE varchar(128);", 128),
    ("a.sql", "ALTER TABLE t ALTER COLUMN signature SET DATA TYPE character varying(128);", 128),
    ("a.py", "if len(msg.signature) != 64: raise E", 64),
    ("a.py", "assert len(self.signature) == 64", 64),
    ("a.go", "if len(msg.Signature) != 64 {", 64),
    ("a.go", "if len(sig) != ed25519.SignatureSize {", 64),
    ("A.java", "if (msg.getSignature().length != 64) throw e;", 64),
    ("a.py", "signature: str = Field(min_length=1, max_length=128)", 128),
    ("a.ts", "signature: z.string().min(1).max(128),", 128),
    ("a.ts", "signature: { type: String, maxlength: 128 },", 128),
    ("A.java", "@NotNull @Size(min = 1, max = 128) private String signature;", 128),
    ("a.conf", "LimitRequestFieldSize 4094", 4094),
])
def test_finds_more_limits(tmp_path, name, code, has): assert [b.has for b in put(tmp_path, name, code)["breaks"]] == [has]


@pytest.mark.parametrize("name, code", [
    ("a.sql", "CREATE TABLE users (email_signature VARCHAR(500));"),      # the text under an email
    ("a.py", "signature: str = Field(max_length=8000)"),
    ("a.ts", "signature: z.string(), name: z.string().max(64),"),
    ("a.py", "signature: str = Field()\nname: str = Field(max_length=64)"),
    ("a.conf", "LimitRequestFieldSize 16380"),
])
def test_leaves_other_limits_alone(tmp_path, name, code): assert put(tmp_path, name, code)["breaks"] == []


@pytest.mark.parametrize("name, code, line", [
    ("api.json", '{"properties": {\n  "signature": {"type": "string",\n    "maxLength": 128}}}', 3),
    ("api.yaml", "properties:\n  signature:\n    type: string\n    maxLength: 128\n  name:\n    type: string\n", 4),
    ("api.yml", "properties:\n  publicKey: { type: string, maxLength: 128 }\n", 2),
])
def test_finds_limits_in_api_schemas(tmp_path, name, code, line): assert [(b.has, b.line) for b in put(tmp_path, name, code)["breaks"]] == [(128, line)]


@pytest.mark.parametrize("name, code", [
    ("api.json", '{"signature": {"type": "string"}, "name": {"type": "string", "maxLength": 64}}'),
    ("api.yaml", "signature:\n  type: string\nname:\n  type: string\n  maxLength: 64\n"),
    ("api.yaml", "signature:\n  type: string\n  maxLength: 8000\n"),
    ("api.yaml", "signature:\n  type: object\n  properties:\n    signer:\n      maxLength: 64\n"),      # a limit on a part of it
])
def test_does_not_borrow_a_limit_from_the_next_field(tmp_path, name, code): assert put(tmp_path, name, code)["breaks"] == []


@pytest.mark.parametrize("name, code", [
    ("a.conf", "SSLCipherSuite HIGH:!aNULL:kRSA"), ("a.yml", "ciphers: TLS_RSA_WITH_AES_128_GCM_SHA256"), ("a.go", "x := tls.TLS_RSA_WITH_AES_128_GCM_SHA256"),
])
def test_finds_rsa_key_exchange(tmp_path, name, code): assert found(put(tmp_path, name, code)) == [("RSA key exchange", "secrecy")]


def test_leaves_rsa_key_exchange_alone_when_it_is_off(tmp_path): assert found(put(tmp_path, "a.conf", "SSLCipherSuite HIGH:!kRSA")) == []


@pytest.mark.parametrize("code", [
    "excludedCiphers := []uint16{\n\t// SWEET32\n\ttls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA,\n\ttls.TLS_RSA_WITH_3DES_EDE_CBC_SHA,\n}",
    "c := &tls.Config{\n\tCurvePreferences: []tls.CurveID{\n\t\ttls.X25519MLKEM768,\n\t\ttls.X25519,\n\t\ttls.CurveP256,\n\t},\n}",
])
def test_reads_what_a_list_over_several_lines_is_for(tmp_path, code): assert [u for u in found(put(tmp_path, "a.go", code)) if u[1] != "done"] == []


@pytest.mark.parametrize("code, count", [
    ("allowedCiphers := []uint16{\n\ttls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,\n\ttls.TLS_RSA_WITH_AES_128_GCM_SHA256,\n}", 2),
    ("if cfg.DisableHTTP2 {\n\tc.CipherSuites = append(c.CipherSuites, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256)\n}", 1),      # a condition, not a list
    ("c := &tls.Config{\n\tCurvePreferences: []tls.CurveID{\n\t\ttls.X25519,\n\t\ttls.CurveP256,\n\t},\n}\nd := tls.X25519MLKEM768", 2),      # the safe one is somewhere else
])
def test_a_list_that_is_in_use_still_counts(tmp_path, code, count): assert len([u for u in found(put(tmp_path, "a.go", code)) if u[1] == "secrecy"]) == count


@pytest.mark.parametrize("name, code, algorithm, job", [
    ("make.sh", "openssl genrsa -out key.pem 2048", "RSA", "keys"), ("make.sh", "openssl req -x509 \\\n  -newkey rsa:4096 -keyout k.pem", "RSA", "keys"),
    ("make.sh", 'echo "$PASS" | openssl genrsa -out k.pem', "RSA", "keys"), ("make.sh", "openssl genpkey -out k.pem -algorithm ed25519", "Ed25519", "keys"),
    ("make.sh", "openssl ecparam -name prime256v1 -genkey", "elliptic curve", "keys"), ("make.sh", "openssl dhparam -out dh.pem 2048", "Diffie-Hellman", "secrecy"),
    ("Dockerfile", 'RUN ssh-keygen -t rsa -b 4096 -N "" -f /key', "RSA", "keys"), ("Dockerfile.prod", "RUN keytool -genkeypair -keyalg RSA", "RSA", "keys"),
    ("ci.yml", "  - run: openssl genrsa -out k.pem 2048", "RSA", "keys"), ("make.sh", "export JWT_ALG=RS256", "RS256 token", "signature"),
    ("make.sh", "aws kms create-key --key-spec ECC_NIST_P256", "ECC_NIST_P256", "keys"), ("stack.yml", "      KeySpec: RSA_2048", "RSA_2048", "keys"),
    ("a.py", 'kms.sign(KeyId=k, Message=m, SigningAlgorithm="RSASSA_PKCS1_V1_5_SHA_256")', "RSASSA_PKCS1_V1_5_SHA_256", "signature"),
    ("a.py", 'kms.encrypt(KeyId=k, Plaintext=p, EncryptionAlgorithm="RSAES_OAEP_SHA_256")', "RSAES_OAEP_SHA_256", "secrecy"),
    ("a.ts", "new CreateKeyCommand({ KeySpec: KeySpec.RSA_2048 })", "RSA_2048", "keys"), ("a.go", "SigningAlgorithm: types.SigningAlgorithmSpecEcdsaSha256,", "ECDSA", "signature"),
    ("a.go", "alg := kmspb.CryptoKeyVersion_RSA_SIGN_PKCS1_2048_SHA256", "RSA_SIGN_PKCS1_2048_SHA256", "signature"),
    ("A.java", 'static final String ALG = "SHA256withECDSA";', "SHA256withECDSA", "signature"), ("a.ts", 'pubKeyCredParams: [{ alg: -7, type: "public-key" }]', "ES256 passkey", "signature"),
    ("make.sh", "openssl genpkey -algorithm ML-DSA-65 -out k.pem", "ML-DSA-65", "done")])
def test_finds_keys_made_by_scripts_and_cloud_services(tmp_path, name, code, algorithm, job): assert found(put(tmp_path, name, code)) == [(algorithm, job)]


@pytest.mark.parametrize("name, code", [
    ("make.sh", "# openssl genrsa is the old way"), ("make.sh", 'echo "run openssl genrsa to make a key"'), ("make.sh", "ssh-keygen -lf key.pub"), ("make.sh", "openssl rand -hex 32"),
    ("stack.yml", "      KeySpec: SYMMETRIC_DEFAULT"), ("a.ts", "const x = { alg: -70 }"), ("a.ts", 'new CreateKeyCommand({ KeySpec: "HMAC_256" })')])
def test_leaves_other_commands_and_keys_alone(tmp_path, name, code): assert found(put(tmp_path, name, code)) == []


@pytest.mark.parametrize("name, code, has", [
    ("a.sql", "ALTER TABLE t ADD CHECK (octet_length(signature) = 64);", [64]), ("a.sql", 'ALTER TABLE t ADD CHECK (length("signature") <= 128);', [128]),
    ("a.go", 'Signature string `json:"signature" validate:"required,len=128"`', [128]), ("a.go", 'Signature string `binding:"max=128"`', [128]),
    ("a.sql", "CHECK (length(signature) > 0)", []), ("a.sql", "CHECK (length(signature_hash) = 64)", []), ("a.go", 'Signature string `validate:"required,min=64"`', [])])
def test_length_rules_in_sql_and_go_tags(tmp_path, name, code, has): assert [b.has for b in put(tmp_path, name, code)["breaks"]] == has


def test_says_which_languages_it_could_not_read(tmp_path):
    (tmp_path / "P.php").write_text("openssl_sign($a, $b, $k);"); (tmp_path / "m.rb").write_text("puts 1"); (tmp_path / "n.rb").write_text("")
    text = report.text(scan(tmp_path)); assert "0 uses" in text and "can't read these languages yet: Ruby (2 files), PHP (1 file)" in text


ED25519 = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIJ1hsZ3v/VpguoRK9JLsLMREScVpezJpGXA7rAMcrn9g\n-----END PRIVATE KEY-----"      # the published example in RFC 8032


@pytest.mark.parametrize("name, code", [
    ("sites-enabled/default", "ssl_ecdh_curve X25519;"), ("nginx.conf.template", "ssl_ecdh_curve X25519;"), ("nginx.conf.j2", "ssl_ecdh_curve X25519;"), ("haproxy.cfg", "bind *:443 ssl crt x.pem curves X25519:P-256"),
    ("prod.tfvars", 'key_algorithm = "RSA_2048"'), ("Makefile", "cert:\n\topenssl genrsa -out k.pem 2048"), ("Jenkinsfile", "sh 'openssl genrsa -out k.pem 2048'"), ("bin/make-key", "#!/usr/bin/env bash\nopenssl genrsa -out k.pem"),
    ("bin/sign", "#!/usr/bin/env python3\nk = rsa.generate_private_key(65537, 2048)"), ("app.jsonc", '{"alg": "RS256"}'), ("Caddyfile", "tls {\n  curves x25519 secp256r1\n}"), ("envoy.yaml", "ecdh_curves: [X25519, P-256]"),
    ("k.p8", ED25519), ("k.pub", "ssh-rsa AAAAB3NzaC1yc2EAAAADAQAB me@host"), ("authorized_keys", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5 me@host"), ("dh.pem", "-----BEGIN DH PARAMETERS-----\nMIIB"), ("a.csr", "-----BEGIN CERTIFICATE REQUEST-----\nMIIB"),
    ("a.py", "jwt.encode(p, k, algorithm=ALGORITHMS.RS256)"), ("a.py", "JsonWebKey.generate_key('RSA', 2048)"), ("a.py", "key.generate_key(crypto.TYPE_RSA, 2048)"), ("a.go", 'import "crypto/ecdh"\ns, err := priv.ECDH(pub)')])
def test_files_and_libraries_that_used_to_give_nothing(tmp_path, name, code):
    result = put(tmp_path, name, code); assert result["files"] == 1 and len(found(result)) == 1


@pytest.mark.parametrize("name, code", [
    ("a.py", f'K = """{ED25519}"""'), ("c.json", json.dumps({"key": ED25519})), ("d.yaml", "tls:\n  key: |\n" + "".join(f"    {x}\n" for x in ED25519.split("\n"))), ("x.env", "K=" + json.dumps(ED25519)),
    ("A.java", "String k = " + "\n  + ".join(f'"{x}\\n"' for x in ED25519.split("\n")) + ";"), ("b.ts", f"const k = `{ED25519}`"), ("g.go", f"var k = `{ED25519}`")])
def test_private_keys_pasted_into_code_or_settings(tmp_path, name, code): assert found(put(tmp_path, name, code)) == [("Ed25519", "signature")]


@pytest.mark.parametrize("name, code", [
    ("a.go", 'if strings.HasPrefix(s, "-----BEGIN PRIVATE KEY-----") { return }'), ("a.py", 'x = "-----BEGIN RSA PRIVATE KEY-----\\n" + b64 + "\\n-----END RSA PRIVATE KEY-----"'),
    ("a.yaml", "key: |\n  -----BEGIN PRIVATE KEY-----\n  <your key here>\n  -----END PRIVATE KEY-----"), ("bin/data", "openssl genrsa"), ("a.ts", 'pem.replace("-----BEGIN PRIVATE KEY-----", "").replace("-----END PRIVATE KEY-----", "")')])
def test_code_that_only_mentions_a_key_is_left_alone(tmp_path, name, code): assert found(put(tmp_path, name, code)) == []


def test_notebooks_are_read_without_their_text_and_output(tmp_path):
    book = {"cells": [{"cell_type": "markdown", "metadata": {}, "source": ["`rsa.generate_private_key(` makes a key"]},
                      {"cell_type": "code", "execution_count": 1, "metadata": {}, "outputs": [{"output_type": "stream", "text": ["rsa.generate_private_key(\n"]}], "source": ["# a key\n", "k = rsa.generate_private_key(65537, 2048)"]}]}
    text = json.dumps(book, indent=1); result = put(tmp_path, "n.ipynb", text)
    assert [u.line for u in result["uses"]] == [next(n for n, x in enumerate(text.split("\n"), 1) if "k = rsa" in x)]
    assert put(tmp_path, "n.ipynb", json.dumps(book))["unread"] == ["n.ipynb"]      # all on one line: say so


def test_changing_a_column_in_alembic(tmp_path): assert [b.has for b in put(tmp_path, "m.py", "op.alter_column('t', 'signature', existing_type=sa.Text(), type_=sa.String(128))")["breaks"]] == [128]


@pytest.mark.parametrize("code, algorithm, job", [
    ("var k = RSA.Create(2048);", "RSA", "keys"), ("rsa.Encrypt(d, RSAEncryptionPadding.OaepSHA256);", "RSA", "secrecy"), ("rsa.SignData(d, h, RSASignaturePadding.Pss);", "RSA", "signature"),
    ("using var e = ECDsa.Create(ECCurve.NamedCurves.nistP256);", "ECDSA", "signature"), ("var dh = ECDiffieHellman.Create();", "ECDH", "secrecy"), ("new SigningCredentials(key,\n  SecurityAlgorithms.RsaSha256)", "RS256 token", "signature"),
    ("new SigningCredentials(key, SecurityAlgorithms.EcdsaSha384Signature)", "ES384 token", "signature"), ('ValidAlgorithms = new[] { "RS256" }', "RS256 token", "signature"), ("IJwtAlgorithm a = new ES256Algorithm(k);", "ES256 token", "signature"),
    ("var k = MLDsa.GenerateKey(a);", "MLDsa", "done")])
def test_reads_c_sharp(tmp_path, code, algorithm, job): assert found(put(tmp_path, "A.cs", code)) == [(algorithm, job)]


@pytest.mark.parametrize("code", ["// RSA.Create(2048)", "/* ECDsa.Create() */", "new SigningCredentials(key, SecurityAlgorithms.HmacSha256)", 'throw new Exception("RSA keys must be made with RSA.Create(2048) first");', "var x = MyRSA.Created();"])
def test_leaves_other_c_sharp_alone(tmp_path, code): assert found(put(tmp_path, "A.cs", code)) == []


@pytest.mark.parametrize("code, has", [
    ("[MaxLength(128)]\npublic string Signature { get; set; }", [128]), ("[Required, StringLength(128)]\npublic string? PublicKey { get; set; }", [128]), ("[MaxLength(64)]\n[Required]\npublic required byte[] Signature { get; init; }", [64]),
    ("b.Property(x => x.Signature).HasMaxLength(128);", [128]), ('b.Property<string>("Signature")\n  .IsRequired()\n  .HasMaxLength(128);', [128]), ('b.Property<byte[]>("Signature").HasColumnType("varbinary(64)");', [64]),
    ('Signature = table.Column<string>(type: "nvarchar(128)", maxLength: 128, nullable: false),', [128]), ('Signature = table.Column<byte[]>(type: "varbinary(64)", nullable: false),', [64]),
    ("if (signature.Length != 64) return false;", [64]), ("if (64 != sig.Length) throw e;", [64]),
    ("[MaxLength(8000)]\npublic string Signature { get; set; }", []), ("[MaxLength(64)]\npublic string WebhookSignature { get; set; }", []), ("[MaxLength(64)]\npublic string Name { get; set; }\npublic string Signature { get; set; }", []),
    ("b.Property(x => x.Signature);\nb.Property(x => x.Name).HasMaxLength(64);", []), ("b.Property(x => x.Signature).IsRequired().Property(x => x.Name).HasMaxLength(64);", []), ("b.Property(x => x.Data).HasMaxLength(4000);", [])])
def test_sizes_in_c_sharp(tmp_path, code, has): assert [b.has for b in put(tmp_path, "A.cs", code)["breaks"]] == has


NOBLE = "import * as ed from '@noble/ed25519'\n"
WEB3 = "import { secp256k1 } from 'ethereum-cryptography/secp256k1'\n"


@pytest.mark.parametrize("name, code, algorithm, job", [
    ("a.py", "k = X25519PublicKey.from_public_bytes(b)", "X25519", "secrecy"), ("a.py", "k = Ed25519PublicKey.from_public_bytes(b)", "Ed25519", "signature"), ("a.py", "k = RSA.construct((n, e))", "RSA", "keys"),
    ("a.py", "from Crypto.Signature import PKCS1_v1_5\ns = PKCS1_v1_5.new(key).sign(h)", "RSA", "signature"), ("a.py", "from Crypto.Cipher import PKCS1_v1_5\nc = PKCS1_v1_5.new(key)", "RSA", "secrecy"),
    ("a.ts", "await crypto.subtle.generateKey('Ed25519', true, ['sign'])", "Ed25519", "signature"), ("a.ts", "await crypto.subtle.importKey('jwk', j, 'X25519', true, [])", "X25519", "secrecy"),
    ("a.ts", NOBLE + "await ed.signAsync(m, k)", "ed25519", "signature"), ("a.ts", WEB3 + "secp256k1.sign(m, k)", "secp256k1", "signature"), ("a.ts", WEB3 + "secp256k1.getSharedSecret(a, b)", "secp256k1", "secrecy"),
    ("a.ts", "import { sign } from 'node:crypto'\nconst s = sign('sha256', data, key)", "RSA, ECDSA or Ed25519", "signature"), ("a.ts", "const s = crypto.diffieHellman({ privateKey, publicKey })", "ECDH", "secrecy"),
    ("nginx.conf", "ssl_dhparam /etc/nginx/dh.pem;", "Diffie-Hellman", "secrecy"), ("t.yaml", "tls:\n  curvePreferences:\n    - X25519\n    - CurveP256\n  other: 1", "X25519,CurveP256", "secrecy")])
def test_finds_calls_and_settings_that_used_to_be_missed(tmp_path, name, code, algorithm, job): assert found(put(tmp_path, name, code)) == [(algorithm, job)]


@pytest.mark.parametrize("name, code", [
    ("a.ts", "import { sign } from './jwt'\nsign('sha256', data)"), ("a.ts", "document.sign('sha256', data, key)"), ("a.ts", "await crypto.subtle.importKey('raw', k, 'AES-GCM', true, [])"), ("nginx.conf", "# ssl_dhparam dh.pem;"),
    ("a.ts", "import { ed } from './editor'\ned.sign(x)"), ("t.yaml", "curves:\n  - linear\n  - ease-in")])
def test_leaves_calls_with_similar_names_alone(tmp_path, name, code): assert found(put(tmp_path, name, code)) == []


def test_a_curve_list_with_ml_kem_in_it_is_fine(tmp_path): assert {j for _, j in found(put(tmp_path, "t.yaml", "curvePreferences:\n  - X25519MLKEM768\n  - X25519\n"))} == {"done"}


@pytest.mark.parametrize("name, code, has", [
    ("a.py", "class T(SQLModel):\n  signature: str = Field(sa_column=Column(String(128)))", 128), ("a.py", "class T(BaseModel):\n  signature: constr(max_length=128)", 128),
    ("a.py", "class T(BaseModel):\n  signature: Annotated[str, Field(max_length=128)]", 128), ("a.py", "class T(BaseModel):\n  public_key: Annotated[str, StringConstraints(min_length=1, max_length=128)]", 128),
    ("a.py", "r, s = sig[:32], sig[32:64]", 64), ("a.py", "r = int.from_bytes(signature[:32], 'big')\ns = int.from_bytes(signature[32:], 'big')", 64), ("a.py", "if len(base64.b64decode(signature)) != 64: raise E", 64),
    ("a.go", "r, s := new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])", 64), ("a.ts", "const r = signature.slice(0, 32), s = signature.slice(32, 64)", 64), ("a.ts", "const s = sig.subarray(32)", 64),
    ("a.ts", "const S = Joi.object({ signature: Joi.string().max(128).required() })", 128), ("a.ts", "const S = yup.object({ signature: yup.string().max(128) })", 128), ("a.ts", "const S = z.object({ signature: z.string().regex(/^[0-9a-f]{128}$/) })", 128),
    ("a.ts", "if (Buffer.from(signature, 'base64').length !== 64) throw e", 64), ("a.ts", "const sig = new Uint8Array(64)", 64), ("a.ts", "const signature = Buffer.alloc(64)", 64), ("a.go", "sig := [64]byte{}", 64)])
def test_finds_more_places_that_assume_the_old_size(tmp_path, name, code, has): assert [b.has for b in put(tmp_path, name, code)["breaks"]] == [has]


@pytest.mark.parametrize("name, code", [
    ("a.ts", "if (assignments.length > 64) throw e"), ("a.py", "if len(insights) > 64: trim()"), ("a.py", "if len(signals) == 128: stop()"), ("A.java", "if (design.length() > 256) return;"), ("a.go", "if len(signers) > 64 {"), ("a.go", "signal := make([]byte, 128)"),
    ("a.sql", "CREATE TABLE t (method_signature varchar(128));"), ("a.py", "designature = Column(String(64))"), ("a.py", "def f(signature: str, name: Annotated[str, Field(max_length=10)]): ..."),
    ("a.ts", "const signal = new Uint8Array(64)"), ("a.py", "x = signals[32:64]"), ("a.ts", "const S = z.object({ signature: z.string().regex(/^[0-9a-f]{9000}$/) })")])
def test_leaves_words_that_only_look_like_signature_alone(tmp_path, name, code): assert put(tmp_path, name, code)["breaks"] == []


@pytest.mark.parametrize("rest", [
    ',\n  id int,\n  PRIMARY KEY (signature)\n);', ',\n  CHECK (id > 0),\n  CONSTRAINT "primary" PRIMARY KEY (signature ASC)\n);', ',\n  nid char(36),\n  PRIMARY KEY (`signature`,`nid`)\n) ENGINE=InnoDB;',
    ',\n  UNIQUE (signature)\n);', ',\n  UNIQUE KEY `sig_idx` (`signature`)\n);', "\n);\nALTER TABLE ONLY public.t\n    ADD CONSTRAINT t_pkey PRIMARY KEY (signature);", "\n);\nCREATE UNIQUE INDEX t_idx ON t (signature);"])
def test_a_signature_that_rows_are_looked_up_by_is_a_hash(tmp_path, rest): assert put(tmp_path, "a.sql", "CREATE TABLE public.t (\n  signature varchar(128) NOT NULL" + rest)["breaks"] == []


@pytest.mark.parametrize("rest", [
    ",\n  id int,\n  PRIMARY KEY (id)\n);", ",\n  id int,\n  PRIMARY KEY (id, signature)\n);", ",\n  id int\n);\nCREATE TABLE u (\n  signature text,\n  PRIMARY KEY (signature)\n);", "\n);\nALTER TABLE other ADD PRIMARY KEY (signature);",
    "\n);\nCREATE INDEX t_idx ON t (signature);", "\n);\nCREATE UNIQUE INDEX o_idx ON other (signature);"])
def test_another_key_or_table_does_not_hide_a_signature_column(tmp_path, rest): assert [b.has for b in put(tmp_path, "a.sql", "CREATE TABLE t (\n  signature varchar(128) NOT NULL" + rest)["breaks"]] == [128]


@pytest.mark.parametrize("code, algorithm, job", [
    ("let k = RsaPrivateKey::new(&mut rng, 2048)?;", "RSA", "keys"), ("let c = pk.encrypt(&mut rng, Oaep::new::<Sha256>(), m)?;", "RSA", "secrecy"), ("k.decrypt(Pkcs1v15Encrypt, &c)", "RSA", "secrecy"),
    ("k.sign(Pkcs1v15Sign::new::<Sha256>(), &h)", "RSA", "signature"), ("use ed25519_dalek::SigningKey;\nlet k = SigningKey::generate(&mut OsRng);", "Ed25519", "signature"),
    ("use p256::ecdsa::SigningKey;\nlet k = SigningKey::random(&mut OsRng);", "ECDSA", "signature"), ("use x25519_dalek::StaticSecret;\nlet k = StaticSecret::random_from_rng(OsRng);", "X25519", "secrecy"),
    ("use p256::ecdh::EphemeralSecret;\nlet k = EphemeralSecret::random(&mut OsRng);", "ECDH", "secrecy"), ("let k = Ed25519KeyPair::from_pkcs8(d)?;", "Ed25519", "signature"),
    ("UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_ASN1, k)", "ECDSA", "signature"), ("UnparsedPublicKey::new(&signature::RSA_PKCS1_2048_8192_SHA256, k)", "RSA", "signature"), ("agreement::EphemeralPrivateKey::generate(&agreement::X25519, &rng)", "X25519", "secrecy"),
    ("let k = Rsa::generate(2048)?;", "RSA", "keys"), ("let k = EcKey::generate(&group)?;", "elliptic curve", "keys"), ("let k = PKey::generate_ed25519()?;", "Ed25519", "signature"), ("let k = PKey::generate_x25519()?;", "X25519", "secrecy"),
    ("encode(&Header::new(Algorithm::RS256), &c, &k)", "RS256 token", "signature"), ("let k = EncodingKey::from_rsa_pem(pem)?;", "RSA", "keys"), ("let g = vec![kx_group::X25519, kx_group::SECP256R1];", "X25519", "secrecy"),
    ('let alg = "ES256";', "ES256 token", "signature"), ("use rcgen::KeyPair;\nlet k = KeyPair::generate()?;", "elliptic curve", "keys")])
def test_reads_rust(tmp_path, code, algorithm, job): assert (algorithm, job) in found(put(tmp_path, "a.rs", code))


@pytest.mark.parametrize("code", [
    "// RsaPrivateKey::new(&mut rng, 2048)", "/* Rsa::generate(2048) */", "fn f<'a>(x: &'a str) {} // it's Rsa::generate(2048) now", "encode(&Header::new(Algorithm::HS256), &c, &k)", "use rsa::RsaPrivateKey;",
    "let k = SigningKey::generate(&mut OsRng);", 'bail!("only RS256 tokens are supported by this server");', "let g = vec![\n    kx_group::X25519MLKEM768,\n    kx_group::X25519,\n];", "let n = Ordering::Relaxed;", "/// Signs with `Algorithm::RS256`"])
def test_leaves_other_rust_alone(tmp_path, code): assert [u for u in found(put(tmp_path, "a.rs", code)) if u[1] != "done"] == []


@pytest.mark.parametrize("code, has", [
    ("if sig.len() != 64 { return Err(e); }", [64]), ("struct S { signature: [u8; 64] }", [64]), ("let mut sig = [0u8; 64];", [64]), ("let (r, s) = (&sig[..32], &sig[32..]);", [64]), ("let s = signature.split_at(32);", [64]),
    ("if signals.len() > 64 {}", []), ("let hash = [0u8; 64];", []), ("struct S { signature: Vec<u8> }", [])])
def test_sizes_in_rust(tmp_path, code, has): assert [b.has for b in put(tmp_path, "a.rs", code)["breaks"]] == has


def test_tests_at_the_end_of_a_rust_file_count_as_tests(tmp_path):
    r = put(tmp_path, "a.rs", "fn k() { Rsa::generate(2048); }\n#[cfg(test)]\nmod tests {\n    fn t() { Rsa::generate(1024); }\n}\n")
    assert [(u.line, u.test) for u in r["uses"]] == [(1, False), (4, True)]


def test_rust_certificates_name_their_key(tmp_path):
    for kind, want in (("RSA_SHA256", ("RSA", "keys")), ("ED25519", ("Ed25519", "signature")), ("ECDSA_P256_SHA256", ("elliptic curve", "keys"))):
        assert found(put(tmp_path, "a.rs", f"use rcgen::KeyPair;\nlet k = KeyPair::generate_for(&PKCS_{kind})?;")) == [want]


def test_a_key_pasted_into_rust_tests_counts_as_a_test(tmp_path):
    assert [u.test for u in put(tmp_path, "a.rs", f'#[cfg(test)]\nmod tests {{\n    const K: &str = "{ED25519}";\n}}\n')["uses"]] == [True]


def test_a_quote_mark_in_rust_does_not_hide_what_follows(tmp_path):
    assert found(put(tmp_path, "a.rs", "let q = '\"'; // a mark\nlet s = r#\"say \"hi\" // not a comment\"#;\nlet k = Rsa::generate(2048)?;")) == [("RSA", "keys")]


@pytest.mark.parametrize("code, algorithm, job", [
    ("use elliptic_curve::ecdh::EphemeralSecret;\nlet k = EphemeralSecret::<NistP256>::random(&mut OsRng);", "ECDH", "secrecy"), ("let s = secret.diffie_hellman(&peer);", "ECDH", "secrecy"), ("let k = Rsa::from_public_components(n, e)?;", "RSA", "keys"),
    ("vec![SignatureScheme::RSA_PSS_SHA256]", "RSA", "signature"), ("vec![SignatureScheme::ECDSA_NISTP256_SHA256]", "ECDSA", "signature"), ("vec![SignatureScheme::ED25519]", "Ed25519", "signature"), ("vec![NamedGroup::X25519]", "X25519", "secrecy"),
    ("let k = russh_keys::key::KeyPair::generate_ed25519();", "Ed25519", "signature"), ("KeyPair::generate_rsa_for(&PKCS_RSA_SHA512, RsaKeySize::_4096)", "RSA", "keys")])
def test_rust_calls_found_in_well_known_packages(tmp_path, code, algorithm, job): assert found(put(tmp_path, "a.rs", code)) == [(algorithm, job)]


def test_an_rsa_pss_key_file_is_rsa(tmp_path): assert found(put(tmp_path, "k.pem", pem("PUBLIC KEY", "2a864886f70d01010a"))) == [("RSA-PSS", "signature")]


def test_a_public_key_it_cannot_read_is_not_called_private(tmp_path): assert found(put(tmp_path, "k.pem", pem("PUBLIC KEY", "2a030405")))[0][0] == "public key, type not readable"


# Found by reading what it missed in 40 npm packages
@pytest.mark.parametrize("code, algorithm, job", [
    ("const crypto = require('crypto');\nconst s = crypto.createSign('RSA-SHA' + bits);", "RSA or ECDSA", "signature"), ("import crypto from 'node:crypto';\nconst v = crypto.createVerify(signAlg);", "RSA or ECDSA", "signature"),
    ("const { createSign } = require('crypto');\nconst s = createSign(alg);", "RSA or ECDSA", "signature"), ("import { createHash, createVerify } from \"crypto\";\nconst v = createVerify('RSA-' + alg);", "RSA or ECDSA", "signature"),
    ("const crypto_1 = require('crypto');\nconst v = crypto_1.default.verify(digestAlg, data, key, sig);", "RSA, ECDSA or Ed25519", "signature"), ("import crypto from 'crypto';\nconst s = crypto.sign('sha' + bits, data, key);", "RSA, ECDSA or Ed25519", "signature"),
    ("const crypto_1 = require('crypto');\nconst k = (0, crypto_1.generateKeyPairSync)(KEY_TYPE, {});", "chosen at runtime", "keys"), ("const crypto_1 = require('crypto');\nconst k = (0, crypto_1.publicEncrypt)({ key }, data);", "RSA", "secrecy"),
    ("const crypto_1 = require('crypto');\nconst k = (0, crypto_1.diffieHellman)({ privateKey, publicKey });", "ECDH", "secrecy"), ("import { privateEncrypt } from 'crypto';\nconst s = privateEncrypt(key, data);", "RSA", "signature"),
    ("const p = path.replace(/\\/*$/, '');\nconst k = generateKeyPairSync('rsa', {});\nconst g = 'x'; /* end */", "RSA or rsa", "keys"), ("const u = s.split(/[/*]/);\nconst k = generateKeyPairSync('rsa', {});\n/* end */", "RSA or rsa", "keys")])
def test_node_calls_with_the_algorithm_in_a_variable(tmp_path, code, algorithm, job):
    (name, kind), = found(put(tmp_path, "a.js", code)); assert name in algorithm.split(" or ") or name == algorithm; assert kind == job


@pytest.mark.parametrize("code", [
    "const jws = require('jws');\nconst s = jws.createSign({ header, payload });", "const crypto = require('crypto');\nconst h = crypto.createHash(alg);", "const crypto = require('crypto');\nfunction createVerify(opts) {}\nfunction generateKeyPair(type) {}",
    "const crypto = require('crypto');\nconst k = await generateKeyPair(opts);", "const crypto = require('./crypto');\nconst s = crypto.sign(payload, secret);", "import { generateKeyPairSync } from 'crypto';\nimport { generateKeyPair } from './mine';\nconst k = await generateKeyPair(alg);", "import crypto from 'crypto';\nconst x = a / b; // crypto.sign(alg, data, key)\nconst y = c / d; /* crypto.createSign(alg) */",
    "const a = { b: 1 }; // generateKeyPairSync('rsa', {})", "const r = /x/; /* generateKeyPairSync('rsa', {}) */"])
def test_leaves_node_calls_with_similar_names_alone(tmp_path, code): assert found(put(tmp_path, "a.js", code)) == []


@pytest.mark.parametrize("code, algorithm, job", [
    ("import com.nimbusds.jose.jwk.gen.*;\nvar k = new RSAKeyGenerator(2048).generate();", "RSA", "keys"), ("import com.nimbusds.jose.jwk.gen.*;\nvar k = new ECKeyGenerator(Curve.P_256).generate();", "elliptic curve", "keys"),
    ("import com.nimbusds.jose.jwk.gen.*;\nvar k = new OctetKeyPairGenerator(Curve.Ed25519).generate();", "Ed25519", "signature"), ("import com.nimbusds.jose.jwk.gen.*;\nvar k = new OctetKeyPairGenerator(Curve.X25519).generate();", "X25519", "secrecy"),
    ("g = new JcaContentSignerBuilder(\"SHA256WithECDSA\").build(key);", "SHA256WithECDSA", "signature"), ("g = new JcaContentSignerBuilder(\"SHA256WithRSAEncryption\").build(key);", "SHA256WithRSAEncryption", "signature"),
    ("g = new JcaContentSignerBuilder(pss ? \"SHA256WITHRSAANDMGF1\" : \"SHA256WithRSAEncryption\").build(key);", "SHA256WithRSAEncryption", "signature"), ("g = new JcaContentSignerBuilder(ALGORITHM).build(key);", "chosen at runtime", "keys"), ("var f = KeyFactory.getInstance(\"rsa\");", "RSA", "keys"), ("var f = KeyFactory.getInstance(algorithm);", "chosen at runtime", "keys")])
def test_java_calls_missed_in_well_known_projects(tmp_path, code, algorithm, job): assert found(put(tmp_path, "A.java", code)) == [(algorithm, job)]


@pytest.mark.parametrize("code", ["var f = SecretKeyFactory.getInstance(algorithm);", "var f = SecretKeyFactory.getInstance(\"PBKDF2WithHmacSHA256\");", "var k = new RSAKeyGenerator(2048);", "var m = Mac.getInstance(algorithm);", "var t = \"shared with RSA\";"])
def test_leaves_similar_java_alone(tmp_path, code): assert found(put(tmp_path, "A.java", code)) == []


# XML signatures and XML encryption name the algorithm with a web address. Every SAML login and many e-invoices work this way.
W3 = "http://www.w3.org/"
@pytest.mark.parametrize("address, algorithm, job", [
    ("2001/04/xmldsig-more#rsa-sha256", "RSA", "signature"), ("2000/09/xmldsig#rsa-sha1", "RSA", "signature"), ("2007/05/xmldsig-more#sha256-rsa-MGF1", "RSA", "signature"), ("2001/04/xmldsig-more#ecdsa-sha384", "ECDSA", "signature"),
    ("2009/xmldsig11#dsa-sha256", "DSA", "signature"), ("2021/04/xmldsig-more#eddsa-ed25519", "Ed25519", "signature"), ("2001/04/xmlenc#rsa-oaep-mgf1p", "RSA", "secrecy"), ("2009/xmlenc11#rsa-oaep", "RSA", "secrecy"),
    ("2001/04/xmlenc#rsa-1_5", "RSA", "secrecy"), ("2009/xmlenc11#ECDH-ES", "ECDH", "secrecy")])
def test_xml_signature_and_encryption_addresses(tmp_path, address, algorithm, job):
    files = {"a.py": 'alg = "%s"', "a.js": "const alg = '%s';", "A.java": 'String alg = "%s";', "a.go": 'const alg = "%s"', "A.cs": 'var alg = "%s";', "a.xml": '<ds:SignatureMethod Algorithm="%s"/>', "a.yml": "alg: %s", "a.properties": "saml.alg=%s", "a.json": '{"alg": "%s"}'}
    for i, (name, code) in enumerate(files.items()): assert found(put(tmp_path / str(i), name, code % (W3 + address))) == [(algorithm, job)], name


@pytest.mark.parametrize("address", ["2001/04/xmldsig-more#hmac-sha256", "2001/04/xmlenc#sha256", "2001/04/xmlenc#aes256-cbc", "2001/10/xml-exc-c14n#", "2000/09/xmldsig#RSAKeyValue", "2000/09/xmldsig#", "2009/xmlenc11#aes128-gcm", "2000/09/xmldsig#enveloped-signature"])
def test_leaves_other_xml_addresses_alone(tmp_path, address):
    for i, (name, code) in enumerate({"a.py": 'alg = "%s"', "a.xml": '<x Algorithm="%s"/>', "a.json": '{"alg": "%s"}'}.items()): assert found(put(tmp_path / str(i), name, code % (W3 + address))) == []


@pytest.mark.parametrize("name, code, algorithm, job", [
    ("A.java", "fac.newSignatureMethod(SignatureMethod.RSA_SHA256, null);", "RSA", "signature"), ("A.java", "s = new XMLSignature(doc, \"\", XMLSignature.ALGO_ID_SIGNATURE_ECDSA_SHA256);", "ECDSA", "signature"),
    ("A.java", "c = XMLCipher.getInstance(XMLCipher.RSA_OAEP);", "RSA", "secrecy"), ("A.cs", "signedXml.SignedInfo.SignatureMethod = SignedXml.XmlDsigRSASHA256Url;", "RSA", "signature"), ("A.cs", "var m = EncryptedXml.XmlEncRSAOAEPUrl;", "RSA", "secrecy"),
    ("a.py", "s = XMLSigner(signature_algorithm=SignatureMethod.ECDSA_SHA256)", "ECDSA", "signature"), ("a.py", "sig = OneLogin_Saml2_Constants.RSA_SHA256", "RSA", "signature"), ("a.py", "sig = ds.SIG_RSA_SHA256", "RSA", "signature"),
    ("a.go", "ctx.SetSignatureMethod(dsig.RSASHA256SignatureMethod)", "RSA", "signature")])
def test_xml_signature_names_in_libraries(tmp_path, name, code, algorithm, job): assert found(put(tmp_path, name, code)) == [(algorithm, job)]


@pytest.mark.parametrize("code, algorithm, job", [
    ("from cryptography.hazmat.primitives.asymmetric import rsa\nk = rsa.RSAPublicNumbers(e, n).public_key()", "RSA", "keys"), ("from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicNumbers\nk = RSAPublicNumbers(e, n).public_key()", "RSA", "keys"),
    ("k = ec.EllipticCurvePublicNumbers(x, y, curve).public_key()", "elliptic curve", "keys"), ("k = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), data)", "elliptic curve", "keys"), ("k = ec.EllipticCurvePrivateNumbers(d, pub)", "elliptic curve", "keys"),
    ("k = dsa.DSAPublicNumbers(y, p)", "DSA", "signature"), ("k = dh.DHPublicNumbers(y, p)", "Diffie-Hellman", "secrecy"), ("import rsa\nk = rsa.PublicKey.load_pkcs1(data)", "RSA", "keys")])
def test_python_keys_built_from_their_parts(tmp_path, code, algorithm, job): assert found(put(tmp_path, "a.py", code)) == [(algorithm, job)]


def test_a_type_name_alone_is_not_a_key(tmp_path):
    assert found(put(tmp_path, "a.py", "def f(n: RSAPublicNumbers) -> None: ...\nclass RSAPublicNumbers(Base):\n    pass\nx: EllipticCurvePublicNumbers\n")) == []


@pytest.mark.parametrize("name, code, algorithm, job", [
    ("a.ts", "import * as openpgp from 'openpgp';\nawait openpgp.encrypt({ message, encryptionKeys: pub });", "OpenPGP", "secrecy"), ("a.ts", "import * as openpgp from 'openpgp';\nawait openpgp.generateKey({ type: 'ecc' });", "OpenPGP", "keys"),
    ("a.ts", "import * as openpgp from 'openpgp';\nawait openpgp.sign({ message, signingKeys: k });", "OpenPGP", "signature"), ("a.py", "import gnupg\ngpg = gnupg.GPG()\nc = gpg.encrypt(data, recipients)", "OpenPGP", "secrecy"),
    ("a.go", 'import "golang.org/x/crypto/openpgp"\nw, err := openpgp.Encrypt(out, to, nil, nil, nil)', "OpenPGP", "secrecy"), ("a.go", 'import "github.com/ProtonMail/go-crypto/openpgp"\nerr := openpgp.ArmoredDetachSign(w, e, r, nil)', "OpenPGP", "signature"),
    ("a.sh", "gpg --batch --encrypt --recipient ops@example.com backup.tar", "OpenPGP", "secrecy"), ("a.sh", "gpg -e -r ops@example.com backup.tar", "OpenPGP", "secrecy"), ("a.sh", "gpg --detach-sign --armor app.tar", "OpenPGP", "signature"), ("a.sh", "gpg --full-generate-key", "OpenPGP", "keys"),
    ("a.ts", "const c = sodium.crypto_box_seal(m, pk);", "X25519", "secrecy"), ("a.ts", "const s = sodium.crypto_sign_detached(m, sk);", "Ed25519", "signature"), ("a.py", "c = nacl.bindings.crypto_box_easy(m, n, pk, sk)", "X25519", "secrecy"),
    ("a.ts", "const e = new JSEncrypt();", "RSA", "secrecy"), ("a.ts", "const keys = webpush.generateVAPIDKeys();", "ECDSA", "signature"), ("a.ts", "https.createServer({ ecdhCurve: 'prime256v1' })", "prime256v1", "secrecy"), ("a.ts", "tls.DEFAULT_ECDH_CURVE = 'P-256';", "P-256", "secrecy"),
    ("a.go", 'import "filippo.io/age"\nk, err := age.GenerateX25519Identity()', "X25519", "secrecy"), ("a.go", "k, err := wgtypes.GeneratePrivateKey()", "X25519", "secrecy"), ("a.go", "b := x509.MarshalPKCS1PrivateKey(k)", "RSA", "keys"), ("a.go", "k, err := secp256k1.GeneratePrivateKey()", "secp256k1", "signature"),
    ("a.py", "k = asyncssh.generate_private_key('ssh-ed25519')", "Ed25519", "keys"), ("a.py", "import coincurve\nk = coincurve.PrivateKey()", "secp256k1", "signature"),
    ("a.sh", "wg genkey > private.key", "X25519", "secrecy"), ("a.sh", "age-keygen -o key.txt", "X25519", "secrecy"), ("a.sh", "certbot certonly --key-type ecdsa -d example.com", "ECDSA", "keys"), ("a.sh", "cosign generate-key-pair", "ECDSA", "signature"),
    ("wg0.conf", "[Interface]\nAddress = 10.0.0.1/24\nPrivateKey = aGVsbG8=", "X25519", "secrecy"), ("sshd_config", "HostKey /etc/ssh/ssh_host_rsa_key", "RSA", "keys"),
    ("main.tf", '  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-2021-06"', "ELBSecurityPolicy-TLS13-1-2-2021-06", "secrecy")])
def test_email_vpn_and_file_encryption_tools(tmp_path, name, code, algorithm, job): assert found(put(tmp_path, name, code)) == [(algorithm, job)]


@pytest.mark.parametrize("name, code", [
    ("a.sh", "gpg --symmetric --cipher-algo AES256 backup.tar"), ("a.sh", "gpg --batch --import key.asc"), ("a.sh", "gpg --dearmor -o /usr/share/keyrings/docker.gpg"), ("a.ts", "https.createServer({ ecdhCurve: 'auto' })"), ("a.ts", "tls.createServer({ ecdhCurve: 'X25519MLKEM768' })"),
    ("a.py", "gpg.encrypt(data)"), ("a.conf", "[Interface]\nname = eth0"), ("main.tf", '  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"'), ("a.ts", "sodium.crypto_secretbox_easy(m, n, k)"), ("a.sh", "wg show")])
def test_similar_commands_that_use_no_public_key(tmp_path, name, code): assert [u for u in found(put(tmp_path, name, code)) if u[1] != "done"] == []


def test_a_wireguard_key_is_never_printed(tmp_path):
    assert all("aGVsbG8" not in u.code for u in put(tmp_path, "wg0.conf", "[Interface]\nPrivateKey = aGVsbG8=\n")["uses"])


@pytest.mark.parametrize("name, code", [
    ("a.ts", "const signature = crypto.createHmac('sha256', k).update(b).digest('hex');\nif (signature.length !== 64) throw new Error('bad');"), ("a.py", "sig = hmac.new(k, body, 'sha256').hexdigest()\nif len(sig) != 64: raise ValueError"),
    ("a.go", "sig := hmac.New(sha256.New, key).Sum(nil)\nif len(sig) != 64 {")])
def test_the_length_of_an_hmac_is_not_a_signature_length(tmp_path, name, code): assert put(tmp_path, name, code)["breaks"] == []


@pytest.mark.parametrize("name, code, has", [
    ("a.ts", "if (signature.length !== 64) throw 1;\nconst mac = crypto.createHmac('sha256', k);", 64), ("a.py", "sig, msg = data[:64], data[64:]", 64), ("a.go", "sig := msg[:64]", 64), ("a.ts", "const sig = data.slice(0, 64);", 64), ("a.ts", "const signature = data.subarray(0, 64);", 64),
    ("a.ts", "http.createServer({ maxHeaderSize: 4096 }, app);", 4096), ("a.go", "srv := &http.Server{MaxHeaderBytes: 4096}", 4096)])
def test_signatures_cut_from_a_message_and_header_limits_in_code(tmp_path, name, code, has): assert [b.has for b in put(tmp_path, name, code)["breaks"]] == [has]


@pytest.mark.parametrize("name, code", [("a.go", "srv := &http.Server{MaxHeaderBytes: 1 << 20}"), ("a.go", "MaxHeaderBytes: 16 * 1024,"), ("a.ts", "http.createServer({ maxHeaderSize: 16384 })"), ("a.ts", "const assigned = data.slice(0, 64)"), ("a.py", "design = data[:64]")])
def test_roomy_limits_and_other_words_are_left_alone(tmp_path, name, code): assert put(tmp_path, name, code)["breaks"] == []


@pytest.mark.parametrize("name, code, algorithm", [
    ("a.py", "from ecdsa import SigningKey, NIST256p\nsk = SigningKey.generate(curve=NIST256p)", "ECDSA"), ("a.py", "from nacl.public import PrivateKey, Box\nbox = Box(sk, pk)", "X25519"), ("a.py", "from eth_account import Account\nAccount.sign_message(m, k)", "secp256k1"),
    ("a.ts", "import { ethers } from 'ethers'\nconst w = new ethers.Wallet(k)", "secp256k1"), ("a.cts", "jwt.sign(p, k, { algorithm: 'RS256' })", "RS256 token"), ("build.gradle.kts", 'KeyPairGenerator.getInstance("RSA")', "RSA"), ("build.gradle", '// EC\nKeyPairGenerator.getInstance("RSA")', "RSA"),
    ("postgresql.conf", "ssl_ecdh_curve = 'prime256v1'", "prime256v1"), ("values.yaml", "tls:\n  ecdhCurve: secp384r1", "secp384r1"), ("openssl.cnf", "[req]\ndefault_bits = 2048", "RSA"),
    ("a.sh", "gcloud kms keys create k --default-algorithm=rsa-sign-pkcs1-2048-sha256", "RSA"), ("a.sh", "gcloud kms keys create k --default-algorithm ec-sign-p256-sha256", "ECDSA"), ("a.sh", "gcloud kms keys create k --default-algorithm rsa-decrypt-oaep-2048-sha256", "RSA")])
def test_more_libraries_settings_and_file_types(tmp_path, name, code, algorithm):
    (tmp_path / name).write_text(code); assert [u.algorithm for u in scan(tmp_path)["uses"]] == [algorithm]


@pytest.mark.parametrize("name, code", [
    ("a.ts", "const w = new Wallet(userId)"), ("a.py", "from layout import Box\nbox = Box(1, 2)"), ("postgresql.conf", "#ssl_ecdh_curve = 'prime256v1'"), ("postgresql.conf", "ssl_groups = 'X25519MLKEM768:X25519'"), ("values.yaml", "ecdhCurve: auto"),
    ("a.sh", "gcloud kms keys create k --default-algorithm google-symmetric-encryption"), ("a.py", "from app import Account\nAccount.create(name)")])
def test_names_close_to_those_are_left_alone(tmp_path, name, code):
    (tmp_path / name).write_text(code); assert not [u for u in scan(tmp_path)["uses"] if u.job != "done"]


@pytest.mark.parametrize("name, code, found", [
    ("a.py", "pk, n = data[:32], 1; sig = data[32:96]", 1), ("a.py", "sig = data[-64:]", 1), ("a.py", "signature = data[i:i+64]", 1), ("a.go", "sig := buf[off : off+64]", 1), ("a.go", "sig := buf[32:96]", 1), ("a.ts", "const sig = buf.slice(32, 96)", 1), ("a.ts", "const sig = buf.subarray(-64)", 1),
    ("a.py", "sig = data[32:]", 0), ("a.py", "sig = data[1:33]", 0), ("a.ts", "const sig = buf.slice(4)", 0), ("a.py", "design = data[-64:]", 0), ("a.py", "sig = data[start:96]", 0)])
def test_a_signature_cut_from_the_middle_or_the_end(tmp_path, name, code, found):
    (tmp_path / name).write_text(code); assert [b.has for b in scan(tmp_path)["breaks"]] == [64] * found


@pytest.mark.parametrize("name, code, algorithm, job", [
    ("main.tf", '  key_type = "RSA-HSM"\n  key_size = 2048', "RSA", "keys"), ("main.tf", '  key_type = "ec"\n  key_bits = 256', "elliptic curve", "keys"), ("main.tf", '  signing_algorithm = "SHA256WITHRSA"', "RSA", "signature"),
    ("t.yaml", "  Type: AWS::CertificateManager::Certificate\n  KeyAlgorithm: EC_prime256v1", "EC_prime256v1", "keys"), ("t.json", '{"KeyAlgorithm": "RSA_2048"}', "RSA_2048", "keys"), ("a.py", "acm.request_certificate(DomainName=d, KeyAlgorithm='RSA_2048')", "RSA_2048", "keys"),
    ("traefik.yml", "acme:\n  keyType: RSA4096", "RSA", "keys"), ("traefik.toml", 'keyType = "EC256"', "elliptic curve", "keys"), ("ssl.conf", "SSLOpenSSLConfCmd ECDHParameters secp384r1", "secp384r1", "secrecy"),
    ("a.sh", "openssl pkeyutl -encrypt -pubin -inkey k.pem -in secret", "RSA", "secrecy"), ("a.sh", "openssl rsautl -encrypt -inkey k.pem", "RSA", "secrecy"), ("a.sh", "openssl smime -encrypt -aes256 -in a cert.pem", "S/MIME", "secrecy"),
    ("a.sh", "vault write -f transit/keys/app type=rsa-4096", "RSA", "keys"), ("a.sh", "vault write -f transit/keys/app type=ecdsa-p256", "ECDSA", "keys"), ("a.sh", "jarsigner -sigalg SHA256withRSA app.jar me", "RSA", "signature"),
    ("a.sh", "curl --curves X25519 https://example.com", "X25519", "secrecy"), ("a.sh", "aws acm request-certificate --key-algorithm RSA_2048", "RSA_2048", "keys"), ("a.sh", "az keyvault key create --name k --kty RSA --size 2048", "RSA", "keys"), ("a.sh", "step certificate create a a.crt a.key --kty EC --curve P-256", "elliptic curve", "keys"),
    ("a.py", "from azure.keyvault.keys import KeyClient\nc.create_rsa_key('k', size=2048)", "RSA", "keys"), ("a.ts", "import { KeyClient } from '@azure/keyvault-keys'\nawait c.createEcKey('k')", "elliptic curve", "keys"),
    ("a.py", "from azure.keyvault.keys.crypto import EncryptionAlgorithm\nc.encrypt(EncryptionAlgorithm.rsa_oaep, m)", "RSA", "secrecy"), ("a.py", "from azure.keyvault.keys.crypto import SignatureAlgorithm\nc.sign(SignatureAlgorithm.es256, d)", "ECDSA", "signature"),
    ("a.py", "from google.auth import crypt\ns = crypt.RSASigner.from_string(k)", "RSA", "signature"), ("a.py", "from M2Crypto import RSA\nk = RSA.load_key('k.pem')", "RSA", "keys"), ("a.py", "import secp256k1\nk = secp256k1.PrivateKey()", "secp256k1", "signature")])
def test_cloud_key_services_and_more_commands(tmp_path, name, code, algorithm, job): assert found(put(tmp_path, name, code)) == [(algorithm, job)]


@pytest.mark.parametrize("name, code", [
    ("main.tf", '  key_type = "HASH"'), ("main.tf", '  key_type = "oct-HSM"'), ("t.yaml", "keyType: string"), ("t.yaml", "KeyAlgorithm: ML_DSA_65"), ("a.sh", "openssl cms -encrypt -secretkey $K -secretkeyid 01 -in a"), ("a.sh", "openssl enc -aes-256-cbc -in a"),
    ("a.sh", "vault write -f transit/keys/app type=aes256-gcm96"), ("a.sh", "vault write -f transit/keys/app type=ml-dsa"), ("a.sh", "curl --curves X25519MLKEM768 https://example.com"), ("a.py", "c.create_rsa_key('k')"), ("a.py", "crypt.RSASigner = None"), ("a.sh", "tar --curves x")])
def test_settings_close_to_those_are_left_alone(tmp_path, name, code): assert [u for u in found(put(tmp_path, name, code)) if u[1] != "done"] == []


@pytest.mark.parametrize("name, code, has, needs", [
    ("a.ts", "if (!/^[0-9a-f]{128}$/i.test(signature)) throw new Error('bad')", 128, 6618), ("a.ts", "const SIGNATURE = /^0x[a-fA-F0-9]{130}$/", 130, 6618), ("a.py", "if not re.fullmatch(r'[0-9a-f]{128}', signature): raise ValueError", 128, 6618),
    ("a.go", 'var signatureRe = regexp.MustCompile(`^[A-Za-z0-9+/]{86}==$`)', 86, 4412), ("a.java", '@Pattern(regexp = "^[0-9a-fA-F]{128}$") String signature;', 128, 6618)])
def test_a_pattern_that_fixes_the_signature_length(tmp_path, name, code, has, needs): assert [(b.what, b.has, b.needs) for b in put(tmp_path, name, code)["breaks"]] == [("code expects the old signature length", has, needs)]


@pytest.mark.parametrize("name, code", [
    ("a.ts", "if (!/^[0-9a-f]{64}$/.test(signature)) throw 1"), ("a.ts", "const id = /^[0-9a-f]{128}$/"), ("a.ts", "// signature\nconst commit = /^[0-9a-f]{128}$/"), ("a.ts", "const signature = crypto.createHmac('sha512', k).digest('hex');\nif (!/^[0-9a-f]{128}$/.test(signature)) throw 1"),
    ("a.ts", "const webhookSignature = /^[0-9a-f]{128}$/"), ("a.ts", "const signature = /^[0-9a-f]{128,}$/"), ("nginx.conf", "proxy_buffer_size 16k;"), ("nginx.conf", "proxy_buffers 4 4k;"), ("uwsgi.ini", "[uwsgi]\nbuffer-size = 32768"), ("my.cnf", "[mysqld]\nsort-buffer-size = 4096")])
def test_patterns_and_buffers_that_still_fit(tmp_path, name, code): assert put(tmp_path, name, code)["breaks"] == []


@pytest.mark.parametrize("name, code, what", [
    ("nginx.conf", "proxy_buffer_size 4k;", "response header buffer is smaller than one signed token"), ("nginx.conf", "  fastcgi_buffer_size 4096;", "response header buffer is smaller than one signed token"),
    ("uwsgi.ini", "[uwsgi]\nbuffer-size = 4096", "request header limit is smaller than one signed token")])
def test_header_buffers_in_nginx_and_uwsgi(tmp_path, name, code, what): assert [(b.what, b.has) for b in put(tmp_path, name, code)["breaks"]] == [(what, 4096)]


@pytest.mark.parametrize("name, code", [
    ("a.sql", "CREATE TABLE a (signature_status varchar(20), signature_date varchar(20), signature_image_url varchar(255), signature_type char(10));"), ("a.sql", "CREATE TABLE a (signature_algorithm varchar(50), signature_version varchar(8), signature_method varchar(20));"),
    ("a.sql", "CREATE TABLE a (public_key_id varchar(64), public_key_fingerprint varchar(64), public_key_type varchar(10));"), ("a.py", "signature_id = Column(String(36))"), ("a.py", "public_key_id = models.CharField(max_length=36)"),
    ("a.py", "signature_name: str = Field(max_length=100)"), ("a.json", '{"signature_type": {"type": "string", "maxLength": 20}}')])
def test_a_column_that_describes_a_signature_is_not_one(tmp_path, name, code): assert put(tmp_path, name, code)["breaks"] == []


@pytest.mark.parametrize("name, code", [("a.sql", "CREATE TABLE a (signature_value varchar(128));"), ("a.sql", "CREATE TABLE a (signature_base64 varchar(128));"), ("a.sql", "CREATE TABLE a (public_key_pem varchar(512));"), ("a.sql", "CREATE TABLE a (signature_2 varchar(128));")])
def test_a_column_with_a_longer_name_still_counts(tmp_path, name, code): assert len(put(tmp_path, name, code)["breaks"]) == 1


@pytest.mark.parametrize("name, code, algorithm, job", [
    ("a.py", "from cryptography.hazmat.primitives.asymmetric import rsa as _rsa\nk = _rsa.generate_private_key(65537, 2048)", "RSA", "keys"),
    ("a.py", "from cryptography.hazmat.primitives.asymmetric import (\n    ec,\n    padding as pad,\n)\nc = k.encrypt(m, pad.OAEP(mgf=a))", "RSA", "secrecy"),
    ("a.py", "from Crypto.PublicKey import RSA as R\nk = R.generate(2048)", "RSA", "keys"),
    ("a.py", "from cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key as generate_rsa_private_key\nk = generate_rsa_private_key(65537, 2048)", "RSA", "keys"),      # the new name says more
    ("a.ts", "import { secp256k1 as secp } from '@noble/curves/secp256k1';\nsecp.sign(m, k)", "secp256k1", "signature"),
    ("a.ts", "import { x25519 as x } from '@noble/curves/ed25519.js';\nx.getSharedSecret(a, b)", "x25519", "secrecy"),
    ("a.ts", "import forge from 'node-forge';\nconst k = forge.pki.privateKeyFromPem(pem)", "RSA", "keys"),
    ("a.kt", "val g = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, \"AndroidKeyStore\")", "elliptic curve", "keys"),
    ("main.tf", 'resource "aws_key_pair" "k" {\n  public_key = "ssh-rsa AAAAB3NzaC/yc+EAAAAD/AQAB+AAABAQC7 me@laptop"\n}', "ssh-rsa public key", "signature"),
    ("cloud-init.yaml", "ssh_authorized_keys:\n  - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIB me@laptop", "ssh-ed25519 public key", "signature"),
    ("a.sh", "openssl dgst -sha256 -sign key.pem -out app.sig app.tar", "RSA or ECDSA", "signature"),
])
def test_renamed_imports_and_more_places_for_keys(tmp_path, name, code, algorithm, job): assert found(put(tmp_path, name, code)) == [(algorithm, job)]


@pytest.mark.parametrize("name, code", [("a.py", "import numpy as rsa_np\nfrom util import rsa as r\nr.generate_private_key()"), ("a.sh", "openssl dgst -sha256 -hmac key -sign-me f"), ("a.sh", "openssl dgst -sha256 app.tar"), ("a.ts", "import { secp256k1 as secp } from './mine';\nsecp.sign(m, k)")])
def test_names_close_to_signing_commands_are_left_alone(tmp_path, name, code): assert found(put(tmp_path, name, code)) == []


@pytest.mark.parametrize("name, code", [
    ("a.py", "SIGNATURE_SIZE = 64"), ("a.js", "const SIG_LEN = 64;"), ("a.ts", "export const signatureLength: number = 64;"), ("a.go", "const signatureSize = 64"), ("A.java", "private static final int SIGNATURE_LENGTH = 64;"), ("a.cs", "const int SignatureLength = 64;"), ("a.rs", "const SIGNATURE_LEN: usize = 64;")])
def test_a_signature_length_kept_in_a_constant(tmp_path, name, code): assert [(b.what, b.has, b.needs) for b in put(tmp_path, name, code)["breaks"]] == [("code expects the old signature length", 64, 3309)]


@pytest.mark.parametrize("name, code", [
    ("a.py", "import hmac\nSIGNATURE_LENGTH = 64"), ("a.js", "const WEBHOOK_SIGNATURE_LENGTH = 64"), ("a.go", "const designSize = 64"), ("a.py", "MLDSA65_SIGNATURE_SIZE = 3309"), ("a.py", "SIGNATURE_SIZE = 64 * 1024"), ("a.js", "const signalSize = 64"), ("a.js", "const maxSignatureSize = 64000")])
def test_other_constants_are_left_alone(tmp_path, name, code): assert put(tmp_path, name, code)["breaks"] == []


@pytest.mark.parametrize("option", ["--json", "--cbom"])
def test_a_report_it_cannot_write_is_a_clear_error(tmp_path, capsys, option):
    assert main([str(SHOP), option, str(tmp_path / "missing" / "out.json")]) == 2 and "can't write" in capsys.readouterr().err


def test_a_named_pipe_does_not_hang_the_scan(tmp_path):
    os = pytest.importorskip("os")
    if not hasattr(os, "mkfifo"): pytest.skip("no named pipes here")
    os.mkfifo(tmp_path / "pipe.py"); (tmp_path / "a.py").write_text("x = 1")
    import subprocess, sys
    assert "1 file read" in subprocess.run([sys.executable, "-m", "quantum_safe_scan", str(tmp_path)], cwd=SHOP.parent.parent, capture_output=True, text=True, timeout=20).stdout


@pytest.mark.parametrize("name, code, algorithm, job", [
    ("csr.json", '{"CN": "x", "key": {"algo": "ecdsa", "size": 256}}', "ECDSA", "keys"), ("ca.json", '{"key": {"algo": "rsa", "size": 2048}}', "RSA", "keys"),      # cfssl
    ("a.yml", "- name: key\n  community.crypto.openssl_privatekey:\n    path: a.pem\n    type: RSA\n    size: 4096\n", "RSA", "keys"), ("a.yml", "- openssh_keypair:\n    path: k\n    type: ed25519\n", "Ed25519", "keys"),      # Ansible
    ("a.py", "from coincurve import PrivateKey\nPrivateKey().sign(m)", "secp256k1", "signature"), ("a.py", "from coincurve import PublicKey\nPublicKey.from_secret(s)", "secp256k1", "signature"),
])
def test_key_settings_for_cfssl_and_ansible_and_coincurve(tmp_path, name, code, algorithm, job): assert found(put(tmp_path, name, code)) == [(algorithm, job)]


@pytest.mark.parametrize("name, code", [
    ("a.json", '{"compression": {"algo": "zstd"}, "note": "rsa"}'), ("a.yml", "- name: disk\n  mount:\n    type: RSA\n"), ("a.py", "from mylib import PrivateKey\nPrivateKey().sign(m)"), ("a.yml", "- openssl_privatekey_info:\n    path: a.pem\n- mount:\n    type: ext4\n")])
def test_settings_that_only_look_like_those(tmp_path, name, code): assert found(put(tmp_path, name, code)) == []


@pytest.mark.parametrize("name, code", [      # Ethereum signatures have one byte more, which says how to get the key back
    ("a.go", "if len(sig) != 65 {"), ("a.py", "if len(signature) != 65: raise"), ("a.ts", "if (signature.length !== 65) throw e"), ("a.rs", "if signature.len() != 65 {"), ("A.java", "if (signature.length != 65) {")])
def test_an_ethereum_signature_length_is_a_size_to_change(tmp_path, name, code): assert [(b.what, b.has) for b in put(tmp_path, name, code)["breaks"]] == [("code expects the old signature length", 65)]


@pytest.mark.parametrize("name, code, algorithm, job, line", [
    ("a.sh", "openssl genpkey \\\n  -algorithm RSA \\\n  -out k.pem", "RSA", "keys", 1), ("a.sh", "ssh-keygen \\\n  -b 4096 \\\n  -t rsa", "RSA", "keys", 1), ("Dockerfile", "RUN openssl genpkey \\\n    -algorithm EC \\\n    -out k.pem", "elliptic curve", "keys", 1),
    ("a.sh", "openssl req -x509 \\\n  -newkey rsa:2048 \\\n  -nodes", "RSA", "keys", 2), ("ci.yaml", "steps:\n  - run: |\n      openssl genpkey \\\n        -algorithm ed25519", "Ed25519", "keys", 3),
    ("a.sh", "openssl rsa -in k.pem -pubout", "RSA", "keys", 1), ("a.go", "k, err := x509.ParsePKCS1PrivateKey(b)", "RSA", "keys", 1), ("a.go", "k, err := x509.ParseECPrivateKey(b)", "elliptic curve", "keys", 1)])
def test_commands_over_several_lines_and_parsed_keys(tmp_path, name, code, algorithm, job, line): assert [(u.algorithm, u.job, u.line) for u in put(tmp_path, name, code)["uses"]] == [(algorithm, job, line)]


def test_two_commands_one_after_the_other_are_both_listed(tmp_path):
    assert [u.line for u in put(tmp_path, "a.sh", "openssl genpkey \\\n  -algorithm RSA\nopenssl genpkey \\\n  -algorithm RSA")["uses"]] == [1, 3]
    assert found(put(tmp_path, "a.sh", "openssl dgst -sha256 \\\n  -hmac key \\\n  -sign x f")) == []      # the whole command decides


@pytest.mark.parametrize("name, code, what, has", [
    ("a.kt", "if (signature.size != 64) throw X()", "code expects the old signature length", 64), ("a.kt", "val signature: ByteArray = ByteArray(64)", "signature buffer too small", 64), ("a.cs", "byte[] signature = new byte[64];", "signature buffer too small", 64),
    ("a.cs", 'Response.Cookies.Append("jwt", token);', "signed token in a cookie (browsers stop at 4,096 bytes)", 4096), ("A.java", 'Cookie c = new Cookie("jwt", token);', "signed token in a cookie (browsers stop at 4,096 bytes)", 4096),
    ("a.sql", "CREATE TABLE a (signature RAW(64));", "signature column too small", 64), ("a.json", '{"signature": {"type": "string", "description": "the {hex} value", "maxLength": 128}}', "signature over the limit an input check allows", 128),
    ("a.py", "import hmac\nfrom ecdsa import NIST256p\nSIGNATURE_LENGTH = 64", "code expects the old signature length", 64)])
def test_more_places_too_small_for_a_new_signature(tmp_path, name, code, what, has): assert [(b.what, b.has) for b in put(tmp_path, name, code)["breaks"]] == [(what, has)]


@pytest.mark.parametrize("name, code", [
    ("a.kt", "if (signatures.size() > 64) throw X()"), ("a.cs", 'Response.Cookies.Append("theme", "dark");')])
def test_counts_and_other_cookies_are_left_alone(tmp_path, name, code): assert put(tmp_path, name, code)["breaks"] == []


@pytest.mark.parametrize("name, code, algorithm, job", [
    ("A.java", 'static final String ALG = "RSA/ECB/OAEPWithSHA-256AndMGF1Padding";\nCipher c = Cipher.getInstance(ALG);', "RSA", "secrecy"),
    ("a.cs", "using var key = cert.GetRSAPrivateKey();", "RSA", "keys"), ("a.cs", "var key = cert.GetECDsaPublicKey();", "ECDSA", "signature"),
    ("a.go", "priv := ed25519.NewKeyFromSeed(seed)", "Ed25519", "signature"), ("a.go", "err := ed25519.VerifyWithOptions(pub, m, sig, o)", "Ed25519", "signature"),
    ("a.rs", "use k256::schnorr::SigningKey;\nlet k = SigningKey::random(&mut rng);", "secp256k1", "signature"),
    ("a.js", "import * as secp from '@noble/secp256k1';\nconst s = await secp.signAsync(m, k);", "secp256k1", "signature"),
    ("a.js", "import * as secp from '@noble/secp256k1';\nconst s = secp.getSharedSecret(a, b);", "secp256k1", "secrecy"),
    ("a.py", "import paramiko\nkey = paramiko.RSAKey(filename='x')", "RSA", "keys"), ("a.py", "from paramiko import Ed25519Key\nkey = Ed25519Key(filename='x')", "Ed25519", "keys"),
    ("a.sh", "ssh-keygen -b 4096 -f key -N ''", "SSH key", "keys"), ("a.sh", "ssh-keygen -A", "SSH key", "keys"),      # the type is whatever that version of ssh-keygen makes
])
def test_keys_named_in_a_constant_or_read_from_a_file(tmp_path, name, code, algorithm, job): assert found(put(tmp_path, name, code)) == [(algorithm, job)]


@pytest.mark.parametrize("name, code", [
    ("a.sh", "ssh-keygen -R example.com"), ("a.sh", "ssh-keygen -y -f key > key.pub"), ("a.sh", "ssh-keygen -lf key.pub"), ("a.sh", "ssh-keygen -F host -f known_hosts"), ("a.sh", "ssh-keygen -p -f key -N ''"),
    ("a.py", "import paramiko\nclass RSAKey(PKey): pass"), ("a.js", "const secp = mine;\nsecp.sign(m)"), ("A.java", 'String s = "AES/ECB/PKCS5Padding";'),
])
def test_other_key_commands_and_names_are_left_alone(tmp_path, name, code): assert found(put(tmp_path, name, code)) == []


@pytest.mark.parametrize("name, code, what, has, line", [
    ("a.py", "response.set_cookie(\n    key='access_token',\n    value=token,\n)", "signed token in a cookie (browsers stop at 4,096 bytes)", 4096, 1), ("a.ts", "res.cookie(\n  'jwt',\n  token,\n);", "signed token in a cookie (browsers stop at 4,096 bytes)", 4096, 1),
    ("a.py", "migrations.AddField(\n    model_name='doc',\n    name='signature',\n    field=models.CharField(max_length=128),\n)", "signature column too small", 128, 1),
    ("a.py", "fields=[\n    ('id', models.AutoField()),\n    ('signature', models.CharField(max_length=128)),\n]", "signature column too small", 128, 3),
    ("a.js", "const r = signature.slice(0, 64), s = signature.slice(64, 128)", "code splits an old signature into two halves", 64, 1), ("a.ts", "const s = '0x' + signature.slice(66, 130)", "code splits an old signature into two halves", 64, 1),
    ("a.py", "s = int(signature[64:128], 16)", "code splits an old signature into two halves", 64, 1), ("A.java", "byte[] s = Arrays.copyOfRange(signature, 32, 64);", "code splits an old signature into two halves", 64, 1),
])
def test_cookies_migrations_and_split_signatures(tmp_path, name, code, what, has, line): assert [(b.what, b.has, b.line) for b in put(tmp_path, name, code)["breaks"]] == [(what, has, line)]


@pytest.mark.parametrize("name, code", [
    ("a.py", "response.set_cookie(\n    key='theme',\n    value=dark,\n)\ntoken = access_token"), ("a.py", "fields=[('signature', models.TextField()), ('name', models.CharField(max_length=128))]"),
    ("a.py", "migrations.AddField(model_name='signature', name='title', field=models.CharField(max_length=128))"), ("a.js", "log(signature.slice(0, 64))"), ("a.js", "const s = text.slice(64, 128)"),
])
def test_other_cookies_fields_and_slices_are_left_alone(tmp_path, name, code): assert put(tmp_path, name, code)["breaks"] == []


@pytest.mark.parametrize("name, code, algorithm, job", [
    ("a.go", 'import (\n\tgorsa "crypto/rsa"\n)\nk, err := gorsa.GenerateKey(rand.Reader, 2048)', "RSA", "keys"), ("a.go", 'import stded25519 "crypto/ed25519"\ns := stded25519.Sign(k, m)', "Ed25519", "signature"),
    ("a.go", 'import jwtlib "github.com/golang-jwt/jwt/v5"\nt := jwtlib.NewWithClaims(jwtlib.SigningMethodES256, c)', "ES256 token", "signature"), ("a.go", 'import x "golang.org/x/crypto/curve25519"\nx.X25519(a, b)', "ECDH", "secrecy"),
    ("a.go", 'import "golang.org/x/crypto/nacl/sign"\npub, priv, err := sign.GenerateKey(rand.Reader)', "Ed25519", "signature"),
    ("a.go", 'import "github.com/ethereum/go-ethereum/crypto"\nk, err := crypto.GenerateKey()', "secp256k1", "signature"), ("a.go", 'import "github.com/ethereum/go-ethereum/crypto"\npub, err := crypto.SigToPub(h, sig)', "secp256k1", "signature"),
    ("a.py", "import rsa  # pure Python\nrsa.encrypt(m, pub)", "RSA", "secrecy"), ("a.py", "import os, rsa\nrsa.encrypt(m, pub)", "RSA", "secrecy"), ("a.py", "import rsa as r\nr.sign(m, k, 'SHA-256')", "RSA", "signature"),
    ("a.py", "from rsa import newkeys\npub, priv = newkeys(2048)", "RSA", "keys"), ("a.py", "from rsa import PublicKey, encrypt\nc = encrypt(m, pub)", "RSA", "secrecy"),
    ("A.java", "import org.bouncycastle.crypto.engines.RSAEngine;\nvar e = new RSAEngine();", "RSA", "keys"), ("A.java", "import org.bouncycastle.crypto.generators.*;\nvar g = new ECKeyPairGenerator();", "elliptic curve", "keys"),
    ("A.java", "import org.bouncycastle.crypto.agreement.*;\nvar a = new X25519Agreement();", "ECDH", "secrecy"), ("A.java", "import org.bouncycastle.crypto.agreement.*;\nvar a = new ECDHBasicAgreement();", "ECDH", "secrecy"),
    ("A.java", "import org.bouncycastle.crypto.encodings.*;\nvar e = new OAEPEncoding(engine);", "RSA", "secrecy"), ("A.java", "import org.bouncycastle.openpgp.*;\nvar g = new Ed25519KeyPairGenerator();", "Ed25519", "signature"),
    ("a.rs", "use secp256k1::Secp256k1;\nlet s = Secp256k1::new();", "secp256k1", "signature"), ("a.ts", "import { Keypair } from '@solana/web3.js';\nconst k = Keypair.generate();", "Ed25519", "signature"),
    ("a.ts", "import { secp256k1 } from '@noble/curves/secp256k1.js';\nconst k = secp256k1.keygen();", "secp256k1", "keys"),
    ("a.py", "from cryptography.hazmat.primitives.asymmetric import mlkem\nk = mlkem.MLKEM768PrivateKey.generate()", "MLKEM768", "done"), ("a.py", "k = mldsa.MLDSA65PublicKey.from_public_bytes(b)", "MLDSA65", "done"),
])
def test_renamed_imports_and_lower_level_libraries(tmp_path, name, code, algorithm, job): assert found(put(tmp_path, name, code)) == [(algorithm, job)]


@pytest.mark.parametrize("name, code", [
    ("a.go", 'import crand "crypto/rand"\ncrand.Read(b)'), ("a.go", 'import "example.com/crypto"\nk := crypto.GenerateKey()'), ("a.go", 'import rsa "example.com/reports/rsa"\nrsa.Print()'), ("a.go", 'import "example.com/sign"\nsign.GenerateKey()'),
    ("a.py", "from tools import encrypt\nencrypt(m, k)"), ("a.py", "import rsa_reports\nrsa.encrypt(m)"), ("A.java", "var e = new RSAEngine();"), ("a.ts", "import { Keypair } from './mine';\nKeypair.generate();"),
    ("a.py", "from rsa import PublicKey\ndef encrypt(m): pass\nx.encrypt(m)"),
])
def test_the_same_names_from_elsewhere_are_left_alone(tmp_path, name, code): assert found(put(tmp_path, name, code)) == []


@pytest.mark.parametrize("name, code, has", [
    ("a.py", "signature = f.read(64)", 64), ("a.py", "self.sig = await reader.readexactly(64)", 64), ("a.rs", "pub type Signature = [u8; 64];", 64),
    ("a.sql", "CREATE TABLE t (sig BYTEA CHECK (octet_length(sig) BETWEEN 64 AND 72));", 72), ("a.py", "class M(BaseModel):\n    signature: conbytes(min_length=64, max_length=64)", 64),
])
def test_more_places_that_expect_the_old_size(tmp_path, name, code, has): assert [b.has for b in put(tmp_path, name, code)["breaks"]] == [has]


@pytest.mark.parametrize("name, code", [
    ("a.py", "design = f.read(64)"), ("a.py", "signature = f.read()"), ("a.py", "signature = f.read(6400)"), ("a.py", "sig = hmac_file.read(64)"), ("a.rs", "type Signal = [u8; 64];"), ("a.sql", "CHECK (octet_length(sig) BETWEEN 64 AND 5000)"),
])
def test_reads_and_ranges_that_fit_are_left_alone(tmp_path, name, code): assert put(tmp_path, name, code)["breaks"] == []


@pytest.mark.parametrize("name, code, algorithm, job", [
    ("a.ts", "import { privateKeyToAccount } from 'viem/accounts';\nconst a = privateKeyToAccount(k);", "secp256k1", "signature"), ("a.ts", "import { generatePrivateKey } from \"viem/accounts\";\nconst k = generatePrivateKey();", "secp256k1", "signature"),
    ("a.py", "from eth_keys import keys\npk = keys.PrivateKey(b)", "secp256k1", "signature"), ("a.py", "import gnupg\nd = g.gen_key_input(key_type='RSA', key_length=2048)", "RSA", "keys"), ("a.py", "import pgpy\nk = pgpy.PGPKey.new(alg, 4096)", "OpenPGP", "keys"),
    ("a.go", 'import "github.com/golang-jwt/jwt/v5"\nk, err := jwt.ParseRSAPrivateKeyFromPEM(b)', "RSA", "keys"), ("a.go", 'import "github.com/golang-jwt/jwt/v5"\nk, err := jwt.ParseECPublicKeyFromPEM(b)', "elliptic curve", "keys"),
    ("a.go", 'import "golang.org/x/crypto/ssh"\ns, err := ssh.ParsePrivateKey(b)', "SSH key", "keys"),
    ("a.rs", "use rcgen::generate_simple_self_signed;\nlet c = generate_simple_self_signed(names);", "elliptic curve", "keys"), ("a.rs", "use crypto_box::SecretKey;\nlet k = SecretKey::generate(&mut OsRng);", "X25519", "secrecy"),
    ("a.rs", 'let b = Builder::new("Noise_XX_25519_ChaChaPoly_BLAKE2s".parse()?);', "X25519", "secrecy"), ("a.py", "n = NoiseConnection.from_name(b'Noise_NN_448_AESGCM_SHA512')", "X448", "secrecy"),
    ("A.java", "import org.jose4j.jwk.*;\nvar k = RsaJwkGenerator.generateJwk(2048);", "RSA", "keys"), ("A.java", "import org.jose4j.jws.*;\njws.setAlgorithmHeaderValue(AlgorithmIdentifiers.RSA_USING_SHA256);", "RSA", "signature"),
    ("A.java", "import org.jose4j.jws.*;\njws.setAlgorithmHeaderValue(AlgorithmIdentifiers.ECDSA_USING_P256_CURVE_AND_SHA256);", "ECDSA", "signature"),
    ("A.java", "import com.nimbusds.jose.jwk.RSAKey;\nvar k = new RSAKey.Builder(pub).privateKey(priv).build();", "RSA", "keys"),
])
def test_wallets_noise_and_more_token_libraries(tmp_path, name, code, algorithm, job): assert found(put(tmp_path, name, code)) == [(algorithm, job)]


@pytest.mark.parametrize("name, code", [
    ("a.ts", "import { privateKeyToAccount } from './mine';\nprivateKeyToAccount(k);"), ("a.ts", "import { privateKeyToAccount } from 'viem/accounts';"), ("a.py", "import gnupg\nd = g.gen_key_input(name_real='RSA fan')"),
    ("a.py", "keys.PrivateKey(b)"), ("a.go", 'import "example.com/ssh"\ns := ssh.ParsePrivateKey(b)'), ("a.rs", "let k = SecretKey::generate(&mut OsRng);"), ("a.rs", "let c = generate_simple_self_signed(names);"), ("a.rs", "// rcgen\nuse rcgen::x;\npub fn generate_simple_self_signed(names: T) {}"),
    ("a.py", "x = 'Noise_level_25519_high'"), ("A.java", "var k = new RSAKey.Builder(pub).build();"), ("A.java", "var k = AlgorithmIdentifiers.HMAC_SHA256; // org.jose4j"),
])
def test_the_same_words_without_the_library_are_left_alone(tmp_path, name, code): assert found(put(tmp_path, name, code)) == []


@pytest.mark.parametrize("name, code", [
    ("a.ts", "if (methodSignature.length > 64) {}"), ("a.py", "if len(function_signature) > 128: cut()"), ("A.java", "if (methodSignature.length() > 256) {}"), ("a.go", "if len(eventSignature) == 64 {}"),
])
def test_the_signature_of_a_function_is_not_a_digital_signature(tmp_path, name, code): assert put(tmp_path, name, code)["breaks"] == []


@pytest.mark.parametrize("name, code, algorithm, job", [
    ("a.rs", "let sk = p256::SecretKey::from_slice(b)?;", "elliptic curve", "keys"), ("a.rs", "let pk = k256::PublicKey::from_sec1_bytes(b)?;", "elliptic curve", "keys"), ("a.rs", "let sk = p384::SecretKey::generate_from_rng(rng);", "elliptic curve", "keys"),
    ("a.rs", "use p521::{EncodedPoint, SecretKey};\nlet sk = SecretKey::from_bytes(b)?;", "elliptic curve", "keys"), ("a.rs", "use p256::{\n    ecdh::EphemeralSecret,\n    PublicKey,\n};\nlet pk = PublicKey::from_sec1_bytes(b)?;", "elliptic curve", "keys"),
    ("a.rs", "let sk = elliptic_curve::SecretKey::<p256::NistP256>::from_bytes(b)?;", "elliptic curve", "keys"), ("a.rs", "use p256::ecdh::EphemeralSecret;\nlet s = EphemeralSecret::generate_from_rng(&mut rng);", "ECDH", "secrecy"),
    ("a.rs", "use elliptic_curve::ecdh::EphemeralSecret;\nlet s = EphemeralSecret::<C>::generate_from_rng(&mut rng);", "ECDH", "secrecy"),
    ("a.rs", "let sk = bp256::r1::SecretKey::from_slice(b)?;", "elliptic curve", "keys"), ("a.rs", "use x25519_dalek::StaticSecret;\nlet s = StaticSecret::new();", "X25519", "secrecy"),
    ("a.rs", "let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(b)?;", "ECDSA", "signature"), ("a.rs", "let sk = ecdsa::SigningKey::<NistP256>::generate();", "ECDSA", "signature"), ("a.rs", "use k256::ecdsa::VerifyingKey;\nlet vk = VerifyingKey::from_sec1_bytes(b)?;", "ECDSA", "signature"),
    ("a.rs", "use ed25519_dalek::{Verifier, VerifyingKey};\nlet vk = VerifyingKey::from_bytes(b)?;", "Ed25519", "signature"), ("a.rs", "let sig = ed25519_dalek::SigningKey::try_from(self)?.sign(m);", "Ed25519", "signature"),
    ("a.rs", "let s = rsa::pkcs1v15::SigningKey::<Sha256>::new(key);", "RSA", "signature"), ("a.rs", "use rsa::pss;\nlet v = pss::VerifyingKey::<Sha256>::new(key);", "RSA", "signature"), ("a.rs", "use rsa::RsaPublicKey;\nlet k = RsaPublicKey::try_from(spki)?;", "RSA", "keys"),
    ("a.rs", "use openssl::sign::Signer;\nlet s = Signer::new(MessageDigest::sha256(), &key)?;", "RSA, ECDSA or Ed25519", "signature"), ("a.rs", "let v = openssl::sign::Verifier::new_without_digest(&key)?;", "RSA, ECDSA or Ed25519", "signature"),
    ("a.ts", "import { secp256k1 } from '@noble/curves/secp256k1';\nconst p = secp256k1.getPublicKey(k);", "secp256k1", "keys"),
])
def test_rust_keys_written_with_their_full_path(tmp_path, name, code, algorithm, job): assert found(put(tmp_path, name, code)) == [(algorithm, job)]


@pytest.mark.parametrize("name, code", [
    ("a.rs", "let pk = PublicKey::from_bytes(b)?;"), ("a.rs", "let pk = kyber1024::PublicKey::from_bytes(b)?;"), ("a.rs", "use slh_dsa::SigningKey;\nlet k = SigningKey::<Shake128s>::new(&mut rng);"), ("a.rs", "use p256::ecdsa::{Signature, VerifyingKey};"),
    ("a.rs", "use openssl::sign::Signer;\nlet k = PKey::hmac(b)?;\nlet s = Signer::new(MessageDigest::sha256(), &k)?;"), ("a.rs", "let s = Signer::new(name);"), ("a.rs", "use mldsa::VerifyingKey;\nlet v = VerifyingKey::from_bytes(b)?;"),
    ("a.ts", "const p = wallet.getPublicKey(k);"), ("a.rs", "fn key() -> p256::SecretKey { self.key }"),
])
def test_other_rust_keys_are_left_alone(tmp_path, name, code): assert found(put(tmp_path, name, code)) == []


@pytest.mark.parametrize("name, code, algorithm, job", [
    ("A.cs", 'using Org.BouncyCastle.Security;\nvar s = SignerUtilities.GetSigner("SHA256withECDSA");', "SHA256withECDSA", "signature"), ("A.cs", 'using Org.BouncyCastle.Security;\nvar g = GeneratorUtilities.GetKeyPairGenerator("ECDSA");', "ECDSA", "keys"),
    ("A.cs", "using Org.BouncyCastle.Crypto.Engines;\nvar e = new RsaEngine();", "RSA", "keys"), ("A.cs", 'using Org.BouncyCastle.Security;\nvar a = AgreementUtilities.GetBasicAgreement("ECDH");', "ECDH", "secrecy"),
    ("A.cs", "using Jose;\nvar t = JWT.Encode(p, key, JwsAlgorithm.ES256);", "ES256 token", "signature"), ("A.cs", "using Jose;\nvar t = JWT.Encode(p, key, JweAlgorithm.RSA_OAEP_256, JweEncryption.A256GCM);", "RSA_OAEP_256", "secrecy"),
    ("A.cs", "var k = CngKey.Create(CngAlgorithm.ECDsaP256);", "ECDSA", "signature"), ("A.cs", "var k = CngKey.Create(CngAlgorithm.ECDiffieHellmanP256);", "ECDH", "secrecy"),
    ("A.cs", "using NSec.Cryptography;\nvar a = SignatureAlgorithm.Ed25519;", "Ed25519", "signature"), ("A.cs", "using NSec.Cryptography;\nvar a = KeyAgreementAlgorithm.X25519;", "X25519", "secrecy"),
    ("A.cs", "using Nethereum.Signer;\nvar k = new EthECKey(priv);", "secp256k1", "signature"), ("A.cs", "using Azure.Security.KeyVault.Keys;\nvar k = await client.CreateRsaKeyAsync(o);", "RSA", "keys"),
    ("A.java", "import org.web3j.crypto.*;\nvar k = Keys.createEcKeyPair();", "secp256k1", "signature"), ("A.java", "import org.web3j.crypto.Credentials;\nvar c = Credentials.create(pk);", "secp256k1", "signature"),
    ("A.java", 'import com.google.crypto.tink.*;\nvar h = KeysetHandle.generateNew(KeyTemplates.get("ECDSA_P256"));', "ECDSA_P256", "signature"), ("A.java", 'import com.google.crypto.tink.*;\nvar t = KeyTemplates.get("ED25519");', "Ed25519", "signature"),
    ("A.java", 'import com.google.crypto.tink.*;\nvar t = KeyTemplates.get("ECIES_P256_HKDF_HMAC_SHA256_AES128_GCM");', "ECIES_P256_HKDF_HMAC_SHA256_AES128_GCM", "secrecy"),
    ("A.java", "import com.jcraft.jsch.*;\nvar k = KeyPair.genKeyPair(jsch, KeyPair.RSA);", "RSA", "keys"),
])
def test_csharp_and_java_libraries(tmp_path, name, code, algorithm, job): assert found(put(tmp_path, name, code)) == [(algorithm, job)]


@pytest.mark.parametrize("name, code", [
    ("A.cs", "var e = new RsaEngine();"), ("A.cs", "using Jose;\nvar t = JWT.Encode(p, key, JwsAlgorithm.HS256);"), ("A.cs", "using Jose;\nvar t = JweAlgorithm.A256KW;"), ("A.cs", "var a = CngAlgorithm.Sha256;"), ("A.cs", "var a = SignatureAlgorithm.Ed25519Like;"),
    ("A.cs", 'using Org.BouncyCastle.Security;\nvar g = GeneratorUtilities.GetKeyGenerator("AES");'), ("A.cs", "using Org.BouncyCastle.Security;\nvar s = MacUtilities.GetMac(\"HMACSHA256\");"), ("A.java", "var c = Credentials.create(user, pass);"),
    ("A.java", 'import com.google.crypto.tink.*;\nvar t = KeyTemplates.get("AES256_GCM");'), ("A.java", "import org.web3j.crypto.Hash;\nvar h = Hash.sha3(b);"), ("A.java", "var k = KeyPair.genKeyPair(x);"),
])
def test_the_rest_of_those_libraries_is_left_alone(tmp_path, name, code): assert found(put(tmp_path, name, code)) == []


ANY_KEY = ("key, type not in the code", "keys")


@pytest.mark.parametrize("name, code, expected", [
    ("a.py", "from cryptography.hazmat.primitives import serialization\nk = serialization.load_pem_private_key(d, password=None)\ns = k.sign(m)", ANY_KEY),
    ("a.py", "from cryptography.hazmat.primitives.serialization import load_ssh_public_key\nk = load_ssh_public_key(d)", ANY_KEY),
    ("a.py", "from cryptography.hazmat.primitives.serialization import load_der_private_key\nk = load_der_private_key(\n    d, None)", ANY_KEY),
    ("a.js", "const crypto = require('crypto');\nconst k = crypto.createPrivateKey(pem);", ANY_KEY),
    ("a.ts", "import { createPublicKey } from 'node:crypto';\nconst k = createPublicKey({ key: pem, format: 'pem' });", ANY_KEY),
    ("a.ts", "import { importPKCS8 } from 'jose';\nconst k = await importPKCS8(pem, alg);", ANY_KEY),
    ("a.ts", "import * as jose from 'jose';\nconst k = await jose.importSPKI(pem, alg);", ANY_KEY),
    ("a.go", "import \"crypto/x509\"\nk, err := x509.ParsePKCS8PrivateKey(b)", ANY_KEY),
    ("a.go", "import \"crypto/x509\"\nk, err := x509.ParsePKIXPublicKey(b)", ANY_KEY),
    ("a.rs", "use openssl::pkey::PKey;\nlet k = PKey::private_key_from_pem(b)?;", ANY_KEY),
    ("a.rs", "use openssl::pkey::PKey;\nlet k = PKey::public_key_from_der(b)?;", ANY_KEY),
    ("a.sh", "minisign -G -p a.pub -s a.key", ("Ed25519", "signature")),
    ("a.sh", "opendkim-genkey -b 2048 -d example.com -s mail", ("RSA", "signature")),
    ("a.yaml", "dkim:\n  keyType: rsa-sha256", ("RSA", "signature")),
    ("a.yaml", "dkim:\n  algorithm: \"ed25519-sha256\"", ("Ed25519", "signature")),
])
def test_keys_read_from_a_file_and_email_signing(tmp_path, name, code, expected): assert expected in found(put(tmp_path, name, code))


@pytest.mark.parametrize("name, code", [
    ("a.py", "def load_pem_private_key(data, password): pass"), ("a.py", "from cryptography.hazmat.primitives.serialization import load_pem_private_key"),
    ("a.py", "from keys import load_pem_private_key\nk = load_pem_private_key(d)"), ("a.py", "from cryptography.hazmat.primitives import serialization\np = serialization.load_pem_parameters(d)"),
    ("a.js", "const k = wallet.createPublicKey(name);"), ("a.js", "const crypto = require('crypto');\nconst k = crypto.createSecretKey(b);"), ("a.js", "const k = await importPKCS8(pem, alg);"),
    ("a.go", "c, err := x509.ParseCertificate(b)"), ("a.rs", "let k = PKey::hmac(b)?;"), ("a.sh", "minisign -Vm file -P key"), ("a.sh", "echo run opendkim-genkey first"),
    ("a.yaml", "image: app@sha256-rsa"), ("a.yaml", "webhook: hmac-sha256"),
])
def test_names_close_to_key_loading_are_left_alone(tmp_path, name, code): assert found(put(tmp_path, name, code)) == []


def test_a_key_whose_type_is_named_on_the_same_line_is_listed_once(tmp_path):
    assert found(put(tmp_path, "a.ts", "import { importPKCS8 } from 'jose';\nconst k = await importPKCS8(pem, 'RS256');")) == [("RS256 token", "signature")]


@pytest.mark.parametrize("name, code, algorithm", [
    ("a.py", "from ecdsa import NIST256p, SigningKey as SK\nk = SK.generate(curve=NIST256p)", "ECDSA"),
    ("a.py", "from nacl.signing import SigningKey as Ed\nk = Ed.generate()", "Ed25519"),
    ("a.js", 'const { generateKeyPairSync: make } = require("crypto");\nmake("rsa", { modulusLength: 2048 });', "rsa"),
    ("a.ts", 'import { generateKeyPairSync as make } from "node:crypto";\nmake("ec", { namedCurve: "P-256" });', "ec"),
    ("a.rs", "use ed25519_dalek::SigningKey as Ed;\nlet k = Ed::generate(&mut rng);", "Ed25519"),
    ("a.rs", "use p256::{ecdsa::{SigningKey as P256Key, Signature}, pkcs8};\nlet k = P256Key::random(&mut rng);", "ECDSA"),
    ("a.rs", "use rsa::{pkcs1, RsaPrivateKey as Key};\nlet k = Key::new(&mut rng, 2048);", "RSA"),
    ("a.py", "from joserfc.jwk import RSAKey\nk = RSAKey.generate_key(2048)", "RSA"), ("a.py", "from authlib.jose import ECKey\nk = ECKey.import_key(data)", "elliptic curve"),
    ("a.py", "from joserfc.jwk import OKPKey\nk = OKPKey.generate_key('X25519')", "X25519"),
])
def test_keys_made_under_another_name(tmp_path, name, code, algorithm): assert [a for a, _ in found(put(tmp_path, name, code))] == [algorithm]


@pytest.mark.parametrize("name, code", [
    ("a.js", 'import { readFile as make } from "node:fs";\nmake("rsa", cb);'), ("a.rs", "use std::collections::HashMap as SigningKey2;\nlet k = SigningKey2::new();"),
    ("a.rs", "use ring::digest as d;\nlet h = d::digest(&d::SHA256, b);"), ("a.py", "from mylib import RSAKey\nk = RSAKey.generate_key(2048)"),
])
def test_other_renamed_names_are_left_alone(tmp_path, name, code): assert found(put(tmp_path, name, code)) == []


@pytest.mark.parametrize("name, code, has", [
    ("a.py", "if len(public_key) != 32: raise ValueError", 32), ("a.py", "if len(self.pubkey) not in (33, 65): raise ValueError", 33), ("a.py", "if 32 != len(peer.public_key_bytes): raise ValueError", 32),
    ("a.js", "if (publicKey.length !== 65) throw new Error('bad');", 65), ("a.go", "if len(pubKey) != 32 { return err }", 32), ("a.rs", "if public_key.len() != 32 { return Err(e); }", 32),
    ("A.java", "if (publicKey.length != 32) throw e;", 32), ("a.cs", "if (publicKey.Length != 32) throw e;", 32),
])
def test_code_that_expects_an_old_public_key(tmp_path, name, code, has):
    assert [(b.what, b.has, b.needs) for b in put(tmp_path, name, code)["breaks"]] == [("code expects the old public key length", has, 1952)]


@pytest.mark.parametrize("name, code", [
    ("a.py", "if len(public_keys) == 32: stop()"), ("a.py", "if len(public_key_id) == 64: stop()"), ("a.py", "if len(public_key_hash) == 32: stop()"),
    ("a.py", "if len(public_key) > 0: go()"), ("a.js", "if (publicKeys.length === 32) stop();"), ("a.js", "if (publicKeyUrl.length > 132) stop();"),
])
def test_other_lengths_near_a_public_key(tmp_path, name, code): assert put(tmp_path, name, code)["breaks"] == []


@pytest.mark.parametrize("name, code, has", [
    ("a.sql", "CREATE TABLE a (jwt TINYTEXT);", 255), ("a.sql", "CREATE TABLE a (`signature` TINYBLOB NOT NULL);", 255),
    ("a.ts", "class A {\n  @IsString()\n  @MaxLength(128)\n  signature: string;\n}", 128), ("a.ts", "class A {\n  @Length(64, 130)\n  publicKey: string;\n}", 130),
])
def test_more_limits_that_are_too_small(tmp_path, name, code, has): assert [b.has for b in put(tmp_path, name, code)["breaks"]] == [has]


@pytest.mark.parametrize("name, code", [
    ("a.sql", "CREATE TABLE a (signature MEDIUMTEXT, signature_note TINYTEXT, webhook_signature TINYTEXT);"), ("a.ts", "class A {\n  @Length(64)\n  signature: string;\n}"), ("a.ts", "class A {\n  @MaxLength(8000)\n  signature: string;\n}"),
])
def test_limits_that_are_fine(tmp_path, name, code): assert put(tmp_path, name, code)["breaks"] == []


@pytest.mark.parametrize("name, code, algorithms", [
    ("application.yml", "jwt:\n  algorithm: ${JWT_ALG:RS256}", ["RS256 token"]), ("compose.yml", "services:\n  web:\n    environment:\n      JWT_ALGORITHM: ${JWT_ALG:-ES256}", ["ES256 token"]), ("A.java", '@Value("${jwt.algorithm:RS256}") String alg;', ["RS256 token"]),
    ("a.yaml", "keyAlgorithm: ECDSA", ["ECDSA"]), ("a.yaml", "private_key_type: rsa", ["RSA"]), ("a.toml", 'key_type = "ecdsa"', ["ECDSA"]), ("a.yaml", "keyType: ed25519  # for the gateway", ["Ed25519"]), ("a.yaml", "keyType: RSA4096", ["RSA"]),
    ("a.yaml", "signatureAlgorithm: SHA256WithRSA", ["RSA"]), ("a.yaml", "signature_algorithm: ecdsa-with-SHA256", ["ECDSA"]), ("a.tf", 'resource "tls_private_key" "b" { algorithm = "ECDSA" }', ["ECDSA"]),
    ("a.go", 'import "github.com/libp2p/go-libp2p/core/crypto"\nk, _, _ := crypto.GenerateKeyPair(crypto.Ed25519, -1)', ["Ed25519"]), ("a.ts", "generateRegistrationOptions({ supportedAlgorithmIDs: [-7, -257] });", ["ES256 passkey", "RS256 passkey"]),
])
def test_settings_that_name_an_algorithm(tmp_path, name, code, algorithms): assert [a for a, _ in found(put(tmp_path, name, code))] == algorithms


@pytest.mark.parametrize("name, code", [
    ("a.yaml", "keyAlgorithm: AES"), ("a.yaml", "key_type: string"), ("a.yaml", "jwt:\n  algorithm: ${JWT_ALG:HS256}"), ("a.yaml", "signatureAlgorithm: HMAC-SHA256"), ("a.yaml", "# keyAlgorithm: ECDSA"), ("a.yaml", "monkey_type: rsa_team"),
    ("a.go", 'import "example.com/crypto"\nk := crypto.GenerateKeyPair(crypto.Ed25519, -1)'), ("a.ts", "verify({ supportedAlgorithmIDs: [-70] });"),
])
def test_settings_that_name_something_else(tmp_path, name, code): assert found(put(tmp_path, name, code)) == []


@pytest.mark.parametrize("name, code, algorithms", [
    ("ipsec.conf", "conn a\n    ike=aes256-sha256-modp2048!\n    esp=aes256-sha256-ecp256!", ["modp2048", "ecp256"]), ("swanctl.conf", "a {\n  proposals = aes256-sha256-x25519\n}", ["x25519"]), ("swanctl.conf", "a {\n  proposals = aes256gcm16-prfsha384-ecp384bp\n}", ["ecp384bp"]),
    ("client.ovpn", "client\ntls-groups X25519:secp256r1", ["X25519:secp256r1"]), ("server.conf", "ecdh-curve secp384r1", ["secp384r1"]), ("server.conf", "dh dh2048.pem", ["Diffie-Hellman"]),
    ("server.conf", "tls-cipher TLS-ECDHE-RSA-WITH-AES-256-GCM-SHA384", ["TLS-ECDHE-RSA-WITH-AES-256-GCM-SHA384"]), ("openssl.cnf", "[tls]\nGroups = X25519:P-256", ["X25519:P-256"]), ("a.yaml", "ssh:\n  kex: [curve25519-sha256]", ["curve25519-sha256"]),
])
def test_vpn_and_tls_settings(tmp_path, name, code, algorithms): assert found(put(tmp_path, name, code)) == [(a, "secrecy") for a in algorithms]


@pytest.mark.parametrize("name, code, algorithm", [
    ("a.go", 'import "github.com/btcsuite/btcd/btcec/v2"\nk, err := btcec.NewPrivateKey()', "secp256k1"), ("a.go", 'import "github.com/btcsuite/btcd/btcec/v2/schnorr"\ns, err := schnorr.Sign(k, h)', "secp256k1"),
    ("a.go", 'import "github.com/cloudflare/circl/sign/ed448"\ned448.GenerateKey(rand.Reader)', "Ed448"), ("a.go", 'import "github.com/cloudflare/circl/dh/x448"\nx448.Shared(&a, &b, &c)', "X448"), ("a.go", 'import "aidanwoods.dev/go-paseto"\nk := paseto.NewV4AsymmetricSecretKey()', "Ed25519"),
    ("a.go", 'import "github.com/emersion/go-msgauth/dkim"\ndkim.Sign(w, r, o)', "RSA or Ed25519"), ("a.py", "import dkim\ns = dkim.sign(m, a, b, k)", "RSA or Ed25519"), ("a.py", "from solders.keypair import Keypair\nk = Keypair()", "Ed25519"),
    ("a.js", "const { V4 } = require('paseto');\nawait V4.sign(p, k)", "Ed25519"), ("a.js", "import { Ed25519Keypair } from '@mysten/sui/keypairs/ed25519';\nconst k = new Ed25519Keypair()", "Ed25519"), ("a.js", "const k = ECPair.makeRandom()", "secp256k1"),
    ("a.js", "const acme = require('acme-client');\nawait acme.crypto.createPrivateRsaKey()", "RSA"), ("a.rs", "use crypto_box::{SalsaBox, SecretKey};\nlet b = SalsaBox::new(&p, &s);", "X25519"), ("a.rs", "use p256::ecdh;\nlet s = ecdh::diffie_hellman(a, b);", "ECDH"),
    ("a.rs", "use k256::{PublicKey, ecdh::EphemeralSecret};\nlet s = EphemeralSecret::random(&mut r);", "ECDH"), ("a.rs", "use libp2p::identity;\nlet k = identity::Keypair::generate_ed25519();", "Ed25519"), ("a.rs", "use solana_sdk::signature::Keypair;\nlet k = Keypair::new();", "Ed25519"),
    ("a.sh", "acme.sh --issue -d a.com --keylength ec-256", "elliptic curve"), ("a.sh", "acme.sh --issue -d a.com --keylength 4096", "RSA"), ("a.sh", "lego --key-type ec256 --domains a.com run", "elliptic curve"), ("a.sh", "aws ec2 create-key-pair --key-name k --key-type ed25519", "Ed25519"),
    ("a.sh", "aws ec2 create-key-pair --key-name k", "RSA"), ("a.sh", "openssl x509 -req -in r.csr -CA ca.pem -CAkey ca.key -out c.pem", "certificate signature, type not in the code"),
])
def test_more_libraries_and_commands(tmp_path, name, code, algorithm): assert [a for a, _ in found(put(tmp_path, name, code))] == [algorithm]


@pytest.mark.parametrize("name, code", [
    ("ipsec.conf", "    ike=aes256-sha384-x25519-ke1_mlkem768"), ("ipsec.conf", "    esp=aes256gcm16"), ("ipsec.conf", "#    ike=aes256-sha256-modp2048"), ("a.conf", "proposals = 5"), ("a.conf", "groups = admin,users"), ("server.conf", "dh none"),
    ("server.conf", "tls-cipher TLS-AES-256-GCM-SHA384"), ("a.py", "Keypair = namedtuple('K', 'a b')\nk = Keypair(1, 2)"), ("a.go", 'import "example.com/schnorr2"\nschnorr.Sign(k)'), ("a.js", "V4.sign(p, k)"),
    ("a.js", "new Ed25519Keypair()"), ("a.rs", "use p256::ecdh;\nfn diffie_hellman(a: A) {}"), ("a.rs", "let k = Keypair::new();"), ("a.sh", "openssl x509 -in c.pem -noout -text"), ("a.sh", "aws ec2 describe-key-pairs"),
])
def test_names_that_only_look_like_those(tmp_path, name, code): assert found(put(tmp_path, name, code)) == []


def test_a_vpn_that_already_uses_the_new_key_exchange(tmp_path): assert found(put(tmp_path, "server.conf", "tls-groups X25519MLKEM768")) == [("X25519MLKEM768", "done")]


@pytest.mark.parametrize("name, code, has", [
    ("a.py", "class S(Schema):\n    signature = fields.Str(required=True, validate=validate.Length(max=128))", 128), ("a.js", "const t = sqliteTable('t', { signature: text('signature', { length: 128 }) })", 128), ("a.ts", "body: t.Object({ signature: t.String({ maxLength: 128 }) })", 128),
    ("a.js", "app.post('/x', body('signature').isString().isLength({ min: 1, max: 132 }), h)", 132), ("a.go", 'field.String("signature").NotEmpty().MaxLen(128),', 128), ("A.kt", 'val signature = varchar("signature", 128)', 128),
    ("A.java", "byte[] sig = Arrays.copyOfRange(d, 0, 64);", 64), ("A.java", "byte[] signature = Arrays.copyOf(d, 64);", 64), ("a.cs", "Span<byte> sig = stackalloc byte[64];", 64),
])
def test_limits_in_more_libraries(tmp_path, name, code, has): assert [b.has for b in put(tmp_path, name, code)["breaks"]] == [has]


@pytest.mark.parametrize("name, code", [
    ("a.go", "if len(sigs) != 64 {"), ("a.py", "assert len(signatures) == 128"), ("a.js", "if (tx.signatures.length > 64) stop();"), ("a.rs", "if signatures.len() > 64 { return }"), ("a.py", "assert 64 == len(signatures)"),      # how many there are
    ("a.py", "name = fields.Str(validate=validate.Length(max=128))"), ("a.js", "body('name').isLength({ max: 132 }); use(signature)"), ("A.java", "byte[] key = Arrays.copyOfRange(d, 0, 64);"), ("A.kt", 'val signatureName = varchar("name", 128)'), ("a.cs", "Span<byte> signal = stackalloc byte[64];"),
])
def test_counts_and_other_fields_are_not_limits(tmp_path, name, code): assert put(tmp_path, name, code)["breaks"] == []


@pytest.mark.parametrize("name, code, algorithm, job", [
    ("A.java", "RSAPublicKey k = (RSAPublicKey) cert.getPublicKey();", "RSA", "keys"), ("A.java", 'ECPrivateKey k = (ECPrivateKey) store.getKey("a", pw);', "elliptic curve", "keys"), ("A.kt", "val k = cert.publicKey as RSAPublicKey", "RSA", "keys"),
    ("A.kt", "val k = (store.getKey(a, p) as ECPrivateKey)", "elliptic curve", "keys"), ("A.scala", "val k = cert.getPublicKey.asInstanceOf[RSAPublicKey]", "RSA", "keys"), ("A.java", "RSAPrivateKey k = RsaKeyConverters.pkcs8().convert(in);", "RSA", "keys"),
    ("A.java", "JwtDecoder d = NimbusJwtDecoder.withPublicKey(key).build();", "RSA", "signature"), ("A.java", "new JWEHeader(JWEAlgorithm.RSA_OAEP_256, EncryptionMethod.A256GCM);", "RSA_OAEP_256", "secrecy"),
    ("A.java", "new JWEHeader.Builder(JWEAlgorithm.ECDH_ES_A256KW, EncryptionMethod.A256GCM);", "ECDH_ES_A256KW", "secrecy"), ("A.java", "jwe.setAlgorithmHeaderValue(KeyManagementAlgorithmIdentifiers.RSA_OAEP_256);", "RSA_OAEP_256", "secrecy"),
    ("A.java", 'p.setNamedGroups(new String[]{"x25519", "secp256r1"});', "x25519", "secrecy"), ("a.go", 'import "github.com/go-jose/go-jose/v4"\nvar r = jose.Recipient{Algorithm: jose.RSA_OAEP, Key: k}', "RSA_OAEP", "secrecy"),
    ("a.go", 'import "github.com/lestrrat-go/jwx/v2/jwa"\nvar o = jwt.WithKey(jwa.ECDH_ES, k)', "ECDH_ES", "secrecy"), ("values.yaml", 'config:\n  ssl-ecdh-curve: "X25519:prime256v1"', "X25519:prime256v1", "secrecy"),
    ("a.yaml", "ssl_ecdh_curve: X25519", "X25519", "secrecy"), ("a.yaml", "keyType: rsa4096", "RSA", "keys"), ("a.py", "XMLSigner(signature_algorithm='rsa-sha256')", "RSA", "signature"), ("a.cs", 'new CreateRsaKeyOptions("a")', "RSA", "keys"),
    ("a.cs", 'new CreateEcKeyOptions("a")', "elliptic curve", "keys"), ("a.rs", "let i = age::x25519::Identity::generate();", "X25519", "secrecy"), ("a.rs", "use secp256k1::Secp256k1;\nlet (s, p) = secp.generate_keypair(&mut rng);", "secp256k1", "signature"),
    ("a.sh", "./easyrsa build-ca nopass", "RSA", "keys"),
])
def test_java_keys_and_encrypted_tokens_and_more_settings(tmp_path, name, code, algorithm, job): assert (algorithm, job) in found(put(tmp_path, name, code))


@pytest.mark.parametrize("name, code", [
    ("A.java", "SecretKey k = (SecretKey) store.getKey(alias, pw);"), ("A.java", "import java.security.interfaces.RSAPublicKey;"), ("A.java", "String k = (String) map.getKey();"), ("A.java", "JWEAlgorithm a = JWEAlgorithm.DIR;"), ("A.java", "use(JWEAlgorithm.A256KW);"),
    ("A.java", "NimbusJwtDecoder.withSecretKey(k).build();"), ("A.kt", "val k = x.publicKey as String"), ("a.yaml", "ssl-ecdh-curve: auto"), ("a.py", "f(signature_algorithm='hmac-sha256')"), ("a.sh", "./easyrsa init-pki"), ("a.rs", "let k = kem.generate_keypair(&mut rng);"), ("a.go", "var a = other.RSA_OAEP"),
])
def test_other_keys_and_settings_are_left_alone(tmp_path, name, code): assert found(put(tmp_path, name, code)) == []


def test_a_java_token_check_with_a_key_from_a_certificate_counts_once(tmp_path):
    assert found(put(tmp_path, "A.java", "Algorithm a = Algorithm.RSA256((RSAPublicKey) jwk.getPublicKey(), null);")) == [("RSA256", "signature")]


@pytest.mark.parametrize("name, code", [
    ("a.sql", "CREATE TABLE songs (time_signature VARCHAR(8), key_signature VARCHAR(16));"), ("models.py", "time_signature = models.CharField(max_length=8)"), ("a.sql", "CREATE TABLE users (forum_signature VARCHAR(255));"),
    ("a.sql", "CREATE TABLE looks (signature_color VARCHAR(64), signature_style VARCHAR(64), email_signature_html VARCHAR(500));"), ("a.xml", '<column name="signature_type" type="varchar(64)"/>'), ("a.xml", '<column name="title" type="varchar(64)"/>'), ("a.xml", '<column name="signature" type="text"/>'),
])
def test_signatures_that_are_not_cryptographic_are_left_alone(tmp_path, name, code): assert put(tmp_path, name, code)["breaks"] == []


@pytest.mark.parametrize("name, code, has", [
    ("changelog.xml", '<column name="signature" type="varchar(256)"/>', 256), ("changelog.xml", '<modifyDataType tableName="t" columnName="public_key" newDataType="VARCHAR(512)"/>', 512), ("T.hbm.xml", '<property name="signature" type="string" length="512"/>', 512),
    ("a.sql", "CREATE TABLE t (key_signature VARCHAR(128));", 128), ("a.sql", "CREATE TABLE t (public_key BINARY(32));", 32),
])
def test_columns_described_in_xml_and_short_ones_that_do_hold_a_key(tmp_path, name, code, has): assert [b.has for b in put(tmp_path, name, code)["breaks"]] == [has]


@pytest.mark.parametrize("name, code, expected", [
    ("a.py", "from cryptography.hazmat.primitives.hpke import KEM, Suite\ns = Suite(KEM.X25519, k, a)", ("HPKE with X25519", "secrecy")), ("a.py", "s = CipherSuite.new(KEMId.DHKEM_P256_HKDF_SHA256, k, a)", ("HPKE with P256", "secrecy")),
    ("a.ts", 'import { CipherSuite, DhkemX25519HkdfSha256 } from "@hpke/core";\nconst s = new CipherSuite({ kem: new DhkemX25519HkdfSha256(), kdf, aead });', ("HPKE with X25519", "secrecy")), ("a.ts", "const s = new CipherSuite({ kem: KemId.DhkemP256HkdfSha256 });", ("HPKE with P256", "secrecy")),
    ("a.go", "var s = hpke.NewSuite(hpke.KEM_X25519_HKDF_SHA256, kdf, aead)", ("HPKE with X25519", "secrecy")), ("a.go", "t := hybrid.DHKEM_X25519_HKDF_SHA256_HKDF_SHA256_AES_256_GCM_Key_Template()", ("HPKE with X25519", "secrecy")),
    ("a.rs", "use hpke::kem::X25519HkdfSha256;\nlet (sk, pk) = X25519HkdfSha256::gen_keypair(&mut rng);", ("HPKE with X25519", "secrecy")), ("a.rs", "let h = Hpke::new(Mode::Base, KemAlgorithm::DhKem25519, kdf, aead);", ("HPKE with X25519", "secrecy")),
    ("A.java", "HPKE h = new HPKE(HPKE.mode_base, HPKE.kem_X25519_SHA256, HPKE.kdf_HKDF_SHA256, HPKE.aead_AES_GCM128);", ("HPKE with X25519", "secrecy")), ("a.json", '{"suite": "MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519"}', ("HPKE with X25519", "secrecy")),
    ("A.java", 'import com.google.crypto.tink.*;\nvar t = KeyTemplates.get("DHKEM_X25519_HKDF_SHA256_HKDF_SHA256_AES_256_GCM");', ("HPKE with X25519", "secrecy")),
    ("a.js", "import tweetnacl from 'tweetnacl';\nconst k = tweetnacl.box.keyPair();", ("X25519", "secrecy")), ("a.js", "const lib = require('tweetnacl');\nconst s = lib.sign.detached(m, k);", ("Ed25519", "signature")),
    ("a.js", "const { box } = require('tweetnacl');\nconst k = box.keyPair();", ("X25519", "secrecy")), ("a.js", "import { sign as edSign } from 'tweetnacl';\nconst s = edSign.detached(m, k);", ("Ed25519", "signature")),
    ("a.js", "import { generateKey } from 'openpgp';\nconst k = await generateKey({ type: 'ecc', userIDs: [] });", ("OpenPGP", "keys")), ("a.js", "const selfsigned = require('selfsigned');\nconst p = selfsigned.generate(attrs);", ("key, type not in the code", "keys")),
    ("a.py", "from cryptography.hazmat.primitives.hpke import KEM, Suite\ns = Suite(KEM.MLKEM768_X25519, k, a)", ("MLKEM768_X25519", "done")), ("a.go", "k := hpke.MLKEM768X25519()", ("MLKEM768X25519", "done")),
    ("a.js", "import { ml_kem768 } from '@noble/post-quantum/ml-kem';\nconst k = ml_kem768.keygen();", ("ml_kem768", "done")),
])
def test_hpke_and_names_taken_from_javascript_libraries(tmp_path, name, code, expected): assert found(put(tmp_path, name, code)) == [expected]


@pytest.mark.parametrize("name, code", [
    ("a.py", "x = KEM.X25519"), ("a.ts", "import { CipherSuite, DhkemX25519HkdfSha256 } from '@hpke/core';"), ("a.rs", "use hpke::kem::X25519HkdfSha256;"), ("a.js", "const { sign } = require('jsonwebtoken');\nconst b = box.keyPair(); const s = sign.detached(m);"),
    ("a.js", "import { box } from './layout';\nconst k = box.open();"), ("a.js", "import { generateKey } from './cache';\nconst k = generateKey({ id });"),
])
def test_hpke_and_library_names_from_elsewhere_are_left_alone(tmp_path, name, code): assert found(put(tmp_path, name, code)) == []


@pytest.mark.parametrize("name, code, has", [
    ("gunicorn.conf.py", "limit_request_field_size = 4094", 4094), ("i.yaml", 'metadata:\n  annotations:\n    nginx.ingress.kubernetes.io/proxy-buffer-size: "4k"', 4096), ("cm.yaml", 'data:\n  large-client-header-buffers: "4 4k"', 4096),
    ("a.py", "payload, sig = data[:-64], data[-64:]", 64), ("a.go", "msg, sig := data[:len(data)-64], data[len(data)-64:]", 64),
])
def test_more_places_that_are_too_small(tmp_path, name, code, has): assert [b.has for b in put(tmp_path, name, code)["breaks"]] == [has]


@pytest.mark.parametrize("name, code", [("gunicorn.conf.py", "limit_request_field_size = 8190"), ("i.yaml", 'nginx.ingress.kubernetes.io/proxy-buffer-size: "16k"'), ("a.py", "head, design = data[:-64], data[-64:]"), ("a.py", "msg, sig = data[:-32], data[-32:]")])
def test_places_that_are_big_enough_are_left_alone(tmp_path, name, code): assert put(tmp_path, name, code)["breaks"] == []


def test_a_line_that_repeats_is_reported_every_time(tmp_path):
    assert [u.line for u in put(tmp_path, "a.py", "x = 1\nk = rsa.generate_private_key(a, b)\nx = 1\nk = rsa.generate_private_key(a, b)")["uses"]] == [2, 4]
