"""What to look for. Each rule is a pattern, the algorithm it means, and the job that algorithm is doing.

The job decides the order of work:
  secrecy    someone can record the traffic today and read it once a quantum computer exists, so this is already urgent
  signature  only matters once the quantum computer exists, so it comes second
"""
from __future__ import annotations

import re
from dataclasses import dataclass

SECRECY, SIGNATURE, KEYS, DONE = "secrecy", "signature", "keys", "done"
CODE = {".py": "python", ".ipynb": "python", ".java": "java", ".kt": "java", ".kts": "java", ".gradle": "java", ".groovy": "java", ".scala": "java", ".js": "js", ".mjs": "js", ".cjs": "js", ".jsx": "js", ".ts": "js", ".mts": "js", ".cts": "js", ".tsx": "js", ".go": "go", ".cs": "csharp", ".razor": "csharp", ".cshtml": "csharp", ".rs": "rust"}
CONFIG = {".conf": "config", ".cnf": "config", ".yml": "config", ".yaml": "config", ".tf": "config", ".properties": "config", ".toml": "config", ".ini": "config", ".xml": "config",
          ".cfg": "config", ".ovpn": "config", ".nginx": "config", ".vhost": "config", ".hcl": "config", ".tfvars": "config", ".tpl": "config"}
OTHER = {".sql": "sql", ".prisma": "prisma", ".json": "json", ".jsonc": "json", ".json5": "json", ".mk": "shell", ".p8": "pem", ".csr": "pem", ".pub": "pem", ".pem": "pem", ".crt": "pem", ".key": "pem", ".cer": "pem", ".sh": "shell", ".bash": "shell", ".zsh": "shell", ".dockerfile": "shell"}
# Code it can't read yet. The report says so, because "0 uses" would look like good news.
UNSUPPORTED = {".rb": "Ruby", ".php": "PHP", ".swift": "Swift", ".m": "Objective-C", ".c": "C or C++", ".cc": "C or C++", ".cpp": "C or C++", ".cxx": "C or C++", ".h": "C or C++", ".hpp": "C or C++",
               ".ex": "Elixir", ".exs": "Elixir", ".erl": "Erlang", ".dart": "Dart", ".vue": "Vue", ".svelte": "Svelte", ".ps1": "PowerShell", ".vb": "Visual Basic", ".pl": "Perl"}
LANGUAGE = {**CODE, **CONFIG, **OTHER}


@dataclass(frozen=True)
class Rule:
    langs: tuple[str, ...]
    pattern: re.Pattern
    algorithm: str          # may be "$1" to use what the pattern captured
    job: str
    needs: str | re.Pattern = ""      # the file must contain this for the rule to apply

    def applies(self, text: str) -> bool: return self.needs in text if isinstance(self.needs, str) else bool(self.needs.search(text))


def r(langs: str, pattern: str, algorithm: str, job: str, flags=0, needs="") -> Rule:
    return Rule(tuple(langs.split()), re.compile(pattern, flags), algorithm, job, needs)


# Node's own crypto module, and a function taken from it by name: import { createSign } from "node:crypto"
NODE_CRYPTO = re.compile(r"(?:\bfrom|\brequire\(|\bimport\(?)\s*['\"](?:node:)?crypto['\"]")
def from_node(name: str) -> re.Pattern: return re.compile(rf"\{{[^{{}}]*\b{name}\b[^{{}}]*\}}\s*(?:=\s*require\(\s*|from\s*)['\"](?:node:)?crypto['\"]")
# The rsa package for Python: import rsa, import os, rsa, or import rsa as r
IMPORTS_RSA = re.compile(r"(?m)^[ \t]*import[ \t]+(?:[\w. ]+,[ \t]*)*rsa[ \t]*(?:$|,|as\b)")
_CALLED = r"(?<![\w.$])(?<!function )"

# Rust: ways a key is made or read, and a name taken from a library: use p256::{ecdh::EphemeralSecret, PublicKey};
_MADE = r"(?:from|try_from|generate|try_generate|random|read_pkcs8)\w*\("
def _rust_import(library: str, name: str) -> re.Pattern: return re.compile(rf"\buse\s+{library}::[^;]*\b{name}\b(?!\s+as\b)")

ANY_KEY = "key, type not in the code"
_XML = "python java js go csharp rust config json"


RULES = [
    # Python
    r("python", r"\brsa\.generate_private_key\(|\bRSA\.(?:generate|import_key|importKey)\(|\brsa\.newkeys\(", "RSA", KEYS),
    r("python", r"\b(?:padding|asym_padding)\.OAEP\(|\bPKCS1_OAEP\.new\(|\bPKCS1_v1_5\.new\((?=.*(?:encrypt|cipher))", "RSA", SECRECY),
    r("python", r"\b(?:padding|asym_padding)\.(?:PSS|PKCS1v15)\(|\bpkcs1_15\.new\(|\bpss\.new\(", "RSA", SIGNATURE),
    r("python", r"\bec\.ECDH\(", "ECDH", SECRECY), r("python", r"\bec\.ECDSA\(|\bDSS\.new\(", "ECDSA", SIGNATURE),
    r("python", r"\bec\.generate_private_key\(|\bec\.derive_private_key\(|\bECC\.generate\(", "elliptic curve", KEYS),
    r("python", r"\bX(25519|448)PrivateKey\.(?:generate|from_private_bytes)\(", "X$1", SECRECY),
    r("python", r"\bEd(25519|448)PrivateKey\.(?:generate|from_private_bytes)\(", "Ed$1", SIGNATURE),
    r("python", r"\bdh\.(?:generate_parameters|DHParameterNumbers)\(", "Diffie-Hellman", SECRECY),
    r("python", r"\bdsa\.generate_(?:private_key|parameters)\(", "DSA", SIGNATURE),
    r("python", r"\bnacl\.signing\.(?:SigningKey|VerifyKey)\b(?=\(|\.generate)|\b(?:SigningKey|VerifyKey)(?:\.generate)?\(", "Ed25519", SIGNATURE, needs="nacl"),
    r("python", r"\b(?:nacl\.public\.)?(?:SealedBox|PrivateKey\.generate)\(", "X25519", SECRECY, needs="nacl"),
    r("python", r"\b(?:SigningKey|VerifyingKey)\.(?:generate|from_\w+)\(", "ECDSA", SIGNATURE, needs="ecdsa"),
    r("python", r"\b_?generate_(rsa|ec|dsa)_private_key\(", "$1", KEYS),
    # Same library, names imported directly: ECDSA(...) instead of ec.ECDSA(...)
    r("python", r"(?<![\w.])ECDSA\(", "ECDSA", SIGNATURE, needs="hazmat.primitives.asymmetric"), r("python", r"(?<![\w.])ECDH\(", "ECDH", SECRECY, needs="hazmat.primitives.asymmetric"),
    r("python", r"(?<![\w.])OAEP\(", "RSA", SECRECY, needs="hazmat.primitives.asymmetric"), r("python", r"(?<![\w.])(?:PSS|PKCS1v15)\(", "RSA", SIGNATURE, needs="hazmat.primitives.asymmetric"),
    r("python", r"(?<![\w.])generate_private_key\(", "RSA or elliptic curve", KEYS, needs="hazmat.primitives.asymmetric"),
    # SSH spells its key exchange out in plain text, which also catches hand-written Diffie-Hellman
    r("python java js go csharp rust config", r"['\"\s,\[](diffie-hellman-group[\w-]+|ecdh-sha2-nistp\d+|curve25519-sha256(?:@libssh\.org)?)['\"\s,\]]", "$1", SECRECY),
    r("python", r"(?<![\w.])rsa\.encrypt\(|(?<![\w.])rsa\.decrypt\(", "RSA", SECRECY, needs=IMPORTS_RSA), r("python", r"(?<![\w.])rsa\.(?:sign|verify)\(", "RSA", SIGNATURE, needs=IMPORTS_RSA),
    r("python", r"\bALGORITHMS\.(RS256|RS384|RS512|ES256|ES384|ES512)\b", "$1 token", SIGNATURE), r("python", r"\bALGORITHMS\.(RSA_OAEP(?:_256)?|RSA1_5|ECDH_ES\w*)\b", "$1", SECRECY),      # python-jose
    r("python", r"\bcrypto\.TYPE_(RSA|DSA)\b", "$1", KEYS), r("python", r"\b(?:JsonWebKey|JWK)\.generate(?:_key)?\((?:kty\s*=\s*)?['\"](RSA|EC|OKP)['\"]", "$1", KEYS),      # pyOpenSSL, Authlib, jwcrypto
    r("python", r"\beddsa\.new\(", "EdDSA", SIGNATURE), r("python", r"\bECC\.import_key\(", "elliptic curve", KEYS),
    r("python", r"\bX(25519|448)PublicKey\.from_public_bytes\(", "X$1", SECRECY), r("python", r"\bEd(25519|448)PublicKey\.from_public_bytes\(", "Ed$1", SIGNATURE), r("python", r"\bRSA\.construct\(", "RSA", KEYS),
    r("python", r"(?<![\w.])PKCS1_v1_5\.new\(", "RSA", SIGNATURE, needs="Signature import PKCS1_v1_5"), r("python", r"(?<![\w.])PKCS1_v1_5\.new\(", "RSA", SECRECY, needs="Cipher import PKCS1_v1_5"),
    # Java and Kotlin
    r("java", r"\bKeyAgreement\.getInstance\(\s*\"([^\"]+)\"", "$1", SECRECY),
    r("java", r"\bCipher\.getInstance\(\s*\"(RSA|ECIES)\b", "$1", SECRECY),
    r("java", r"\bSignature\.getInstance\(\s*\"([^\"]*(?:RSA|DSA|Ed25519|Ed448|PSS)[^\"]*)\"", "$1", SIGNATURE),
    r("java", r"\bKey(?:PairGenerator|Factory)\.getInstance\(\s*\"(RSA|RSASSA-PSS|EC|ECDSA|ECDH|DSA|DH|DiffieHellman|X25519|X448|Ed25519|Ed448|XDH|EdDSA)\"", "$1", KEYS), r("java", r"\bKey(?:PairGenerator|Factory)\.getInstance\(\s*\"(rsa|dsa|ec|ed25519)\"", "$1", KEYS),      # Java ignores capitals here
    r("java", r"\bKeyProperties\.KEY_ALGORITHM_(RSA|EC)\b", "$1", KEYS),
    r("java", r"\b(?:Signature|KeyAgreement|KeyPairGenerator|KeyFactory)\.getInstance\(\s*(?!KeyProperties\.KEY_ALGORITHM_)[A-Za-z_]|\bnew\s+JcaContentSignerBuilder\(\s*[A-Za-z_](?!.*\"SHA)", "chosen at runtime", KEYS),
    r("java", r"\bAlgorithm\.((?:RSA|ECDSA)(?:256|384|512))\(", "$1", SIGNATURE),
    r("java", r"\bnew\s+(RSA|ECDH|X25519)(?:En|De)crypter\(", "$1", SECRECY), r("java", r"\bnew\s+(RSA|ECDSA|Ed25519)(?:SSA)?(?:Signer|Verifier)\(", "$1", SIGNATURE),      # Nimbus
    r("java", r"\bnew\s+(RSA|EC)KeyGenerator\(", "$1", KEYS, needs="nimbusds"), r("java", r"\bnew\s+OctetKeyPairGenerator\(\s*(?:Curve\.)?(Ed25519|Ed448)", "$1", SIGNATURE, needs="nimbusds"), r("java", r"\bnew\s+OctetKeyPairGenerator\(\s*(?:Curve\.)?(X25519|X448)", "$1", SECRECY, needs="nimbusds"),
    # JavaScript and TypeScript
    r("js", r"\bgenerateKeyPair(?:Sync)?\(\s*['\"](rsa|rsa-pss|ec|dsa|dh|ed25519|ed448|x25519|x448)['\"]", "$1", KEYS),
    r("js", r"\bcrypto\.(?:sign|verify)\(\s*(?:null|undefined|['\"](?:RSA-)?SHA\d+['\"])\s*,", "RSA, ECDSA or Ed25519", SIGNATURE, re.I),
    r("js", r"\bcreateECDH\(", "ECDH", SECRECY), r("js", r"\bcreateDiffieHellman(?:Group)?\(|\bgetDiffieHellman\(", "Diffie-Hellman", SECRECY),
    r("js", r"\b(?:publicEncrypt|privateDecrypt)\(", "RSA", SECRECY),
    r("js", r"\bcreate(?:Sign|Verify)\(\s*['\"](?:RSA-)?(SHA\d+)(?:WithRSAEncryption)?['\"]", "RSA or ECDSA with $1", SIGNATURE, re.I),
    # The same calls with the algorithm in a variable. The call itself only works with public-key algorithms.
    r("js", r"\b\w*crypto\w*\.create(?:Sign|Verify)\(\s*(?!\)|['\"](?:RSA-)?SHA\d+(?:WithRSAEncryption)?['\"])", "RSA or ECDSA", SIGNATURE, re.I, needs=NODE_CRYPTO),
    *(r("js", _CALLED + name + r"\(\s*(?!\)|['\"](?:RSA-)?SHA\d+(?:WithRSAEncryption)?['\"])", "RSA or ECDSA", SIGNATURE, re.I, needs=from_node(name)) for name in ("createSign", "createVerify")),
    r("js", r"\b\w*[cC]rypto\w*\.generateKeyPair(?:Sync)?\(\s*(?![\s)'\"])", "chosen at runtime", KEYS, needs=NODE_CRYPTO),
    *(r("js", _CALLED + name + r"\(\s*(?![\s)'\"])", "chosen at runtime", KEYS, needs=from_node(name)) for name in ("generateKeyPair", "generateKeyPairSync")),
    r("js", r"\b(?:node)?crypto\.(?:sign|verify)\(\s*[^\s,()][^,]*,", "RSA, ECDSA or Ed25519", SIGNATURE, re.I, needs=NODE_CRYPTO), r("js", r"\b(?:privateEncrypt|publicDecrypt)\(", "RSA", SIGNATURE, needs=NODE_CRYPTO),
    r("js", r"\bname['\"]?:\s*['\"](RSA-OAEP|ECDH|X25519)['\"]", "$1", SECRECY),
    r("js", r"\bname['\"]?:\s*['\"](RSASSA-PKCS1-v1_5|RSA-PSS|ECDSA|Ed25519)['\"]", "$1", SIGNATURE),
    r("js", r"\bsubtle\.(?:sign|verify)\(\s*['\"](RSASSA-PKCS1-v1_5|Ed25519)['\"]", "$1", SIGNATURE),
    r("js", r"\b(ed25519|ed448|secp256k1|schnorr|p256|p384|p521)\.(?:sign|verify)(?:Async)?\(", "$1", SIGNATURE, needs="@noble/"),
    r("js", r"\b(x25519|x448|secp256k1|p256|p384|p521)\.getSharedSecret\(", "$1", SECRECY, needs="@noble/"),
    r("js", r"\bnew\s+(?:\w+\.)?(?:EC|ec)\(\s*['\"](secp256k1|p\d{3}|curve25519|ed25519)['\"]", "$1", KEYS),
    r("js", r"\b(?:tweet)?nacl\.box(?:\.\w+)*\(", "X25519", SECRECY, needs="nacl"), r("js", r"\b(?:tweet)?nacl\.sign(?:\.\w+)*\(", "Ed25519", SIGNATURE, needs="nacl"),
    r("js", r"\bsubtle\.(?:generateKey|importKey)\(.*?['\"](Ed25519)['\"]", "$1", SIGNATURE), r("js", r"\bsubtle\.(?:generateKey|importKey)\(.*?['\"](X25519)['\"]", "$1", SECRECY),
    r("js", r"\bed\.(?:sign|verify)(?:Async)?\(", "ed25519", SIGNATURE, needs="@noble/ed25519"),
    r("js", r"\b(ed25519|secp256k1)\.(?:sign|verify)\(", "$1", SIGNATURE, needs="ethereum-cryptography/"), r("js", r"\b(secp256k1)\.getSharedSecret\(", "$1", SECRECY, needs="ethereum-cryptography/"),
    *(r("js", r"(?<![\w.])(?:sign|verify)\(\s*(?:null|undefined|['\"](?:RSA-)?SHA\d+['\"])\s*,", "RSA, ECDSA or Ed25519", SIGNATURE, re.I, needs=f"from {q}{m}crypto{q}") for q in "'\"" for m in ("", "node:")),
    r("js", r"\bdiffieHellman\(\s*\{", "ECDH", SECRECY),
    r("js", r"\bnew\s+NodeRSA\(|\bpki\.rsa\.generateKeyPair\(", "RSA", KEYS), r("js", r"\bpki\.(?:(?:private|public)KeyFromPem|decryptRsaPrivateKey)\(", "RSA", KEYS, needs="forge"),
    # Go
    r("go", r"\brsa\.(?:EncryptOAEP|EncryptPKCS1v15|DecryptOAEP|DecryptPKCS1v15)\(", "RSA", SECRECY),
    r("go", r"\brsa\.(?:SignPKCS1v15|SignPSS|VerifyPKCS1v15|VerifyPSS)\(", "RSA", SIGNATURE), r("go", r"\brsa\.GenerateKey\(", "RSA", KEYS),
    r("go", r"\becdsa\.(?:Sign|SignASN1|Verify|VerifyASN1|GenerateKey)\(", "ECDSA", SIGNATURE), r("go", r"\bed25519\.(?:Sign|Verify|GenerateKey)\(", "Ed25519", SIGNATURE),
    r("go", r"\becdh\.(?:P256|P384|P521|X25519)\(|\bcurve25519\.(?:X25519|ScalarMult|ScalarBaseMult)\(", "ECDH", SECRECY),
    r("go", r"\.ECDH\(", "ECDH", SECRECY, needs="ecdh"),
    r("go", r"\bx509\.SHA\d+With(RSA)(?:PSS)?\b", "$1", SIGNATURE), r("go", r"\bx509\.(ECDSA)WithSHA\d+\b", "$1", SIGNATURE), r("go", r"\bx509\.Pure(Ed25519)\b", "$1", SIGNATURE),
    r("go", r"\bbox\.(?:Seal|Open|SealAnonymous|OpenAnonymous|GenerateKey|Precompute)\(", "X25519", SECRECY, needs="nacl/box"),
    # C#
    r("csharp", r"\bRSA\.Create\(|\bnew\s+RSA(?:CryptoServiceProvider|Cng|OpenSsl)\(|\bnew\s+RsaSecurityKey\(", "RSA", KEYS),
    r("csharp", r"\bRSAEncryptionPadding\.\w+|\bSecurityAlgorithms\.Rsa(?:OAEP|OaepKeyWrap|PKCS1|V15KeyWrap)\b", "RSA", SECRECY), r("csharp", r"\bRSASignaturePadding\.\w+", "RSA", SIGNATURE),
    r("csharp", r"\bECDsa\.Create\(|\bnew\s+ECDsa(?:Cng|OpenSsl|SecurityKey)\(", "ECDSA", SIGNATURE), r("csharp", r"\bECDiffieHellman\.Create\(|\bnew\s+ECDiffieHellman(?:Cng|OpenSsl)\(", "ECDH", SECRECY),
    r("csharp", r"(?<!\w)DSA\.Create\(|\bnew\s+DSA(?:CryptoServiceProvider|Cng|OpenSsl)\(", "DSA", SIGNATURE),
    r("csharp", r"\bSecurityAlgorithms\.RsaSha(\d+)", "RS$1 token", SIGNATURE), r("csharp", r"\bSecurityAlgorithms\.RsaSsaPssSha(\d+)", "PS$1 token", SIGNATURE), r("csharp", r"\bSecurityAlgorithms\.EcdsaSha(\d+)", "ES$1 token", SIGNATURE),
    r("csharp", r"\bnew\s+((?:RS|PS|ES)\d{3})Algorithm\(", "$1 token", SIGNATURE), r("csharp", r"\bnew\s+(Ed25519|X25519|Rsa|EC|DH)KeyPairGenerator\(", "$1", KEYS),      # JWT.NET and BouncyCastle
    r("csharp", r"\bnew\s+(?:X25519|ECDH\w*|DH)Agreement\(", "ECDH", SECRECY, needs="BouncyCastle"), r("csharp", r"\b(MLKem|MLDsa)\.(?:GenerateKey|Import\w+)\((?!.*ML(?:Kem|Dsa)\d)", "$1", DONE),
    # Rust
    r("rust", r"\bRsaPrivateKey::(?:new|from_\w+)\w*\(|\bRsaPublicKey::(?:new|from_\w+)\(|(?<!\w)Rsa::(?:generate|from_public_components|from_private_components|private_key_from|public_key_from)\w*\(|\bRsaKeyPair::\w+\(|\b(?:En|De)codingKey::from_rsa_\w+\(", "RSA", KEYS),
    r("rust", r"\bOaep::new|^(?!\s*(?:pub\s+)?use\b).*?\bPkcs1v15Encrypt\b", "RSA", SECRECY), r("rust", r"\bPkcs1v15Sign::new|\bPss::new|\bsignature::RSA_P\w+", "RSA", SIGNATURE),
    r("rust", r"\b(?:SigningKey|Keypair)::(?:generate|from_\w+)\(", "Ed25519", SIGNATURE, needs="ed25519_dalek"), r("rust", r"\bSigningKey::(?:random|from_\w+)\(", "ECDSA", SIGNATURE, needs="::ecdsa"),
    r("rust", r"\bEd25519KeyPair::\w+\(|\bsignature::ED25519\b|\bPKey::generate_ed25519\(|\b(?:En|De)codingKey::from_ed_\w+\(", "Ed25519", SIGNATURE), r("rust", r"\bEcdsaKeyPair::\w+\(|\bsignature::ECDSA_\w+", "ECDSA", SIGNATURE),
    r("rust", r"\b(?:EphemeralSecret|ReusableSecret|StaticSecret)::(?:random|from|new)\w*\(", "X25519", SECRECY, needs="x25519_dalek"), r("rust", r"\bEphemeralSecret::(?:<[^>]*>::)?(?:random|generate)\w*\(", "ECDH", SECRECY, needs="::ecdh"), r("rust", r"\.diffie_hellman\(", "ECDH", SECRECY),
    r("rust", r"\bagreement::(X25519)\b", "$1", SECRECY), r("rust", r"\bagreement::ECDH_\w+", "ECDH", SECRECY), r("rust", r"\bPKey::generate_x25519\(", "X25519", SECRECY), r("rust", r"\bDh::(?:generate_params|from_\w+|get_\w+)\(", "Diffie-Hellman", SECRECY),
    r("rust", r"\bEcKey::(?:generate|from_\w+|private_key_from\w*)\(|\b(?:En|De)codingKey::from_ec_\w+\(", "elliptic curve", KEYS), r("rust", r"\bKeyPair::generate\w*\((?!.*PKCS_(?:RSA|ED25519))", "elliptic curve", KEYS, needs="rcgen"),
    r("rust", r"\bKeyPair::generate\w*\(.*?PKCS_(RSA)", "$1", KEYS), r("rust", r"\bKeyPair::(?:generate\w*\(.*?PKCS_ED25519|generate_ed25519\()", "Ed25519", SIGNATURE),
    r("rust", r"\bAlgorithm::(RS256|RS384|RS512|PS256|PS384|PS512|ES256|ES384|EdDSA)\b", "$1 token", SIGNATURE), r("rust", r"\bSignatureScheme::(RSA|ECDSA|ED25519)", "$1", SIGNATURE), r("rust", r"\b(?:kx_group|NamedGroup)::(X25519|SECP256R1|SECP384R1)\b", "$1", SECRECY),      # rustls
    # Encrypted tokens (JWE)
    r("python java js go csharp rust", r"['\"](RSA-OAEP(?:-\d+)?|RSA1_5|ECDH-ES(?:\+A\d+KW)?)['\"]", "$1", SECRECY),
    # Signed tokens, in any code or settings file
    r("python java js go csharp rust config", r"['\"=:\s\[,](RS256|RS384|RS512|PS256|PS384|PS512|ES256|ES384|ES512|ES256K|EdDSA)['\"\s\],;]", "$1 token", SIGNATURE),
    r("config", r"[=:\s,](RS256|RS384|RS512|PS256|PS384|PS512|ES256|ES384|ES512|ES256K|EdDSA)$", "$1 token", SIGNATURE),      # alg: RS256, with nothing after it
    r("js", r"`(RS256|RS384|RS512|PS256|PS384|PS512|ES256|ES384|ES512|ES256K|EdDSA)`", "$1 token", SIGNATURE),
    r("java", r"\b(?:JWSAlgorithm|SignatureAlgorithm|Jwts\.SIG)\.(?:Family\.)?(RS256|RS384|RS512|PS256|PS384|PS512|ES256|ES384|ES512|ES256K|EdDSA)\b", "$1 token", SIGNATURE),
    r("go", r"\b(?:jwt|jwa|jose)\.(?:SigningMethod)?(RS256|RS384|RS512|PS256|PS384|PS512|ES256|ES384|ES512|ES256K|EdDSA)\b", "$1 token", SIGNATURE),
    # TLS and SSH settings made in code. A list that already has an ML-KEM pair in it is fine.
    r("go", r"^(?!.*MLKEM).*?\btls\.(CurveP256|CurveP384|CurveP521|X25519)\b", "$1", SECRECY),
    r("python", r"\.set_ecdh_curve\(", "ECDH", SECRECY),
    r("python java js go csharp rust", r"\bTLS_(ECDHE|DHE)_(?:RSA|ECDSA|DSS)_WITH_", "$1", SECRECY),
    r("python java js go csharp rust config", r"(?<![!\w-])(?:tls\.)?TLS_RSA_WITH_|(?<![!\w-])kRSA\b", "RSA key exchange", SECRECY),
    r("python java js go csharp rust", r"['\":+\s](ECDHE|DHE)(?:-(?:RSA|ECDSA)-|\+(?:AES|CHACHA))", "$1", SECRECY),      # OpenSSL's names for them
    r("python", r"\b(RSA|ECDSA|Ed25519)Key\.(?:generate|from_private_key(?:_file)?)\(", "$1", KEYS, needs="paramiko"),
    # Servers and infrastructure
    r("config", r"\bssl_ecdh_curve\s+([^;]+);", "$1", SECRECY), r("config", r"^\s*KexAlgorithms[\s=]+\"?([^\s\"-][^\s\"]*)", "$1", SECRECY, re.I),      # a list that starts with - takes algorithms away
    r("config", r"^\s*(?:HostKeyAlgorithms|PubkeyAccepted(?:Algorithms|KeyTypes)|CASignatureAlgorithms)[\s=]+\"?([^\s\"-][^\s\"]*)", "$1", SIGNATURE, re.I),
    r("config", r"\b(?:ssl-default-bind-curves|curves)\s+((?:X25519|P-\d+|secp\w+|prime\w+)(?:[: ][\w-]*\d[\w-]*)*)", "$1", SECRECY, re.I), r("config", r"^\s*key_type\s+(rsa|p|ed)\d+\s*$", "$1", KEYS),      # HAProxy and Caddy
    r("config", r"\b(?:ecdh_?[cC]urves|curvePreferences)\s*[:=]\s*(\[[^\]]+\])", "$1", SECRECY),      # Envoy and Traefik
    r("config", r"^\s*ssl_dhparam\s+\S", "Diffie-Hellman", SECRECY),
    r("config", r"\bssl_ciphers\s+[^;]*(?<![!\w-])(ECDHE|DHE)\b", "$1", SECRECY),
    r("config", r"(?<![!\w-])(?:TLS_)?(ECDHE|DHE)[-_](?:RSA|ECDSA)[-_]", "$1", SECRECY),      # cipher lists for Apache, HAProxy, Java and others
    r("config", r"^\s*algorithm\s*:\s*['\"]?(RSA|ECDSA|Ed25519)['\"]?\s*$", "$1", KEYS),      # cert-manager and other YAML
    r("config", r"\bkey_algorithm\s*=\s*\"((?:RSA|EC)_\w+)\"", "$1", KEYS),
    r("config", r"\balgorithm\s*=\s*\"((?:RSA|EC)_SIGN_\w+)\"", "$1", SIGNATURE), r("config", r"\balgorithm\s*=\s*\"(RSA_DECRYPT_\w+)\"", "$1", SECRECY),
    r("config", r"^\s*algorithm\s*=\s*\"(RSA|ECDSA|ED25519)\"", "$1", KEYS),
    r("config", r"\b(?:customer_master_key_spec|key_spec)\s*=\s*\"((?:RSA|ECC)_\w+)\"", "$1", KEYS),
    r("pem", r"-----BEGIN (RSA|EC|DSA) PRIVATE KEY-----", "$1", KEYS), r("pem", r"-----BEGIN CERTIFICATE-----", "certificate", SIGNATURE), r("pem", r"-----BEGIN (?:NEW )?CERTIFICATE REQUEST-----", "certificate request", SIGNATURE),
    r("pem", r"-----BEGIN DH PARAMETERS-----", "Diffie-Hellman", SECRECY), r("pem", r"^(?:[^#].*\s)?(ssh-rsa|ssh-dss|ssh-ed25519|ecdsa-sha2-nistp\d+) AAAA", "$1 public key", SIGNATURE),
    r("shell config", r"(?:^|[\s\"'=])(ssh-rsa|ssh-dss|ssh-ed25519|ecdsa-sha2-nistp\d+) AAAA", "$1 public key", SIGNATURE, needs=" AAAA"),
    r("shell config", r"\bopenssl\s+dgst\b(?!.*\s-(?:hmac|mac)\b).*\s-(?:sign|verify|prverify)\s", "RSA or ECDSA", SIGNATURE, needs="dgst"),
    # JSON: only whole values, such as "alg": "RS256", and published keys (JWKS)
    r("json", r"\"(RS256|RS384|RS512|PS256|PS384|PS512|ES256|ES384|ES512|ES256K|EdDSA)\"(?!\s*:)", "$1 token", SIGNATURE),
    r("json", r"\"kty\"\s*:\s*\"(RSA|EC)\"", "$1", KEYS), r("json", r"\"crv\"\s*:\s*\"(Ed25519|Ed448)\"", "$1", SIGNATURE), r("json", r"\"crv\"\s*:\s*\"(X25519|X448)\"", "$1", SECRECY),
    r("json", r"\"(RSA-OAEP(?:-\d+)?|RSA1_5|ECDH-ES(?:\+A\d+KW)?)\"(?!\s*:)", "$1", SECRECY),
    r("json", r"\"(ML-DSA-\d+|ML-KEM-\d+)\"(?!\s*:)", "$1", DONE),
    # Cloud key services: AWS KMS and Google Cloud KMS, in code or in settings
    r("python java js go csharp rust config json", r"(?<![\w-])['\"]?(RSAES_OAEP_SHA_(?:1|256))\b", "$1", SECRECY, needs="RSAES_OAEP"),
    r("python java js go csharp rust config json", r"(?<![\w-])['\"]?(RSASSA_(?:PSS|PKCS1_V1_5)_SHA_\d{3}|ECDSA_SHA_\d{3}|ED25519_SHA_512)\b", "$1", SIGNATURE, needs="_SHA_"),
    r("python java js go csharp rust config json", r"\b(?:KeySpec|CustomerMasterKeySpec|KeyPairSpec|key_spec|keySpec)(?:['\"]?\s*[:=]\s*['\"]?|\.)(RSA_\w+)", "$1", KEYS, needs="RSA_"),
    r("python java js go csharp rust config json", r"\b(?:KeySpec|CustomerMasterKeySpec|KeyPairSpec|key_spec|keySpec)(?:['\"]?\s*[:=]\s*['\"]?|\.)(ECC_\w+)", "$1", KEYS, needs="ECC_"),
    r("python java js go csharp rust", r"['\"._]((?:RSA|EC)_SIGN_\w*\d\w*)\b", "$1", SIGNATURE, needs="_SIGN_"), r("python java js go csharp rust", r"['\"._](RSA_DECRYPT_OAEP_\w+)\b", "$1", SECRECY, needs="RSA_DECRYPT"),
    r("go", r"\btypes\.SigningAlgorithmSpec(Ecdsa|Rsassa)\w+", "$1", SIGNATURE, needs="SigningAlgorithmSpec"), r("go", r"\btypes\.(?:KeySpec|CustomerMasterKeySpec|DataKeyPairSpec)(Rsa|Ecc)\w+", "$1", KEYS, needs="Spec"),
    # A Java signature name kept in a constant, and passkeys, which name their algorithm by number
    r("java", r"\"(SHA-?\d+[wW][iI][tT][hH](?:RSA|ECDSA|DSA)(?:andMGF1|AndMGF1|Encryption)?)\"", "$1", SIGNATURE, needs=re.compile("with(?:RSA|ECDSA|DSA)", re.I)),
    r("js", r"\balg['\"]?\s*:\s*-7\b", "ES256 passkey", SIGNATURE, needs="alg"), r("js", r"\balg['\"]?\s*:\s*-257\b", "RS256 passkey", SIGNATURE, needs="alg"), r("js", r"\balg['\"]?\s*:\s*-8\b", "EdDSA passkey", SIGNATURE, needs="alg"),
    # Keys made on the command line, in scripts, Dockerfiles and CI settings
    r("shell config", r"\bopenssl\s+gen(rsa)\b", "RSA", KEYS, needs="openssl"), r("shell config", r"\bopenssl\s+(rsa|ec|dsa)\s+-", "$1", KEYS, needs="openssl"), r("shell config", r"\s-newkey\s+['\"]?(rsa|dsa|ec|ed25519)\b", "$1", KEYS, re.I, needs="-newkey"),
    r("shell config", r"\bgenpkey\b.*\s-algorithm\s+['\"]?(RSA(?:-PSS)?|EC|DSA|ED25519|ED448|X25519|X448|DH)\b", "$1", KEYS, re.I, needs="genpkey"),
    r("shell config", r"\bopenssl\s+ecparam\b.*\s-genkey\b", "elliptic curve", KEYS, needs="ecparam"), r("shell config", r"\bopenssl\s+dhparam\b", "Diffie-Hellman", SECRECY, needs="dhparam"),
    r("shell config", r"\bssh-keygen\b.*\s-t\s*['\"]?(rsa|dsa|ecdsa|ed25519)\b", "$1", KEYS, re.I, needs="ssh-keygen"), r("shell config", r"\s-keyalg\s+['\"]?(RSA|EC|DSA|Ed25519)\b", "$1", KEYS, re.I, needs="-keyalg"),
    r("shell config", r"--(?:key-spec|customer-master-key-spec)[\s=]+['\"]?((?:RSA|ECC)_\w+)", "$1", KEYS, needs="key-spec"),
    r("shell", r"['\"=:\s,](RS256|RS384|RS512|PS256|PS384|PS512|ES256|ES384|ES512|ES256K|EdDSA)(?=['\"\s,;]|$)", "$1 token", SIGNATURE),
    # XML signatures and XML encryption (SAML logins, SOAP, e-invoices) name the algorithm with a web address: http://www.w3.org/2001/04/xmldsig-more#rsa-sha256
    r(_XML, r"\bxmldsig(?:-more|11)?#(?:rsa-\w|[\w-]+-rsa-)", "RSA", SIGNATURE, needs="xmldsig"), r(_XML, r"\bxmldsig(?:-more|11)?#ecdsa-", "ECDSA", SIGNATURE, needs="xmldsig"),
    r(_XML, r"\bxmldsig(?:-more|11)?#dsa-", "DSA", SIGNATURE, needs="xmldsig"), r(_XML, r"\bxmldsig(?:-more|11)?#eddsa-ed(25519|448)", "Ed$1", SIGNATURE, needs="xmldsig"),
    r(_XML, r"\bxmlenc(?:11)?#rsa-", "RSA", SECRECY, needs="xmlenc"), r(_XML, r"\bxmlenc(?:11)?#ECDH-ES", "ECDH", SECRECY, needs="xmlenc"), r(_XML, r"\bxmlenc(?:11)?#dh", "Diffie-Hellman", SECRECY, needs="xmlenc"),
    r("java python", r"\bSignature(?:Method|Algorithm)\.(RSA|ECDSA|DSA)_SHA\d", "$1", SIGNATURE, needs="_SHA"),
    r("java", r"\bALGO_ID_SIGNATURE_(RSA|ECDSA|DSA)_", "$1", SIGNATURE, needs="ALGO_ID_SIGNATURE"), r("java", r"\bXMLCipher\.RSA_", "RSA", SECRECY, needs="XMLCipher"),
    r("csharp", r"\bSignedXml\.XmlDsig(RSA|DSA)", "$1", SIGNATURE, needs="SignedXml"), r("csharp", r"\bEncryptedXml\.XmlEncRSA", "RSA", SECRECY, needs="EncryptedXml"), r("go", r"\bdsig\.(RSA|ECDSA)SHA\d+SignatureMethod\b", "$1", SIGNATURE, needs="dsig"),
    r("python", r"\bOneLogin_Saml2_Constants\.(RSA|DSA|ECDSA)_SHA", "$1", SIGNATURE, needs="OneLogin"), r("python", r"\bds\.SIG_(RSA|ECDSA)_SHA", "$1", SIGNATURE, needs="SIG_"),
    # Python keys built from their numbers, the way a published key (JWK) or a passkey is read
    r("python", r"(?<!class )\bRSAP(?:ublic|rivate)Numbers\(", "RSA", KEYS, needs="RSAP"), r("python", r"(?<!class )\bEllipticCurveP(?:ublic|rivate)Numbers\(|\bEllipticCurvePublicKey\.from_encoded_point\(", "elliptic curve", KEYS, needs="EllipticCurveP"),
    r("python", r"(?<!class )\bDSAP(?:ublic|rivate)Numbers\(", "DSA", SIGNATURE, needs="DSAP"), r("python", r"(?<!class )\bDHP(?:ublic|rivate)Numbers\(", "Diffie-Hellman", SECRECY, needs="DHP"),
    r("python", r"(?<![\w.])rsa\.P(?:ublic|rivate)Key(?:\.load_pkcs1\w*)?\(", "RSA", KEYS, needs=IMPORTS_RSA),
    # OpenPGP: encrypted email, backups and signed releases
    r("js", r"\bencryptionKeys\s*[:,}]|\bopenpgp\.(?:encrypt|decrypt)SessionKeys?\(", "OpenPGP", SECRECY, needs="openpgp"), r("js", r"\bopenpgp\.generateKey\(", "OpenPGP", KEYS), r("js", r"\bopenpgp\.(?:sign|verify)\(", "OpenPGP", SIGNATURE),
    r("go", r"\bopenpgp\.Encrypt(?:Text|Split)?\(", "OpenPGP", SECRECY), r("go", r"\bopenpgp\.NewEntity\(", "OpenPGP", KEYS), r("go", r"\bopenpgp\.(?:(?:Armored)?DetachSign(?:Text)?|Sign|Check(?:Armored)?DetachedSignature)\(", "OpenPGP", SIGNATURE),
    r("python", r"\bgpg\.encrypt(?:_file)?\((?!.*\bsymmetric\s*=\s*(?!False))", "OpenPGP", SECRECY, needs="gnupg"), r("python", r"\bgpg\.gen_key\(", "OpenPGP", KEYS, needs="gnupg"), r("python", r"\bgpg\.(?:sign|verify)(?:_file|_data)?\(", "OpenPGP", SIGNATURE, needs="gnupg"),
    r("shell config", r"\bgpg2?\s(?!.*(?:--symmetric|\s-c)\b)[^|;&]*?\s?(?:--encrypt|--recipient|-[a-z]*e[a-z]*\s+-r|-r)\b", "OpenPGP", SECRECY, needs="gpg"), r("shell config", r"\bgpg2?\s[^|;&]*?--(?:quick-|full-)?gen(?:erate)?-key\b", "OpenPGP", KEYS, needs="gpg"),
    r("shell config", r"\bgpg2?\s[^|;&]*?--(?:detach-sign|clear-?sign|sign)\b", "OpenPGP", SIGNATURE, needs="gpg"),
    # libsodium by its C names, age, WireGuard, and others
    r("python js java go", r"\bcrypto_(?:box_(?:seal|easy|open|keypair|detached|beforenm)|kx_(?:keypair|client|server))\w*\(", "X25519", SECRECY, needs="crypto_"), r("python js java go", r"\bcrypto_sign(?:_(?:detached|verify_detached|keypair|seed_keypair|open))?\(", "Ed25519", SIGNATURE, needs="crypto_sign"),
    r("go", r"\bage\.(?:GenerateX25519Identity|ParseX25519\w+)\(|\bwgtypes\.(?:GeneratePrivateKey|ParseKey)\(", "X25519", SECRECY), r("shell config", r"(?:^|[\s(`;|&])(?:wg\s+genkey|age-keygen)\b(?!\s+-y)", "X25519", SECRECY),
    r("config", r"^\s*(\[Interface\])", "X25519", SECRECY, needs=re.compile(r"(?m)^\s*PrivateKey\s*=\s*\S")),
    r("js", r"\bnew JSEncrypt\(", "RSA", SECRECY), r("js", r"\bgenerateVAPIDKeys\(\)", "ECDSA", SIGNATURE), r("js", r"\b(?:ecdhCurve\s*:|DEFAULT_ECDH_CURVE\s*=)\s*['\"](?!auto['\"])([^'\"]+)['\"]", "$1", SECRECY),
    r("go", r"\bx509\.Marshal(?:PKCS1)P(?:rivate|ublic)Key\(", "RSA", KEYS), r("go", r"\bx509\.MarshalECPrivateKey\(", "elliptic curve", KEYS), r("go", r"\bx509\.ParsePKCS1P(?:rivate|ublic)Key\(", "RSA", KEYS), r("go", r"\bx509\.ParseECPrivateKey\(", "elliptic curve", KEYS), r("go", r"\bsecp256k1\.(?:GeneratePrivateKey|PrivKeyFromBytes|ParsePubKey)\(", "secp256k1", SIGNATURE),
    r("python", r"\bcoincurve\.P(?:rivate|ublic)Key(?:\.from_\w+)?\(", "secp256k1", SIGNATURE), r("python", r"\basyncssh\.generate_private_key\(\s*['\"](?:sk-)?(?:ssh-)?(rsa|ed25519|ecdsa)\b", "$1", KEYS),
    r("shell config", r"\bcertbot\b.*\s--key-type[\s=]+(rsa|ecdsa)\b", "$1", KEYS), r("shell config", r"\bcosign\s+generate-key-pair\b(?!.*--kms)", "ECDSA", SIGNATURE), r("config", r"^\s*HostKey\s+\S*_(rsa|dsa|ecdsa|ed25519)_key\b", "$1", KEYS),
    r("config json python js", r"\b(ELBSecurityPolicy-(?![\w-]*PQ)[\w-]+)", "$1", SECRECY),
    # The ecdsa package for Python, NaCl's Box, and Ethereum wallets
    r("python", r"\b(?:ecdsa\.)?(?:SigningKey|VerifyingKey)\.(?:generate|from_\w+)\(", "ECDSA", SIGNATURE, needs=re.compile(r"(?m)^\s*(?:from|import) ecdsa\b")),
    r("python", r"(?<![\w.])(?<!class )(?:nacl\.public\.)?Box\(", "X25519", SECRECY, needs="nacl.public"), r("python", r"\b(?:Account|w3\.eth\.account)\.(?:sign_\w+|create|from_key)\(", "secp256k1", SIGNATURE, needs=re.compile(r"\b(?:eth_account|web3)\b")),
    r("js", r"\bnew (?:ethers\.)?Wallet\(|\b(?:ethers\.)?Wallet\.(?:createRandom|from\w+)\(", "secp256k1", SIGNATURE, needs=re.compile(r"['\"]ethers['\"]|\bethers\.")),
    # Settings: PostgreSQL's curve, curves in YAML, OpenSSL's request file, and Google Cloud's command line
    r("config", r"^\s*(?:ssl_ecdh_curve|ssl_groups)\s*=\s*['\"]?([\w:-]+)", "$1", SECRECY), r("config", r"^\s*ecdh_?curves?:\s*['\"]?(?!auto\b)([\w:,-]+)", "$1", SECRECY, re.I), r("config", r"^\s*default_bits\s*=\s*\d{4}", "RSA", KEYS),
    r("shell config", r"--default-algorithm[\s=]+['\"]?rsa-sign-", "RSA", SIGNATURE, needs="--default-algorithm"), r("shell config", r"--default-algorithm[\s=]+['\"]?ec-sign-ed25519\b", "Ed25519", SIGNATURE, needs="--default-algorithm"),
    r("shell config", r"--default-algorithm[\s=]+['\"]?ec-sign-(?!ed25519)", "ECDSA", SIGNATURE, needs="--default-algorithm"), r("shell config", r"--default-algorithm[\s=]+['\"]?rsa-decrypt-", "RSA", SECRECY, needs="--default-algorithm"),
    # Cloud certificates and key vaults (AWS, Azure, HashiCorp Vault, Traefik), in settings, code and commands
    r("config", r"^\s*key_type\s*=\s*\"(RSA|EC|rsa|ec|ed25519)(?:-HSM)?\"", "$1", KEYS), r("config", r"^\s*keyType\s*[:=]\s*['\"]?(RSA|EC)\d{3,4}\b", "$1", KEYS),
    r("python js go config json", r"\b(?:KeyAlgorithm|keyAlgorithm)['\"]?\s*[:=]\s*['\"]?((?:RSA|EC)_\w+)", "$1", KEYS, needs="eyAlgorithm"), r("shell config", r"--key-algorithm[\s=]+['\"]?((?:RSA|EC)_\w+)", "$1", KEYS, needs="--key-algorithm"),
    r("python js go config json", r"\b(?:signing_algorithm|SigningAlgorithm)['\"]?\s*[:=]\s*['\"]?SHA\d+WITH(RSA|ECDSA)\b", "$1", SIGNATURE, needs="WITH"), r("shell config", r"\s-sigalg\s+['\"]?SHA-?\d+with(RSA|ECDSA|DSA)\b", "$1", SIGNATURE, re.I, needs="-sigalg"),
    r("config", r"^\s*SSLOpenSSLConfCmd\s+\"?ECDHParameters\"?\s+\"?(?!Automatic)([\w-]+)", "$1", SECRECY, re.I),
    r("shell config", r"\bopenssl\s+(?:rsautl|pkeyutl)\b.*\s-(?:en|de)crypt\b", "RSA", SECRECY, needs="openssl"), r("shell config", r"\bopenssl\s+(?:smime|cms)\b(?!.*-secretkey\b).*\s-encrypt\b", "S/MIME", SECRECY, needs="openssl"),
    r("shell config", r"\bvault\s+write\b.*\btransit\S*/keys/.*\btype=['\"]?(rsa|ecdsa|ed25519)\b", "$1", KEYS, needs="transit"), r("shell config", r"\bcurl\b.*\s--curves[\s=]+['\"]?([\w:-]+)", "$1", SECRECY, needs="--curves"),
    r("shell config", r"\b(?:az\s+keyvault|step\s+(?:ca|certificate|crypto))\b.*\s--kty[\s=]+['\"]?(RSA|EC)\b", "$1", KEYS, needs="--kty"),
    r("python", r"\.create_rsa_key\(", "RSA", KEYS, needs="azure.keyvault"), r("python", r"\.create_ec_key\(", "elliptic curve", KEYS, needs="azure.keyvault"), r("js", r"\.createRsaKey\(", "RSA", KEYS, needs="@azure/keyvault"), r("js", r"\.createEcKey\(", "elliptic curve", KEYS, needs="@azure/keyvault"),
    r("python", r"\bEncryptionAlgorithm\.rsa", "RSA", SECRECY, needs="azure.keyvault"), r("python", r"\bSignatureAlgorithm\.(?:rs|ps)\d{3}\b", "RSA", SIGNATURE, needs="azure.keyvault"), r("python", r"\bSignatureAlgorithm\.es\d{3}", "ECDSA", SIGNATURE, needs="azure.keyvault"),
    r("python", r"\bcrypt\.RSA(?:Signer|Verifier)\.from_\w+\(", "RSA", SIGNATURE, needs="google.auth"), r("python", r"(?<![\w.])(?:M2Crypto\.)?RSA\.(?:load_(?:pub_)?key\w*|gen_key)\(", "RSA", KEYS, needs="M2Crypto"),
    r("python", r"(?<![\w.])(?<!class )P(?:rivate|ublic)Key(?:\.from_\w+)?\(", "secp256k1", SIGNATURE, needs=re.compile(r"(?m)^\s*from coincurve\b.*\bimport\b")),
    *(r("json", rf'"algo"\s*:\s*"{name}"', shown, KEYS, needs='"algo"') for name, shown in (("rsa", "RSA"), ("ecdsa", "ECDSA"), ("ed25519", "Ed25519"))),      # cfssl
    r("config", r"^\s*type:\s*['\"]?(RSA|DSA|ECC|Ed25519|rsa|dsa|ecdsa|ed25519)\b", "$1", KEYS, needs=re.compile(r"(?m)^[\s-]*(?:community\.crypto\.)?(?:openssl_privatekey|openssh_keypair):")),      # Ansible
    r("python", r"\bsecp256k1\.P(?:rivate|ublic)Key\(", "secp256k1", SIGNATURE, needs="import secp256k1"),
    # A cipher name kept in a constant, keys taken from a certificate or a file, and names imported as a whole
    r("java", r"\"(RSA)/(?:ECB|None|NONE)/\w", "$1", SECRECY), r("csharp", r"\.GetRSAP(?:rivate|ublic)Key\(", "RSA", KEYS), r("csharp", r"\.GetECDsaP(?:rivate|ublic)Key\(", "ECDSA", SIGNATURE), r("csharp", r"\.GetECDiffieHellmanP(?:rivate|ublic)Key\(", "ECDH", SECRECY),
    r("go", r"\bed25519\.(?:NewKeyFromSeed|VerifyWithOptions)\(", "Ed25519", SIGNATURE), r("go", r"\brsa\.GenerateMultiPrimeKey\(", "RSA", KEYS), r("rust", r"\bSigningKey::(?:random|from_\w+)\(", "secp256k1", SIGNATURE, needs="k256::schnorr"),
    *(r("js", rf"\bsecp(?:256k1)?\.{call}\(", "secp256k1", job, needs=re.compile(r"\bimport\s*\*\s*as\s+secp(?:256k1)?\s+from\s*['\"]@noble/secp256k1['\"]")) for call, job in (("(?:sign|verify)(?:Async)?", SIGNATURE), ("getSharedSecret", SECRECY))),
    r("python", r"(?<!class )\b(RSA|ECDSA|Ed25519)Key\(", "$1", KEYS, needs="paramiko"),
    r("shell config", r"\bssh-keygen\b(?!.*\s-t)(?!.*\s-[a-zA-Z]*[RFHlypYLDKeicMrsk])(?=.*\s-(?:A|f|b|N)\b)", "SSH key", KEYS, needs="ssh-keygen"),      # no type given: newer versions make Ed25519, older ones RSA
    r("python", r"(?<![\w.])newkeys\(", "RSA", KEYS, needs=re.compile(r"(?m)^\s*from rsa import\b.*\bnewkeys\b")), *(r("python", rf"(?<![\w.])(?<!def ){call}\(", "RSA", job, needs=re.compile(rf"(?m)^\s*from rsa import\b.*\b{call}\b")) for call, job in (("encrypt", SECRECY), ("decrypt", SECRECY), ("sign", SIGNATURE), ("verify", SIGNATURE))),
    # BouncyCastle's own classes in Java, which don't go through getInstance("RSA")
    r("java", r"\bnew\s+(RSA|EC|DSA|DH)KeyPairGenerator\(", "$1", KEYS, needs="org.bouncycastle"), r("java", r"\bnew\s+(Ed25519|Ed448)KeyPairGenerator\(", "$1", SIGNATURE, needs="org.bouncycastle"), r("java", r"\bnew\s+(X25519|X448)KeyPairGenerator\(", "$1", SECRECY, needs="org.bouncycastle"),
    r("java", r"\bnew\s+RSA(?:Blinded)?Engine\(", "RSA", KEYS, needs="org.bouncycastle"), r("java", r"\bnew\s+OAEPEncoding\(", "RSA", SECRECY, needs="org.bouncycastle"), r("java", r"\bnew\s+(?:RSADigest|PSS)Signer\(", "RSA", SIGNATURE, needs="org.bouncycastle"),
    r("java", r"\bnew\s+(?:X25519|X448|ECDHC?Basic|DHBasic|DH)Agreement\(", "ECDH", SECRECY, needs="org.bouncycastle"),
    # Ethereum in Go, NaCl signatures in Go, Bitcoin in Rust, Solana wallets
    r("go", r"(?<![\w.])crypto\.(?:GenerateKey|HexToECDSA|ToECDSA|LoadECDSA|Sign|SigToPub|Ecrecover|VerifySignature)\(", "secp256k1", SIGNATURE, needs="go-ethereum/crypto\""), r("go", r"(?<![\w.])sign\.(?:GenerateKey|Sign|Open)\(", "Ed25519", SIGNATURE, needs="x/crypto/nacl/sign\""),
    r("rust", r"\bSecp256k1::(?:new|signing_only|verification_only|gen_new)\(", "secp256k1", SIGNATURE), r("js", r"(?<![\w.])Keypair\.(?:generate|fromSecretKey|fromSeed)\(", "Ed25519", SIGNATURE, needs="@solana/web3.js"),
    r("js", r"\b(ed25519|ed448|x25519|x448|secp256k1|schnorr|p256|p384|p521)\.keygen(?:Async)?\(", "$1", KEYS, needs="@noble/"),
    # RustCrypto: the curve, rsa or ed25519_dalek in front of the key, or imported by name
    r("rust", r"(?<![\w:])(?:p192|p224|p256|p384|p521|k256|bp(?:256|384)::[rt]1)::(?:SecretKey|PublicKey)::" + _MADE, "elliptic curve", KEYS), r("rust", r"\belliptic_curve::(?:SecretKey|PublicKey)::(?:<.+?>::)?" + _MADE, "elliptic curve", KEYS),
    *(r("rust", rf"(?<![\w:]){key}::" + _MADE, "elliptic curve", KEYS, needs=_rust_import("(?:p192|p224|p256|p384|p521|k256)", key)) for key in ("SecretKey", "PublicKey")),
    r("rust", r"(?<!\w)ecdsa::(?:Signing|Verifying)Key::(?:<[^>]*>::)?" + _MADE, "ECDSA", SIGNATURE), r("rust", r"(?<![\w:])VerifyingKey::" + _MADE, "ECDSA", SIGNATURE, needs=_rust_import(r"(?:p256|p384|p521|k256)::(?:\{[^;]*)?ecdsa", "VerifyingKey")),
    r("rust", r"\bed25519_dalek::(?:Signing|Verifying)Key::" + _MADE, "Ed25519", SIGNATURE), r("rust", r"(?<![\w:])VerifyingKey::" + _MADE, "Ed25519", SIGNATURE, needs=_rust_import("ed25519_dalek", "VerifyingKey")),
    r("rust", r"(?<!\w)(?:pkcs1v15|pss)::(?:Blinded)?(?:Signing|Verifying)Key::(?:<[^>]*>::)?(?:new|random|" + _MADE.removeprefix("(?:"), "RSA", SIGNATURE, needs=re.compile(r"\brsa::")), r("rust", r"\bRsaP(?:rivate|ublic)Key::(?:try_from|decode|read_)\w*\(", "RSA", KEYS),
    r("rust", r"(?<![\w:])(?:openssl::)?(?:sign::)?(?:Signer|Verifier)::new\w*\(", "RSA, ECDSA or Ed25519", SIGNATURE, needs=re.compile(r"\A(?![\s\S]*PKey::hmac\()[\s\S]*\bopenssl::(?:\{[^;]*)?\bsign\b")),      # the same class also makes HMACs
    r("js", r"\b(ed25519|ed448|x25519|x448|secp256k1|schnorr|p256|p384|p521)\.getPublicKey(?:Async)?\(", "$1", KEYS, needs="@noble/"),
    # C#: BouncyCastle, jose-jwt, Windows CNG, NSec, Nethereum and Azure Key Vault
    r("csharp", r"\bSignerUtilities\.(?:GetSigner|InitSigner)\(\s*\"([^\"]*(?:RSA|DSA|Ed25519|Ed448|PSS)[^\"]*)\"", "$1", SIGNATURE, re.I, needs="BouncyCastle"), r("csharp", r"\bGeneratorUtilities\.GetKeyPairGenerator\(\s*\"(\w+)\"", "$1", KEYS, needs="BouncyCastle"),
    r("csharp", r"\bAgreementUtilities\.Get\w*Agreement\w*\(\s*\"(\w+)\"", "$1", SECRECY, needs="BouncyCastle"), r("csharp", r"\bnew\s+Rsa(?:Blinded)?Engine\(", "RSA", KEYS, needs="BouncyCastle"),
    r("csharp", r"\bJwsAlgorithm\.(RS256|RS384|RS512|PS256|PS384|PS512|ES256|ES384|ES512|ES256K)\b", "$1 token", SIGNATURE, needs="Jose"), r("csharp", r"\bJweAlgorithm\.(RSA\w+|ECDH_ES\w*)\b", "$1", SECRECY, needs="Jose"),
    r("csharp", r"\bCngAlgorithm\.ECDsa\w*", "ECDSA", SIGNATURE), r("csharp", r"\bCngAlgorithm\.ECDiffieHellman\w*", "ECDH", SECRECY), r("csharp", r"\bCngAlgorithm\.Rsa\b", "RSA", KEYS),
    r("csharp", r"\bSignatureAlgorithm\.(Ed25519)\b", "$1", SIGNATURE, needs="NSec"), r("csharp", r"\bKeyAgreementAlgorithm\.(X25519)\b", "$1", SECRECY, needs="NSec"), r("csharp", r"\bnew\s+EthECKey\(|\bEthECKey\.GenerateKey\(", "secp256k1", SIGNATURE, needs="Nethereum"),
    r("csharp", r"\.CreateRsaKey(?:Async)?\(", "RSA", KEYS, needs="Azure.Security.KeyVault"), r("csharp", r"\.CreateEcKey(?:Async)?\(", "elliptic curve", KEYS, needs="Azure.Security.KeyVault"),
    # Java: web3j, Tink and JSch
    r("java", r"\bKeys\.createEcKeyPair\(|\bECKeyPair\.create\(|\bCredentials\.create\(|\bSign\.sign(?:Prefixed)?Message\(", "secp256k1", SIGNATURE, needs="org.web3j"),
    r("java", r"\bKeyTemplates\.get\(\s*\"((?:ECDSA|RSA_SSA|ED25519)\w*)\"", "$1", SIGNATURE, needs="crypto.tink"), r("java", r"\bKeyTemplates\.get\(\s*\"(ECIES\w*)\"", "$1", SECRECY, needs="crypto.tink"),
    r("java", r"\bKeyPair\.genKeyPair\([^)]*\bKeyPair\.(RSA|DSA|ECDSA|ED25519)\b", "$1", KEYS, needs="jcraft"),
    # Ethereum wallets in TypeScript and Python, Noise handshakes, and key readers and builders of common token, SSH and PGP libraries
    r("js", _CALLED + r"(?:privateKeyToAccount|mnemonicToAccount|hdKeyToAccount|generatePrivateKey)\(", "secp256k1", SIGNATURE, needs=re.compile(r"['\"]viem/accounts['\"]")), r("python", r"\bkeys\.P(?:rivate|ublic)Key(?:\.from_\w+)?\(", "secp256k1", SIGNATURE, needs="eth_keys"),
    r("python js go rust java csharp", r"\bNoise_[A-Z][A-Z0-9]{0,3}(?:psk\d(?:\+psk\d)*)?_(25519|448)_", "X$1", SECRECY, needs="Noise_"),
    r("go", r"\bjwt\.Parse(RSA|EC|Ed)P(?:rivate|ublic)KeyFromPEM(?:WithPassword)?\(", "$1", KEYS), r("go", r"(?<![\w.])ssh\.Parse(?:Raw)?PrivateKey(?:WithPassphrase)?\(", "SSH key", KEYS, needs="x/crypto/ssh\""),
    r("rust", r"(?<!fn )\bgenerate_simple_self_signed\(", "elliptic curve", KEYS, needs="rcgen"), r("rust", r"\bSecretKey::generate\(", "X25519", SECRECY, needs="crypto_box"),
    r("python", r"\.gen_key_input\(.*\bkey_type\s*=\s*['\"](RSA|DSA|ECDSA|EDDSA)['\"]", "$1", KEYS, needs="gnupg"), r("python", r"\bPGPKey\.new\(", "OpenPGP", KEYS, needs="pgpy"),
    r("java", r"\b(Rsa|Ec)JwkGenerator\.generateJwk\(", "$1", KEYS, needs="jose4j"), r("java", r"\bAlgorithmIdentifiers\.(RSA|ECDSA)_(?:PSS_)?USING_\w+", "$1", SIGNATURE, needs="jose4j"), r("java", r"\bnew\s+(RSA|EC)Key\.Builder\(", "$1", KEYS, needs="nimbusds"),
    # Authlib and joserfc
    r("python", r"(?<![\w.])(RSA|EC)Key\.(?:generate_key|import_key)\(", "$1", KEYS, needs=re.compile(r"(?m)^\s*(?:from|import)\s+(?:joserfc|authlib\.jose)\b")),
    r("python", r"(?<![\w.])OKPKey\.generate_key\(\s*(?:crv\s*=\s*)?['\"](Ed25519|Ed448|X25519|X448)['\"]", "$1", KEYS, needs=re.compile(r"(?m)^\s*(?:from|import)\s+(?:joserfc|authlib\.jose)\b")),
    # A key read from a file or a setting. The code doesn't say which kind it is, but all of these are public-key keys
    r("python", r"(?<!def )(?<!\w)load_(?:pem|der|ssh)_(?:private|public)_key\(", ANY_KEY, KEYS, needs="cryptography"), r("go", r"\bx509\.Parse(?:PKCS8PrivateKey|PKIXPublicKey)\(", ANY_KEY, KEYS),
    r("js", r"\b\w*[cC]rypto\w*\.create(?:Private|Public)Key\(", ANY_KEY, KEYS, needs=NODE_CRYPTO), *(r("js", _CALLED + name + r"\(", ANY_KEY, KEYS, needs=from_node(name)) for name in ("createPrivateKey", "createPublicKey")),
    r("js", r"(?<!function )(?<![\w$])import(?:PKCS8|SPKI)\((?!.*['\"](?:RS|PS|ES|RSA-|ECDH|Ed)[\w-]*['\"])", ANY_KEY, KEYS, needs=re.compile(r"['\"]jose(?:/[\w/-]+)?['\"]")),
    r("rust", r"\bPKey::(?:private|public)_key_from_\w+\(", ANY_KEY, KEYS),
    # Signed email (DKIM) and signed files
    r("shell config", r"(?:^|[\s(`;|&])opendkim-genkey\b", "RSA", SIGNATURE), r("config", r"^[^#]*\b(?:key_?type|algorithm|alg|algo|a)['\"]?\s*[:=]\s*['\"]?(rsa|ed25519)-sha256\b", "$1", SIGNATURE, re.I), r("shell config", r"(?:^|[\s(`;|&])minisign\s(?:[^|;&]*\s)?-[a-zA-Z]{0,3}G\b", "Ed25519", SIGNATURE),
    # A default for a setting: ${JWT_ALG:RS256} in Spring, ${JWT_ALG:-RS256} in Docker Compose and shells
    r("config java shell", r"\$\{[\w.-]+:-?(RS256|RS384|RS512|PS256|PS384|PS512|ES256|ES384|ES512|ES256K|EdDSA)\}", "$1 token", SIGNATURE),
    # Settings that name the kind of key or signature: keyAlgorithm: ECDSA, private_key_type: rsa, signature_algorithm: ecdsa-with-SHA256
    r("config", r"^[\s-]*['\"]?(?:\w+[._-])*(?:private[_-]?)?key[_-]?(?:algorithm|algo|type)['\"]?\s*[:=]\s*['\"]?(RSA|ECDSA|ECC|DSA|Ed25519)['\"]?\s*(?:[,#}]|$)", "$1", KEYS, re.I),
    r("config", r"^[\s-]*['\"]?(?:\w+[._-])*signature[_-]?(?:algorithm|algo)['\"]?\s*[:=]\s*['\"]?(?:sha-?\d+[_-]?with[_-]?)?(RSA|ECDSA|Ed25519)(?:[_-]?with[_-]?sha-?\d+|[_-]sha-?\d+|Encryption)?['\"]?\s*(?:[,#}]|$)", "$1", SIGNATURE, re.I),
    r("config", r"\bresource\s+\"tls_private_key\".*\balgorithm\s*=\s*\"(RSA|ECDSA|ED25519)\"", "$1", KEYS),
    # libp2p, and passkey settings in SimpleWebAuthn
    r("go", r"\bcrypto\.GenerateKeyPair(?:WithReader)?\(\s*crypto\.(RSA|Ed25519|Secp256k1|ECDSA)\b", "$1", KEYS, needs="go-libp2p"), r("go", r"\bcrypto\.Generate(Ed25519|Secp256k1|ECDSA)Key\w*\(", "$1", KEYS, needs="go-libp2p"),
    *(r("js", rf"\bsupportedAlgorithmIDs\s*:\s*\[[^\]]*(?<!\d){number}(?!\d)", f"{name} passkey", SIGNATURE) for number, name in (("-7", "ES256"), ("-257", "RS256"), ("-8", "EdDSA"))),
    # Already quantum-safe
    r("python java js go csharp rust config shell", r"\b(ML-KEM-?\d*|MLKEM\d+|X25519MLKEM768|mlkem768x25519\S*|sntrup761x25519\S*)\b", "$1", DONE, re.I),
    r("python", r"\b(MLKEM\d+|MLDSA\d+)P(?:rivate|ublic)Key\.(?:generate|from_\w+)\(", "$1", DONE),
    r("python java js go csharp rust config shell", r"\b(ML-DSA-?\d*|MLDSA\d+|SLH-DSA[-\w]*)\b", "$1", DONE, re.I),
    # VPNs. The traffic can be recorded today, so the key exchange comes first: strongSwan (ike=aes256-sha256-modp2048) and OpenVPN
    r("config", r"^\s*(?:ike|esp|ah|proposals|esp_proposals|ah_proposals)\s*=(?!.*(?:mlkem|kyber))[^#]*?-(modp\d+(?:s\d+)?|ecp\d+(?:bp)?|curve25519|curve448|x25519|x448)\b", "$1", SECRECY), r("config", r"^\s*ecdh-curve\s+(\w+)", "$1", SECRECY), r("config", r"^\s*tls-groups\s+([\w:.-]+)", "$1", SECRECY),
    r("config", r"^\s*tls-cipher\s+['\"]?(TLS-(?:EC)?DHE-[\w:-]+)", "$1", SECRECY), r("config", r"^\s*dh\s+['\"]?[^\s;]+\.pem\b", "Diffie-Hellman", SECRECY), r("config", r"^\s*(?:Groups|Curves)\s*=\s*((?:[\w*?-]+[:/])*(?:X25519|X448|P-\d{3}|secp\d+r1|prime256v1|ffdhe\d+)\b[\w:/*?-]*)", "$1", SECRECY),
    # Blockchain, VPN and email libraries
    r("go", r"\bbtcec\.(?:NewPrivateKey|PrivKeyFromBytes|ParsePubKey)\(", "secp256k1", SIGNATURE, needs="btcsuite/btcd"), r("go", r"\bschnorr\.Sign\(", "secp256k1", SIGNATURE, needs="/schnorr\""), r("go", r"\b(?:ed448)\.(?:GenerateKey|Sign|Verify|NewKeyFromSeed)\(", "Ed448", SIGNATURE, needs="circl/sign/ed448"), r("go", r"\bx448\.(?:KeyGen|Shared)\(", "X448", SECRECY, needs="circl/dh/x448"),
    r("go", r"\bdkim\.(?:Sign|NewSigner)\(", "RSA or Ed25519", SIGNATURE, needs="go-msgauth/dkim"), r("python", r"\bdkim\.(?:sign|arc_sign|DKIM)\(", "RSA or Ed25519", SIGNATURE, needs=re.compile(r"(?m)^\s*import\s+dkim\b")), r("python", r"(?<![\w.])Keypair(?:\.from_\w+)?\(", "Ed25519", SIGNATURE, needs="solders.keypair"),
    r("go", r"\bpaseto\.NewV[24]AsymmetricSecretKey\w*\(|\bpaseto\.NewV2\(\)\.(?:Sign|Verify)\(", "Ed25519", SIGNATURE, needs="paseto"), r("js", r"(?<![\w.])V[24]\.(?:sign|verify)\(", "Ed25519", SIGNATURE, needs=re.compile(r"['\"]paseto['\"]")),
    r("js", r"(?<![\w$])(Ed25519|Secp256k1|Secp256r1)Keypair(?:\.\w+)?\(", "$1", SIGNATURE, needs="@mysten/sui"), r("js", r"\bECPair\.(?:makeRandom|fromPrivateKey|fromWIF)\(", "secp256k1", SIGNATURE), r("js", r"\bcreatePrivateRsaKey\(", "RSA", KEYS, needs="acme-client"), r("js", r"\bcreatePrivateEcdsaKey\(", "ECDSA", KEYS, needs="acme-client"),
    r("rust", r"\b(?:Salsa|ChaCha)Box::new\(", "X25519", SECRECY, needs="crypto_box"), r("rust", r"(?<!fn )(?<![\w.])(?:ecdh::)?diffie_hellman\(", "ECDH", SECRECY, needs=re.compile(r"\buse\s+(?:elliptic_curve|k256|p256|p384|p521)::(?:\{[^;]*)?\becdh\b")), r("rust", r"\bEphemeralSecret::random\w*\(", "ECDH", SECRECY, needs=re.compile(r"\buse\s+(?:k256|p256|p384|p521)::\{[^;]*\becdh::")),
    r("rust", r"\bKeypair::generate_(ed25519|secp256k1|ecdsa)\(", "$1", SIGNATURE, needs="libp2p"), r("rust", r"\bKeypair::(?:new|from_bytes|from_base58_string)\(", "Ed25519", SIGNATURE, needs=re.compile(r"\bsolana_(?:sdk|keypair)\b")), r("rust", r"\bKeyType::(Rsa|ECDSA|ECDH|Ed25519)\w*\b", "$1", KEYS, needs="pgp::"),
    # Certificates and keys made in scripts
    r("shell config", r"\bacme\.sh\b.*\s(?:--keylength|-k)[\s=]+['\"]?(ec)-\d+", "$1", KEYS), r("shell config", r"\bacme\.sh\b.*\s(?:--keylength|-k)[\s=]+['\"]?\d{4}\b", "RSA", KEYS), r("shell config", r"\blego\b.*\s(?:--key-type|-k)[\s=]+['\"]?(rsa|ec)\d+\b", "$1", KEYS), r("shell config", r"\bopenssl\s+x509\b.*\s-CAkey\s", "certificate signature, type not in the code", SIGNATURE, needs="-CAkey"),
    r("shell config", r"\baws\s+ec2\s+create-key-pair\b.*\s--key-type[\s=]+(rsa|ed25519)\b", "$1", KEYS), r("shell config", r"\baws\s+ec2\s+create-key-pair\b(?!.*--key-type)", "RSA", KEYS),
    # Java: a key taken from a certificate or a key store, and encrypted tokens. Encrypted tokens can be recorded today.
    r("java", r"(?<![A-Z]\d{3}\()\((RSA|EC|DSA|Ed(?:EC)?|DH)(?:Public|Private)Key\)\s*[^;]*\b(?:getPublicKey\(\)|getPrivateKey\(|getKey\(|getPrivateKeyEntry\()", "$1", KEYS, needs="Key)"), r("java", r"\b(?:\.publicKey|getPublicKey(?:\(\))?|getKey\([^()]*\)|\.privateKey)\s*(?:as\??\s+|\.asInstanceOf\[)(RSA|EC|DSA|DH)(?:Public|Private)Key\b", "$1", KEYS),
    r("java", r"\bNimbus(?:Reactive)?JwtDecoder\.withPublicKey\(", "RSA", SIGNATURE), r("java", r"\bRsaKeyConverters\.(?:pkcs8|x509)\(", "RSA", KEYS),
    r("java", r"\bJWEAlgorithm\.(RSA_OAEP(?:_\d+)?|RSA1_5|ECDH_(?:ES|1PU)(?:_A\d+KW)?)\b", "$1", SECRECY), r("java", r"\bKeyManagementAlgorithmIdentifiers\.(RSA_OAEP(?:_\d+)?|RSA1_5|ECDH_ES(?:_A\d+KW)?)\b", "$1", SECRECY),
    r("java", r"\bsetNamedGroups\((?!.*MLKEM)[^;]*?\"(x25519|x448|secp\d+r1|ffdhe\d+)\"", "$1", SECRECY, re.I),
    r("go", r"\b(?:jose|jwa)\.(RSA_OAEP(?:_\d+)?|RSA1_5|ECDH_ES(?:_A\d+KW)?)\b", "$1", SECRECY, needs=re.compile(r"\bjose\b|/jwa\"")),
    r("config", r"^\s*ssl[_-]ecdh[_-]curve:\s*['\"]?(?!auto\b)([\w:,-]+)", "$1", SECRECY), r("python", r"\b(?:signature_algorithm|sign_algorithm|sig_algo)\s*=\s*['\"](rsa|ecdsa|dsa)-sha\d+['\"]", "$1", SIGNATURE),
    r("csharp", r"\bnew\s+Create(Rsa|Ec)KeyOptions\(", "$1", KEYS, needs="KeyOptions("),
    r("rust", r"\bage::x25519::Identity::generate\(", "X25519", SECRECY), r("rust", r"\bsecp\w*\.generate_keypair\(", "secp256k1", SIGNATURE, needs="secp256k1"),
    r("shell", r"\beasyrsa\b(?!.*--use-algo[= ]ed)(?!.*--use-algo[= ]ec).*\s(?:build-ca|gen-req|build-(?:server|client|serverClient)-full)\b", "RSA", KEYS), r("config", r"^\s*key_?type:\s*['\"]?(rsa|ec)-?\d{3,4}\b", "$1", KEYS, re.I),
    # HPKE (RFC 9180), which encrypts a message to someone's public key. Lines that only import the name are left out.
    r("python", r"\bKEM\.(X25519|P256|P384|P521)\b", "HPKE with $1", SECRECY, needs="hpke"), r("python", r"\bKEM\.(MLKEM\d+_\w+)\b", "$1", DONE, needs="hpke"),
    r("js", r"(?:\bnew\s+|\bKemId\.)Dhkem(X25519|X448|P256|P384|P521|Secp256k1)Hkdf\w+", "HPKE with $1", SECRECY),
    r("python java js go csharp rust config json", r"^(?!\s*(?:from|import|export)\b).*?DHKEM_?(X25519|X448|P256|P384|P521)_(?:HKDF|AES|CHACHA)", "HPKE with $1", SECRECY, needs="DHKEM"),      # Tink, pyhpke and the cipher suites of MLS
    r("go", r"\bhpke\.KEM_(X25519|X448|P256|P384|P521)_HKDF\w*", "HPKE with $1", SECRECY), r("go", r"\bhpke\.(KEM_X(?:WING|25519_KYBER768\w*)|MLKEM\d+\w*)\b", "$1", DONE),
    r("rust", r"^(?!\s*(?:pub\s+)?use\b).*?\b(?:Dh)?(X25519|X448|P256|P384|P521)HkdfSha\d+\b", "HPKE with $1", SECRECY, needs="HkdfSha"), r("rust", r"\bKemAlgorithm::DhKem(P256|P384|P521)\b", "HPKE with $1", SECRECY), r("rust", r"\bKemAlgorithm::DhKem(25519|448)\b", "HPKE with X$1", SECRECY),
    r("java", r"\bHPKE\.kem_(X25519|X448|P256|P384|P521)_SHA\d+", "HPKE with $1", SECRECY),
    r("js", r"(?<![\w.])(ml_kem\d+(?:_\w+)?|ml_dsa\d+|slh_dsa_\w+)\.\w+\(", "$1", DONE, needs="post-quantum"),
    r("js", r"\bselfsigned\.generate\(", ANY_KEY, KEYS, needs="selfsigned"),
]

# Names that can be imported under another one: from ...asymmetric import rsa as _rsa. The group around the whole import is what to look in.
RENAMED = {"python": (re.compile(r"(?m)^[ \t]*from\s+(?:cryptography\.hazmat\.primitives\.asymmetric|Crypto(?:dome)?\.\w+|nacl\.\w+|ecdsa|authlib\.jose|joserfc\.jwk)[\w.]*\s+import\s+(\([^)]*\)|[^\n]*)|^[ \t]*import[ \t]+([^\n]*\brsa[ \t]+as[ \t]+\w+)"), re.compile(r"\b(\w+)\s+as\s+(\w+)")),
           "js": (re.compile(r"\bimport\s*(\{[^{}]*\})\s*from\s*['\"](?:@noble/|(?:node:)?crypto['\"])|(\{[^{}]*\})\s*=\s*require\(\s*['\"](?:node:)?crypto['\"]"), re.compile(r"\b(\w+)(?:\s+as\s+|\s*:\s*)(\w+)"))}
# Rust: use p256::{ecdsa::SigningKey as P256Key}. Each one stands for its full path, because several libraries have a SigningKey.
RUST_USE = re.compile(r"(?m)^[ \t]*(?:pub(?:\([^)]*\))?[ \t]+)?use\s+((?:::)?(?:ed25519_dalek|x25519_dalek|p256|p384|p521|k256|rsa|ring|aws_lc_rs|openssl|secp256k1)::[^;]*\bas\b[^;]*);")
def rust_renamed(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for m in RUST_USE.finditer(text):
        path, outer = "", []
        for name, new, mark in re.findall(r"([\w:*]*)(?:\s+as\s+(\w+))?\s*([{},]?)", m[1]):
            if new and new != "_": out[new] = (path + name).lstrip(":")
            if mark == "{": outer.append(path); path += name
            elif mark == "}" and outer: path = outer.pop()
    return out

# JavaScript: import naclLib from "tweetnacl", or const { box } = require("tweetnacl"). Each name stands for the one the rules know.
JS_LIBRARY = re.compile(r"(?:\bimport\s+(?:\*\s*as\s+)?|\b(?:const|let|var)\s+)(?:(?P<name>[\w$]+)|\{(?P<names>[^{}]*)\})\s*(?:from\s*|=\s*require\(\s*)['\"](?:tweet(?P<nacl>nacl)|(?P<openpgp>openpgp))(?:/[\w-]+)?['\"]")
def js_renamed(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for m in JS_LIBRARY.finditer(text):
        library = m["nacl"] or m["openpgp"]
        if m["name"]: out[m["name"]] = library
        for old, new in re.findall(r"(\w+)(?:(?:\s+as\s+|\s*:\s*)(\w+))?", m["names"] or ""): out[new or old] = f"{library}.{old}"
    return out

# Go puts the new name first: gorsa "crypto/rsa". The name to use in the rules is the package's own.
GO_RENAMED = re.compile(r"(?m)^[ \t]*(?:import[ \t]+)?([A-Za-z]\w*)[ \t]+\"(?:crypto/(?P<std>rsa|ecdsa|ed25519|ecdh|tls|x509)|golang\.org/x/crypto/(?:nacl/)?(?P<x>ed25519|curve25519|box|sign|openpgp)|github\.com/(?:golang-jwt|dgrijalva)/(?P<jwt>jwt)(?:/v\d+)?|github\.com/ethereum/go-ethereum/(?P<eth>crypto))\"")

SPELLING = {"rsa": "RSA", "Rsa": "RSA", "Rsassa": "RSA", "ecdsa": "ECDSA", "Ecdsa": "ECDSA", "dsa": "DSA", "ed25519": "Ed25519", "ED25519": "Ed25519", "ec": "elliptic curve", "p": "elliptic curve", "ed": "Ed25519", "EC": "elliptic curve", "Ecc": "elliptic curve", "Ec": "elliptic curve", "Ed": "Ed25519"}      # one name for each, so the report counts them together
NAMES = {"signature": r"(?:\w*_)?(?:signature|sig)(?:_\w+)?|\w*[sS]ignature", "public key": r"(?:\w*_)?(?:public_?key|pub_?key)(?:_\w+)?|\w*[pP]ublicKey", "token": r"(?:\w*_)?(?:jwt|access_token|id_token|auth_token)|\w*(?:Jwt|AccessToken|IdToken|AuthToken)"}
# Names that say the value is an HMAC or a hash. Quantum computers don't break those, so their columns can stay.
NOT_PUBLIC_KEY = re.compile(r"hmac|webhook|forum_?signature|time_?signature|(?:method|function|type|call)_?signature|designature|e?mail_?signature|hash|digest|checksum|(?:token|code|cookie|session|url|request|challenge)_?signature", re.I)
# Columns about a signature or a key: signature_status, signature_date, public_key_id. They don't hold one.
DESCRIBES = re.compile(r"_(?:ids?|uuid|type|kind|status|state|method|mode|dates?|time|timestamp|at|by|on|name|url|uri|link|path|file|filename|image|img|version|alg|algo|algorithm|scheme|curve|fingerprint|thumbprint|format|encoding|label|title|position|location|page|reason|comment|notes?|size|length|len|count|number|provider|level|expiry|expires|ref|reference|role|ip|colou?r|style|font|html|block|dish|scent)$", re.I)
# A key file that only says "PRIVATE KEY" names its algorithm inside, as a number (an OID).
KEY_FILE = re.compile(r"-----BEGIN (?:ENCRYPTED |OPENSSH )?(?:PRIVATE|PUBLIC) KEY-----([^-]*)")
KEY_IN_CODE = re.compile(r"-----BEGIN (?:ENCRYPTED |OPENSSH )?(?:PRIVATE|PUBLIC) KEY-----((?:[A-Za-z0-9+/=]|\\[nr]|[\s\"',`])*)")
PASTED_KEY = re.compile(r"-----BEGIN (?P<kind>RSA|EC|DSA) PRIVATE KEY-----(?:\\[nr]|[\s\"'+,`])*[A-Za-z0-9+/]{16}")
SSH_TYPES = {b"ssh-rsa": ("RSA", KEYS), b"ecdsa-sha2-": ("ECDSA", KEYS), b"ssh-ed25519": ("Ed25519", KEYS), b"ssh-dss": ("DSA", KEYS)}      # OpenSSH writes the name out
KEY_TYPES = {"2a864886f70d010101": ("RSA", KEYS), "2a864886f70d01010a": ("RSA-PSS", SIGNATURE), "2a8648ce3d0201": ("elliptic curve", KEYS), "2a8648ce380401": ("DSA", SIGNATURE), "2a864886f70d010301": ("Diffie-Hellman", SECRECY),
             "2b656e": ("X25519", SECRECY), "2b656f": ("X448", SECRECY), "2b6570": ("Ed25519", SIGNATURE), "2b6571": ("Ed448", SIGNATURE),
             **{f"6086480165030403{n}": (f"ML-DSA-{size}", DONE) for n, size in (("11", 44), ("12", 65), ("13", 87))},
             **{f"6086480165030404{n}": (f"ML-KEM-{size}", DONE) for n, size in (("01", 512), ("02", 768), ("03", 1024))}}
RAW = re.compile(r"binary|byte|buffer|\braw\b", re.I)       # these columns hold bytes, not base64 text, so they can be smaller
# The size is always the last group, and it's compared with what the new algorithm needs.
COLUMNS = [
    (("sql",), r"[\"`\[]?\b({name})\b[\"`\]]?\s+(?:(?:set\s+data\s+)?type\s+)?\[?(?:n?varchar2?|n?char|varbinary|binary|raw|character varying)\]?\s*\(\s*(\d+)"),
    (("python",), r"\b({name})\b\s*(?::[^=]+)?=\s*(?:Field\(.*?\bsa_column\s*=\s*)?(?:\w+\.)*(?:Column|mapped_column|CharField|BinaryField)\((?:(?!Column\().)*?(?:String|VARCHAR|LargeBinary|max_length\s*=|length\s*=)\s*\(?\s*(\d+)"),
    (("python",), r"\b(?:Column|mapped_column)\(\s*['\"]({name})['\"]\s*,(?:(?!Column\().)*?(?:String|VARCHAR|LargeBinary|Unicode)\(\s*(?:length\s*=\s*)?(\d+)"),
    (("python",), r"\balter_column\(\s*(?:['\"]\w+['\"]\s*,\s*)?['\"]({name})['\"]\s*,.*?\btype_\s*=\s*(?:\w+\.)*(?:String|VARCHAR|LargeBinary|Unicode)\(\s*(?:length\s*=\s*)?(\d+)"),
    (("js",), r"\b({name})\b\s*:\s*\{[^{}]*\b(?:DataTypes|Sequelize)\.(?:STRING|CHAR)\(\s*(\d+)"),
    (("js",), r"\.(?:string|varchar|char|binary)\(\s*['\"]({name})['\"]\s*,\s*(\d+)"),
    (("go",), r"\b({name})\s+\*?(?:string|\[\]byte|sql\.NullString)\s+`[^`]*\bgorm:\"[^\"]*(?:size:|(?:char|binary)\()\s*(\d+)"),
    (("prisma",), r"^\s*({name})\s+(?:String|Bytes)\??\s.*@db\.(?:N?VarChar|N?Char|VarBinary|Binary)\(\s*(\d+)"),
    (("csharp",), r"\b({name})\s*=\s*table\.Column<[^>]+>\([^\"]*(?:\"[^\"]*\"[^\"]*?)?\bmaxLength\s*:\s*(\d+)"),      # Entity Framework migrations
    (("csharp",), r"\b({name})\s*=\s*table\.Column<[^>]+>\((?!.*maxLength)\s*type\s*:\s*\"(?:n?varchar|varbinary|n?char|character varying|binary)\((\d+)\)"),
    (("js",), r"\b({name})\b\s*:\s*(?:varchar|char|DataTypes\.STRING|Sequelize\.STRING)\(.*?(\d+)"),
]
# MySQL's TINYTEXT and TINYBLOB hold 255 bytes, though no number says so
TINY = re.compile(r"[\"`\[]?\b(?P<name>\w+)\b[\"`\]]?\s+TINY(?P<type>TEXT|BLOB)\b", re.I)
# Django migrations: migrations.AddField(name="signature", field=models.CharField(max_length=128)) and ("signature", models.CharField(max_length=128))
COLUMNS += [
    (("python",), r"\b(?:Add|Alter)Field\((?:(?!Field\().)*?(?<!\w)name\s*=\s*['\"]({name})['\"]\s*,\s*field\s*=\s*(?:\w+\.)*(?:Char|Binary)Field\((?:(?!Field\().)*?max_length\s*=\s*(\d+)"),
    (("python",), r"\(\s*['\"]({name})['\"]\s*,\s*(?:\w+\.)*(?:Char|Binary)Field\((?:(?!Field\().)*?max_length\s*=\s*(\d+)"),
]
# Drizzle for SQLite, Exposed in Kotlin and ent in Go
COLUMNS += [
    (("js",), r"\b({name})\b\s*:\s*text\([^(){}]*\{[^{}]*\blength\s*:\s*(\d+)"), (("java",), r"\bva[lr]\s+({name})\b[^=\n]*=\s*(?:varchar|char|binary)\(\s*\"\w+\"\s*,\s*(\d+)"), (("go",), r"\bfield\.(?:String|Bytes)\(\"({name})\"\)[^\n]*?\.MaxLen\((\d+)\)"),
]
# Liquibase and Hibernate describe columns in XML
COLUMNS += [
    (("config",), r"<(?:\w+:)?(?:column|modifyDataType)\b[^<>]*?\s(?:name|columnName)\s*=\s*[\"']({name})[\"'][^<>]*?\s(?:type|newDataType)\s*=\s*[\"'](?:java\.sql\.Types\.)?(?:n?varchar2?|n?char|varbinary|binary|raw)\s*\(\s*(\d+)"),
    (("config",), r"<(?:\w+:)?property\b[^<>]*?\sname\s*=\s*[\"']({name})[\"'][^<>]*?\slength\s*=\s*[\"'](\d+)"),
]
# Input checks that turn away anything longer: pydantic, zod and Mongoose
INPUT_LIMITS = [
    (("python",), r"\b({name})\b\s*:[^=]+=\s*Field\((?:(?!Field\().)*?max_length\s*=\s*(\d+)"),
    (("python",), r"\b({name})\b\s*:\s*(?:\w+\[\s*)*(?:[\w.| ]+,\s*)?(?:\w+\.)*(?:Field|StringConstraints|constr|conbytes)\([^()]*?\bmax_length\s*=\s*(\d+)"),      # Annotated[str, Field(max_length=128)]
    (("js",), r"\b({name})\b\s*:\s*(?:z|[Jj]oi|[Yy]up)\.string\(\)(?:\.\w+\([^()]*\))*?\.(?:max|length)\(\s*(\d+)"),
    (("js",), r"\b({name})\b\s*:\s*(?:z|[Jj]oi|[Yy]up)\.string\(\)(?:\.\w+\([^()]*\))*?\.(?:regex|matches|pattern)\(\s*/\^[^/]*\{(?:\d+,)?(\d+)\}\$/"),
    (("go",), r"\b({name})\s+\*?(?:string|\[\]byte)\s+`[^`]*\b(?:validate|binding):\"[^\"]*\b(?:len|max|lte)=(\d+)"),
    (("sql",), r"\b(?:octet_|char_|character_)?len(?:gth)?\(\s*[\"`\[]?({name})[\"`\]]?\s*\)\s*(?:<=|=|<)\s*(\d+)"),
    (("sql",), r"\b(?:octet_|char_|character_)?len(?:gth)?\(\s*[\"`\[]?({name})[\"`\]]?\s*\)\s*BETWEEN\s+\d+\s+AND\s+(\d+)"),
    (("js",), r"\b({name})\b\s*:\s*\{[^{}]*\bmax[lL]ength\s*:\s*(\d+)"),
]
# marshmallow, express-validator and TypeBox
INPUT_LIMITS += [
    (("python",), r"\b({name})\b\s*=\s*(?:\w+\.)*(?:Str|String)\((?:(?!fields\.).)*?\bLength\([^()]*?\b(?:max|equal)\s*=\s*(\d+)"), (("js",), r"\b(?:body|check|query|param|header)\(\s*['\"]({name})['\"][^;]*?\.isLength\(\s*\{[^{}]*\bmax\s*:\s*(\d+)"),
    (("js",), r"\b({name})\b\s*:\s*(?:t|Type)\.(?:Optional\(\s*(?:t|Type)\.)?String\(\s*\{[^{}]*\bmaxLength\s*:\s*(\d+)"),
]
# The same in an API schema: "signature": {"type": "string", "maxLength": 128}, or the YAML version over several lines
SCHEMA_LIMITS = {
    "json": r"\"(?P<name>{name})\"\s*:\s*\{(?:[^{}\"]|\"(?:\\.|[^\"\\])*\")*?\"maxLength\"\s*:\s*(?P<size>\d+)",
    "config": r"^(?P<indent>[ ]*)(?P<name>{name}):(?:[ ]*\{[^{}\n]*?|[ ]*\n(?P<child>(?P=indent)[ ]+)(?:[^ \n][^\n]*\n(?:(?P=child)[^\n]*\n)*?(?P=child))?)\bmaxLength:[ ]*(?P<size>\d+)",
}
# A curve list in YAML, one curve on each line
CURVE_LIST = re.compile(r"^[ ]*(?:-[ ]+)?(?:ecdh_?curves|curve_?preferences|curves):[ ]*\n(?P<items>(?:[ ]*-[ ]*['\"]?(?:X25519\w*|CurveP\d+|P-?\d{3}|secp\d+r1|prime256v1)['\"]?[ ]*(?:\n|$))+)", re.I | re.M)
# The size is above the field: @Column(length = 64) private String signature; in Java and Kotlin, or @Column({ length: 64 }) signature: string; in TypeORM
_ARGS = r"\([^()]*(?:\([^()]*\)[^()]*)*\)"
ANNOTATED = re.compile(rf"@(?P<by>Column|Size|Length|MaxLength)(?P<args>{_ARGS})(?:\s*@[\w.]+(?:{_ARGS})?)*\s*(?:(?:private|protected|public|final|static|readonly|lateinit|var|val|open|override)\s+)*"
                       r"(?:(?P<type>String|[bB]yte\s*\[\])\s+(?P<name>\w+)|(?P<name2>\w+)\s*[?!]?\s*:\s*(?P<type2>[sS]tring|ByteArray|Buffer))")
ATTRIBUTE = re.compile(r"\[(?:[\w., ()\"=]*,\s*)?(?:MaxLength|StringLength|Length)\((?:\d+,\s*)?(?P<size>\d+)[^\]]*\](?:\s*\[[^\]]*\])*\s*public\s+(?:required\s+|virtual\s+)*(?P<type>string|byte\[\])\??\s+(?P<name>\w+)")      # C#: [MaxLength(128)] public string Signature
# Entity Framework: .Property(x => x.Signature).IsRequired().HasMaxLength(128)
FLUENT = re.compile(r"\.Property(?:<(?P<type>[^>]+)>)?\(\s*(?:\w+\s*=>\s*\w+\.|\")(?P<name>\w+)\"?\s*\)(?:(?!\.Property\b)[^;]){0,300}?\.(?:HasMaxLength\(\s*|HasColumnType\(\s*\"(?:n?varchar|varbinary|n?char|binary)\()(?P<size>\d+)")
# NestJS: @MaxLength(128), or @Length(64, 128) with the smallest first. @Length(64) alone sets no upper limit.
ANNOTATED_PLAIN = {"MaxLength": re.compile(r"\(\s*(\d+)"), "Length": re.compile(r"\(\s*\d+\s*,\s*(\d+)")}
ANNOTATED_SIZE = re.compile(r"\b(?:length|max)\s*[:=]\s*['\"]?(\d+)|(?:char|binary)\((\d+)\)", re.I)
SEVERAL = re.compile(r"(?:sigs|signatures)\s*(?:\(\))?\s*(?:\)|\.(?:length|len|size|bytelength)\b)", re.I)      # len(signatures) is how many there are
# Words with "sig" in them that aren't signatures: assignments, insights, signals, signers, signup
NOT_SIG = re.compile(r"assign|design|insig|resign|signal|sigma|signer|sign_?(?:up|in|out|on)|signific|consign|sigint|sigterm|(?:method|function|event)_?sig", re.I)
LENGTH_CHECKS = {
    "python": r"\blen\(\s*(?:[\w.]+\(\s*)?(?:\w+\.)*\w*(?:sig|signature)\w*(?:\s*(?:,[^()]*)?\))?\s*\)\s*(?:==|!=|<=|>|(?:not\s+)?in\s*[(\[{])\s*(64|65|70|71|72|96|128|132|256|384|512)\b",
    "js": r"\b(?:\w*(?:sig|signature)\w*|from\([^()]*(?:sig|signature)[^()]*\))\.(?:length|byteLength)\s*(?:===?|!==?|<=|>)\s*(64|65|70|71|72|96|128|132|256|384|512)\b",
    "java": r"\b\w*(?:sig|signature)\w*(?:\(\))?\.(?:length(?:\(\))?|size)\s*(?:==|!=|<=|>)\s*(64|65|70|71|72|96|128|132|256|384|512)\b",
    "go": r"\blen\(\s*(?:\w+\.)*\w*(?:sig|signature)\w*\s*\)\s*(?:==|!=|<=|>)\s*(ed25519\.SignatureSize|64|65|70|71|72|96|128|132|256|384|512)\b",
}
LENGTH_CHECKS["rust"] = r"\b(?:\w+\.)*\w*(?:sig|signature)\w*(?:\(\))?\.len\(\)\s*(?:==|!=|<=|>)\s*(64|65|70|71|72|96|128|132|256|384|512)\b"
LENGTH_CHECKS["csharp"] = LENGTH_CHECKS["java"]      # .Length matches too, because capitals are ignored
# The same for a public key: if len(public_key) != 32. A list of keys is left out.
_KEY, _KEY_SIZES = r"(?:\w+\.)*\w*(?:public_?key|pub_?key)(?!s)\w*", r"(32|33|64|65|66|97|130|132|133)\b"
KEY_CHECKS = {lang: rf"(?<![\w.]){what}\s*(?:===?|!==?|<=|>|(?:not\s+)?in\s*[(\[{{])\s*{_KEY_SIZES}|(?<![\w.]){_KEY_SIZES}\s*(?:===?|!==?|>=|<)\s*{what}" for lang, what in {
    "python": rf"len\(\s*{_KEY}\s*\)", "go": rf"len\(\s*{_KEY}\s*\)", "js": rf"{_KEY}\.(?:length|byteLength)\b", "java": rf"{_KEY}(?:\(\))?\.length\b(?:\(\))?",
    "csharp": rf"{_KEY}\.Length\b", "rust": rf"{_KEY}(?:\(\))?\.len\(\)"}.items()}
# The length kept in a constant: SIGNATURE_LENGTH = 64
LENGTH_CONSTANT = re.compile(r"(?<![\w.])(\w*(?:sig|signature)_?(?:len|length|size|bytes))\s*(?::\s*\w+\s*)?=\s*(64|96|128|132|256|384|512)\b(?!\s*[*+<.])", re.I)
# The same checks with the number first: 64 != len(signature)
REVERSED_CHECKS = {lang: r"(?<![\w.])(64|65|70|71|72|96|128|132|256|384|512)\s*(?:===?|!==?|>=|<)\s*" + what for lang, what in {
    "python": r"len\(\s*(?:\w+\.)*\w*(?:sig|signature)\w*\s*\)", "go": r"len\(\s*(?:\w+\.)*\w*(?:sig|signature)\w*\s*\)",
    "js": r"(?:\w+\.)*\w*(?:sig|signature)\w*\.(?:length|byteLength)\b", "java": r"(?:\w+\.)*\w*(?:sig|signature)\w*(?:\(\))?\.length\b"}.items()}
REVERSED_CHECKS["rust"] = REVERSED_CHECKS["js"].replace(r"(?:length|byteLength)\b", r"len\(\)")
REVERSED_CHECKS["csharp"] = REVERSED_CHECKS["java"]
# r, s = sig[:32], sig[32:64]: takes an old signature apart into its two halves
_SIG = r"\b(?:\w+\.)*(?:\w*signature|\w*_sig|sig)(?:_?bytes)?"
HALVES = {"rust": _SIG + r"(?:\[\s*32\s*\.\.|\.split_at\(\s*32\s*\))", "python": _SIG + r"\[\s*32\s*:", "go": _SIG + r"\[\s*32\s*:", "js": _SIG + r"\.(?:slice|subarray|substring)\(\s*32\b"}
# The same in a signature written as hex, where each half is 64 characters: signature.slice(64, 128), or (66, 130) after an 0x
_HEX_ENDS = r"\(\s*(?:64\s*,\s*128|66\s*,\s*130)\s*\)"
HALVES["js"] += "|" + _SIG + r"\.(?:slice|substring)" + _HEX_ENDS
HALVES["python"] += "|" + _SIG + r"\[\s*(?:64\s*:\s*128|66\s*:\s*130)\s*\]"
HALVES["go"] += "|" + _SIG + r"\[\s*(?:64\s*:\s*128|66\s*:\s*130)\s*\]"
HALVES["java"] = r"\bcopyOfRange\(\s*" + _SIG + r"\s*,\s*32\b|" + _SIG + r"\.substring" + _HEX_ENDS
# sig, msg = data[:64], data[64:]: takes an old signature off the front of a message
_TAKEN = r"(?<![\w.])((?:\w*signature|\w*_sig|sig)(?:_?bytes)?)\b\s*(?:,\s*\w+\s*)*"
CUT_OUT = {"python": _TAKEN + r"=\s*[\w.]+\[\s*(?:0\s*)?:\s*(64)\s*\]|(?<!\w)(?:self\.)?" + _TAKEN.removeprefix(r"(?<![\w.])") + r"=\s*(?:await\s+)?(?![\w.]*hmac)[\w.]+\.read(?:exactly)?\(\s*(64)\s*\)", "go": _TAKEN + r":?=\s*[\w.]+\[\s*(?:0\s*)?:\s*(64)\s*\]", "js": _TAKEN + r"=\s*[\w.]+\.(?:slice|subarray)\(\s*0\s*,\s*(64)\s*\)"}
CUT_OUT["java"] = r"(?<![\w.])(?:\w*[sS]ignature|\w*[sS]ig)(?:[bB]ytes)?\s*=\s*(?:Arrays\.copyOf(?:Range)?\(\s*\w+\s*,\s*(?:0\s*,\s*)?|\w+\.copyOfRange\(\s*0\s*,\s*)(64)\s*\)"
# message, sig = data[:-64], data[-64:]: both at once
for _lang in ("python", "go"): CUT_OUT[_lang] += r"|(?<![\w.])\w+\s*,\s*(?:\w*signature|\w*_sig|sig)(?:_?bytes)?\s*:?=\s*[\w.]+\[\s*:[^\]]*\]\s*,\s*[\w.]+\[\s*(?:-|len\(\w+\)\s*-\s*)(64)\s*:\s*\]"
# signature = data[32:96], data[-64:] or data[i:i + 64]: the same from the middle or the end. The groups are where it starts, where it ends, and the size if it's written as i + 64
_SLICE = {"python go": r":?=\s*[\w.]+\[\s*(-?\w+)\s*:\s*(?:(\d+)|\2\s*\+\s*(64))?\s*\]", "js": r"=\s*[\w.]+\.(?:slice|subarray)\(\s*(-?\w+)\s*(?:,\s*(?:(\d+)|\2\s*\+\s*(64))\s*)?\)"}
CUT_FROM = {lang: _TAKEN + pattern for langs, pattern in _SLICE.items() for lang in langs.split()}
def cut_size(start: str, end: str | None, size: str | None) -> int:
    """How long the slice is, or 0 if the code doesn't say."""
    if size: return int(size)
    if end: return int(end) - int(start) if start.isdigit() else 0
    return -int(start) if re.fullmatch(r"-\d+", start) else 0
BUFFERS = {"rust": r"\btype\s+(\w*Sig(?:nature)?(?:Bytes)?)\s*=\s*\[u8;\s*(\d+)\s*\]|\b(\w*sig(?:nature)?)\s*(?::\s*&?(?:mut\s+)?\[u8;|=\s*\[0(?:u8)?;)\s*(\d+)\s*\]", "js": r"\b(\w*(?:[sS]ig|[sS]ignature)\w*)\s*=\s*(?:new\s+Uint8Array|Buffer\.alloc(?:Unsafe)?)\(\s*(\d+)\s*\)", "go": r"\b(\w*(?:[sS]ig|[sS]ignature)\w*)\s*(?:\s|:?=)\s*\[(\d+)\]byte|\b(\w*(?:[sS]ig|[sS]ignature)\w*)\s*:?=\s*make\(\[\]byte,\s*(\d+)\)", "java": r"\bbyte\s*\[\]\s*(\w*(?:[sS]ig|[sS]ignature)\w*)\s*=\s*new\s+byte\s*\[\s*(\d+)\s*\]|\b(\w*(?:[sS]ig|[sS]ignature)\w*)\s*(?::\s*ByteArray\s*)?=\s*ByteArray\(\s*(\d+)\s*\)"}
BUFFERS["csharp"] = BUFFERS["java"] + r"|\b(\w*(?:[sS]ig|[sS]ignature)\w*)\s*=\s*stackalloc\s+byte\[(\d+)\]"
# /^[0-9a-f]{128}$/ next to a signature. 64 hex characters is left out, because that's usually an HMAC.
FIXED_PATTERN = re.compile(r"\[((?:0-9|a-f|A-F|a-z|A-Z|\\?[-+/_=]|\\w|\\d)+)\]\{(86|87|88|96|128|130|132)\}")
RESPONSE_BUFFER = re.compile(r"^\s*(?:(?:proxy|fastcgi|uwsgi|scgi|grpc)_buffer_size\s+|['\"]?(?:nginx\.ingress\.kubernetes\.io/)?proxy-buffer-size['\"]?\s*:\s*['\"]?)(\d+)([km]?)['\"]?\s*(?:;|$)", re.I)      # nginx, and its settings in Kubernetes
HEADER_LIMITS = [r"\blarge_client_header_buffers\s+\d+\s+(\d+)([km]?)", r"max-http-(?:request-)?header-size\s*[:=]\s*['\"]?(\d+)\s*([km]?)", r"^\s*LimitRequestFieldSize\s+(\d+)()", r"maxHttpHeaderSize\s*=\s*\"(\d+)([km]?)\"", r"^\s*buffer-size\s*=\s*(\d+)()\s*$", r"^\s*large-client-header-buffers\s*:\s*['\"]?\d+\s+(\d+)([km]?)"]
HEADER_LIMITS_IN_CODE = {"python": r"^\s*limit_request_field_size\s*=\s*(\d+)\b(?!\s*[*<])", "js": r"\bmaxHeaderSize\s*:\s*(\d+)\b(?!\s*[*<])", "go": r"\bMaxHeaderBytes\s*[:=]\s*(\d+)\b(?!\s*[*<])"}
_SETS_COOKIE = r"(?:\bnew Cookie|Cookies\.Append|set_cookie|setCookie|res\.cookie|cookies\(?\)?\.set)\("
SETS_COOKIE = re.compile(_SETS_COOKIE, re.I)
COOKIE = re.compile(_SETS_COOKIE + r".*\b(?:\w*jwt\w*|(?:access|id|auth|session)_?token)\b", re.I)
