"""How big keys, signatures and ciphertexts are, in bytes. New sizes are from FIPS 203, 204 and 205."""
TODAY = {"RSA-2048 signature": 256, "ECDSA P-256 signature": 64, "Ed25519 signature": 64, "ECDSA P-256 public key": 65, "X25519 public key": 32}
SMALLEST = {"signature": 40, "public key": 32, "token": 40}      # a DSA-1024 signature, an Ed25519 key
ML_KEM_768 = {"public key": 1184, "ciphertext": 1088}
ML_DSA_65 = {"public key": 1952, "signature": 3309}
ML_DSA_44 = {"public key": 1312, "signature": 2420}
SLH_DSA_128S = {"public key": 32, "signature": 7856}


def base64(n: int) -> int:
    return -(-n // 3) * 4


def need(what: str, raw: bool = False) -> int:
    """Smallest column that holds the new value: in base64 for text, as it is for bytes. Assumes ML-DSA-65, NIST's middle security level."""
    if raw and what in ML_DSA_65: return ML_DSA_65[what]
    return {"signature": base64(ML_DSA_65["signature"]), "public key": base64(ML_DSA_65["public key"]),
            "token": base64(ML_DSA_65["signature"]) + 300}[what]       # 300 characters for a small header and payload
