"""Signs receipts so a customer can prove they're genuine."""
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey


def sign(key, receipt: bytes) -> bytes:
    return key.sign(receipt, ec.ECDSA(hashes.SHA256()))


def check(key, receipt: bytes, signature: bytes) -> bool:
    if len(signature) > 72:
        raise ValueError("signature is too long")
    key.verify(signature, receipt, ec.ECDSA(hashes.SHA256()))
    return True


def shared_secret(their_public_key) -> bytes:
    return X25519PrivateKey.generate().exchange(their_public_key)
