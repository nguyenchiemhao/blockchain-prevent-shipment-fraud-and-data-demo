import base64
import hashlib
from typing import Union

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa


TextLike = Union[str, bytes]


def generate_fernet_key() -> str:
    return Fernet.generate_key().decode("utf-8")


def encrypt_text(plaintext: str, key: str) -> str:
    fernet = Fernet(_normalize_fernet_key(key))
    return fernet.encrypt(plaintext.encode("utf-8")).decode("utf-8")


def decrypt_text(ciphertext: str, key: str) -> str:
    fernet = Fernet(_normalize_fernet_key(key))
    try:
        return fernet.decrypt(ciphertext.encode("utf-8")).decode("utf-8")
    except InvalidToken as exc:
        raise ValueError("Invalid decryption key or corrupted ciphertext") from exc


def generate_rsa_key_pair() -> dict:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()

    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")

    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")

    return {"private_key": private_pem, "public_key": public_pem}


def sign_message(private_key_pem: str, message: str) -> str:
    private_key = serialization.load_pem_private_key(
        private_key_pem.encode("utf-8"),
        password=None,
    )
    signature = private_key.sign(
        message.encode("utf-8"),
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH,
        ),
        hashes.SHA256(),
    )
    return signature.hex()


def verify_signature(public_key_pem: str, message: str, signature_hex: str) -> bool:
    try:
        public_key = serialization.load_pem_public_key(public_key_pem.encode("utf-8"))
        public_key.verify(
            bytes.fromhex(signature_hex),
            message.encode("utf-8"),
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )
        return True
    except Exception:
        return False


def sha256_hash(value: TextLike) -> str:
    raw_value = value if isinstance(value, bytes) else value.encode("utf-8")
    return hashlib.sha256(raw_value).hexdigest()


def build_transaction_message(
    sender: str,
    receiver: str,
    encrypted_payload: str,
    order_id: str,
    status: str,
    order_hash: str,
) -> str:
    return "|".join(
        [
            sender.strip(),
            receiver.strip(),
            encrypted_payload.strip(),
            order_id.strip(),
            status.strip(),
            order_hash.strip(),
        ]
    )


def _normalize_fernet_key(key: str) -> bytes:
    key = key.strip()
    try:
        decoded = base64.urlsafe_b64decode(key.encode("utf-8"))
    except Exception as exc:
        raise ValueError("Fernet key must be URL-safe base64") from exc

    if len(decoded) != 32:
        raise ValueError("Fernet key must decode to 32 bytes")
    return key.encode("utf-8")
