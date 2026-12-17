import hashlib
import os
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

SALT_SIZE = 16       # 128-bit random salt
NONCE_SIZE = 12      # 96-bit random nonce (standard for AES-GCM)
KEY_SIZE = 32        # 256-bit AES key
KDF_ITERATIONS = 480_000


def derive_key(password: str, salt: bytes) -> bytes:
    """Derive a 256-bit cryptographic key from a password and random salt."""
    if not password:
        raise ValueError("Password cannot be empty for key derivation.")

    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=salt,
        iterations=KDF_ITERATIONS,
    )
    return kdf.derive(password.encode("utf-8"))


def encrypt_payload(plaintext: bytes, password: str) -> bytes:
    """
    Encrypt raw bytes using AES-256-GCM.
    Output layout: [16-byte salt][12-byte nonce][ciphertext + 16-byte auth tag]
    """
    salt = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)
    key = derive_key(password, salt)

    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, plaintext, associated_data=None)
    return salt + nonce + ciphertext


def decrypt_payload(encrypted_blob: bytes, password: str) -> bytes:
    """
    Decrypt a blob produced by encrypt_payload().
    Raises ValueError if the password is wrong or the data was tampered with.
    """
    min_length = SALT_SIZE + NONCE_SIZE + 16  # 16 bytes is the AES-GCM tag size
    if len(encrypted_blob) < min_length:
        raise ValueError("Encrypted payload is too short or corrupted.")

    salt = encrypted_blob[:SALT_SIZE]
    nonce = encrypted_blob[SALT_SIZE : SALT_SIZE + NONCE_SIZE]
    ciphertext = encrypted_blob[SALT_SIZE + NONCE_SIZE :]

    key = derive_key(password, salt)
    aesgcm = AESGCM(key)

    try:
        return aesgcm.decrypt(nonce, ciphertext, associated_data=None)
    except InvalidTag as exc:
        raise ValueError("Decryption failed: invalid password or tampered data.") from exc


def generate_scattered_indices(
    total_slots: int,
    required_slots: int,
    password: str | None,
    salt: bytes,
) -> list[int]:
    """
    Deterministically scatter bit positions across a carrier using a CSPRNG
    (PBKDF2 seed -> SHAKE-256 byte stream -> partial Fisher-Yates shuffle).
    """
    if required_slots > total_slots:
        raise ValueError(
            f"Payload requires {required_slots} slots, but carrier only has {total_slots}."
        )
    if required_slots <= 0:
        return []

    secret = (password or "INFERIS_PUBLIC_SCATTER").encode("utf-8")
    seed = hashlib.pbkdf2_hmac("sha256", secret, salt, 100_000, dklen=32)

    # Generate 4 cryptographically random bytes per required slot
    random_stream = hashlib.shake_256(seed).digest(required_slots * 4)

    indices = list(range(total_slots))
    for i in range(required_slots):
        rand_int = int.from_bytes(random_stream[i * 4 : (i + 1) * 4], "big")
        j = i + (rand_int % (total_slots - i))
        indices[i], indices[j] = indices[j], indices[i]

    return indices[:required_slots]
    