"""
core/crypto.py — AES-256-GCM encryption engine
"""
import os
import json
from datetime import datetime, timezone
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

SALT_SIZE   = 16
IV_SIZE     = 12
PBKDF2_ITER = 310_000


def derive_key(password: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm  = hashes.SHA256(),
        length     = 32,
        salt       = salt,
        iterations = PBKDF2_ITER,
    )
    return kdf.derive(password.encode("utf-8"))


def encrypt(password: str, payload: dict) -> bytes:
    salt      = os.urandom(SALT_SIZE)
    iv        = os.urandom(IV_SIZE)
    key       = derive_key(password, salt)
    plaintext = json.dumps(payload).encode("utf-8")
    aesgcm    = AESGCM(key)
    cipher    = aesgcm.encrypt(iv, plaintext, None)
    return salt + iv + cipher


def decrypt(password: str, blob: bytes) -> dict:
    if len(blob) < SALT_SIZE + IV_SIZE + 16:
        raise ValueError("Invalid payload — too short.")
    salt       = blob[:SALT_SIZE]
    iv         = blob[SALT_SIZE:SALT_SIZE + IV_SIZE]
    cipher     = blob[SALT_SIZE + IV_SIZE:]
    key        = derive_key(password, salt)
    aesgcm     = AESGCM(key)
    plaintext  = aesgcm.decrypt(iv, cipher, None)
    return json.loads(plaintext.decode("utf-8"))


def build_payload(message: str, expires_in_seconds=None) -> dict:
    expires_at = None
    if expires_in_seconds:
        expires_at = datetime.now(timezone.utc).timestamp() + expires_in_seconds
    return {"message": message, "expires_at": expires_at}


def check_expiry(payload: dict):
    expires_at = payload.get("expires_at")
    if not expires_at:
        return False, "∞  no expiry"
    now  = datetime.now(timezone.utc).timestamp()
    diff = expires_at - now
    if diff <= 0:
        ago = abs(diff)
        if ago < 3600:   return True, f"expired {int(ago//60)}m ago"
        elif ago < 86400:return True, f"expired {int(ago//3600)}h ago"
        else:            return True, f"expired {int(ago//86400)}d ago"
    else:
        if diff < 3600:   return False, f"⏱ expires in {int(diff//60)}m"
        elif diff < 86400:return False, f"⏱ expires in {int(diff//3600)}h"
        else:             return False, f"⏱ expires in {int(diff//86400)}d"
