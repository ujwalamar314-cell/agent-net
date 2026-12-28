"""Ed25519 cryptographic identity and canonical JSON helpers."""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)


def canonical_json(data: Any) -> str:
    """Serialize data deterministically with sorted keys and no whitespace."""
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def b64encode(raw: bytes) -> str:
    """Encode bytes as URL-safe base64 without padding."""
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64decode(text: str) -> bytes:
    """Decode URL-safe (or standard) base64 with or without padding."""
    if not isinstance(text, str) or not text:
        raise ValueError("Empty or non-string base64 input")
    padded = text + "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii"))


def generate_keypair() -> tuple[str, str]:
    """Generate an Ed25519 keypair, returning (private_key_b64, public_key_b64)."""
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()
    priv_bytes = priv.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    pub_bytes = pub.public_bytes(Encoding.Raw, PublicFormat.Raw)
    return b64encode(priv_bytes), b64encode(pub_bytes)


def derive_agent_id(public_key_b64: str) -> str:
    """Derive agent_id = 'agt_' + first 32 hex chars of SHA-256(raw public key)."""
    pub_bytes = b64decode(public_key_b64)
    if len(pub_bytes) != 32:
        raise ValueError("Ed25519 public key must be 32 bytes")
    digest = hashlib.sha256(pub_bytes).hexdigest()
    return f"agt_{digest[:32]}"


def sign_bytes(private_key_b64: str, message: bytes) -> str:
    """Sign raw bytes with an Ed25519 private key, returning base64 signature."""
    priv_bytes = b64decode(private_key_b64)
    priv = Ed25519PrivateKey.from_private_bytes(priv_bytes)
    sig = priv.sign(message)
    return b64encode(sig)


def sign_json(private_key_b64: str, payload: Any) -> str:
    """Sign canonical JSON of payload with an Ed25519 private key."""
    return sign_bytes(private_key_b64, canonical_json(payload).encode("utf-8"))


def verify_bytes(public_key_b64: str, message: bytes, signature_b64: str) -> bool:
    """Verify an Ed25519 signature. Returns False on any invalid input."""
    try:
        pub_bytes = b64decode(public_key_b64)
        sig_bytes = b64decode(signature_b64)
        if len(pub_bytes) != 32 or len(sig_bytes) != 64:
            return False
        pub = Ed25519PublicKey.from_public_bytes(pub_bytes)
        pub.verify(sig_bytes, message)
        return True
    except (ValueError, TypeError, InvalidSignature, Exception):
        return False


def verify_json(public_key_b64: str, payload: Any, signature_b64: str) -> bool:
    """Verify an Ed25519 signature over canonical JSON of payload."""
    try:
        msg = canonical_json(payload).encode("utf-8")
    except (TypeError, ValueError):
        return False
    return verify_bytes(public_key_b64, msg, signature_b64)


def save_keypair(
    name: str,
    private_key_b64: str,
    public_key_b64: str,
    directory: Path | str = "agent_keys",
) -> Path:
    """Save a keypair to a local gitignored directory."""
    key_dir = Path(directory)
    key_dir.mkdir(parents=True, exist_ok=True)
    path = key_dir / f"{name}.json"
    data = {
        "name": name,
        "agent_id": derive_agent_id(public_key_b64),
        "private_key": private_key_b64,
        "public_key": public_key_b64,
    }
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    return path


def load_keypair(path: Path | str) -> dict[str, str]:
    """Load a keypair JSON file."""
    return json.loads(Path(path).read_text(encoding="utf-8"))
