"""Tests for Step 1: Ed25519 cryptographic identity and canonical JSON."""

from __future__ import annotations

import re

from agentnet.crypto import (
    canonical_json,
    derive_agent_id,
    generate_keypair,
    load_keypair,
    save_keypair,
    sign_bytes,
    sign_json,
    verify_bytes,
    verify_json,
)


def test_valid_signature_passes():
    priv, pub = generate_keypair()
    msg = b"hello agentnet"
    sig = sign_bytes(priv, msg)
    assert verify_bytes(pub, msg, sig) is True


def test_changed_message_fails():
    priv, pub = generate_keypair()
    sig = sign_bytes(priv, b"original message")
    assert verify_bytes(pub, b"tampered message", sig) is False


def test_wrong_key_fails():
    priv1, _pub1 = generate_keypair()
    _priv2, pub2 = generate_keypair()
    msg = b"signed by key 1"
    sig = sign_bytes(priv1, msg)
    assert verify_bytes(pub2, msg, sig) is False


def test_garbage_inputs_fail_without_crashing():
    priv, pub = generate_keypair()
    sig = sign_bytes(priv, b"data")
    assert verify_bytes("not-base64!!!", b"data", sig) is False
    assert verify_bytes(pub, b"data", "not-base64!!!") is False
    assert verify_bytes("", b"data", sig) is False
    assert verify_bytes(pub, b"data", "") is False
    assert verify_bytes("AAAA", b"data", sig) is False
    assert verify_bytes(pub, b"data", "AAAA") is False
    assert verify_bytes(None, b"data", sig) is False  # type: ignore[arg-type]
    assert verify_bytes(pub, b"data", None) is False  # type: ignore[arg-type]


def test_agent_id_derivation_and_canonical_json():
    _priv, pub = generate_keypair()
    aid = derive_agent_id(pub)
    assert re.fullmatch(r"agt_[0-9a-f]{32}", aid)
    assert derive_agent_id(pub) == aid

    a = canonical_json({"b": 1, "a": [3, 2]})
    b = canonical_json({"a": [3, 2], "b": 1})
    assert a == b == '{"a":[3,2],"b":1}'


def test_sign_and_verify_json():
    priv, pub = generate_keypair()
    payload = {"z": 9, "a": "ok"}
    sig = sign_json(priv, payload)
    assert verify_json(pub, {"a": "ok", "z": 9}, sig) is True
    assert verify_json(pub, {"a": "no", "z": 9}, sig) is False


def test_save_and_load_keypair(tmp_path):
    priv, pub = generate_keypair()
    path = save_keypair("cleaner", priv, pub, directory=tmp_path)
    loaded = load_keypair(path)
    assert loaded["private_key"] == priv
    assert loaded["public_key"] == pub
    assert loaded["agent_id"] == derive_agent_id(pub)
