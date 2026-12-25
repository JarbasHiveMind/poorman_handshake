"""Tests for asymmetric encryption utilities (RSA operations)."""
import tempfile
import os
import stat
import pytest
from Cryptodome.PublicKey import RSA
from poorman_handshake.asymmetric.utils import (
    encrypt_RSA,
    decrypt_RSA,
    sign_RSA,
    verify_RSA,
    create_RSA_key,
    load_RSA_key,
    export_RSA_key,
    hybrid_encrypt_RSA,
    hybrid_decrypt_RSA,
)


def test_create_rsa_key():
    """Test RSA key generation."""
    pub, sec = create_RSA_key()

    assert isinstance(pub, str)
    assert isinstance(sec, str)
    assert "BEGIN PUBLIC KEY" in pub
    assert "BEGIN RSA PRIVATE KEY" in sec


def test_encrypt_decrypt_rsa():
    """Test RSA encryption and decryption."""
    pub, sec = create_RSA_key()
    plaintext = b"secret message"

    ciphertext = encrypt_RSA(pub, plaintext)
    assert isinstance(ciphertext, bytes)
    assert ciphertext != plaintext

    decrypted = decrypt_RSA(sec, ciphertext)
    assert decrypted == plaintext


def test_encrypt_decrypt_string():
    """Test RSA encryption with string input."""
    pub, sec = create_RSA_key()
    plaintext = "secret message"

    ciphertext = encrypt_RSA(pub, plaintext)
    decrypted = decrypt_RSA(sec, ciphertext).decode("utf-8")

    assert decrypted == plaintext


def test_sign_verify_rsa():
    """Test RSA signing and verification."""
    pub, sec = create_RSA_key()
    message = b"important message"

    signature = sign_RSA(sec, message)
    assert isinstance(signature, bytes)
    assert len(signature) > 0

    # Should verify correctly
    assert verify_RSA(pub, message, signature)


def test_verify_wrong_signature():
    """Test that wrong signatures fail verification."""
    pub, sec = create_RSA_key()
    message = b"important"

    signature = sign_RSA(sec, message)
    # Tamper with signature
    bad_signature = bytes([b ^ 0xFF for b in signature[:10]]) + signature[10:]

    assert not verify_RSA(pub, message, bad_signature)


def test_export_load_rsa_key():
    """Test exporting and loading RSA keys."""
    with tempfile.TemporaryDirectory() as tmpdir:
        key_path = os.path.join(tmpdir, "test.pem")
        pub, sec = create_RSA_key()

        # Export private key
        export_RSA_key(sec, key_path)
        assert os.path.exists(key_path)

        # Load and verify
        loaded_key = load_RSA_key(key_path)
        assert loaded_key.has_private()


def test_export_rsa_key_writes_a_private_key_owner_only(tmp_path):
    previous = os.umask(0o022)
    try:
        _public, secret = create_RSA_key()
        path = str(tmp_path / "key.pem")
        export_RSA_key(secret, path)
    finally:
        os.umask(previous)
    mode = stat.S_IMODE(os.stat(path).st_mode)
    assert mode & 0o077 == 0, f"private key mode {mode:o} readable by group or others"


def test_export_rsa_key_writes_private_key_bytes_owner_only(tmp_path):
    previous = os.umask(0o022)
    try:
        _public, secret = create_RSA_key()
        path = str(tmp_path / "key.pem")
        export_RSA_key(secret.encode("utf-8"), path)
    finally:
        os.umask(previous)
    mode = stat.S_IMODE(os.stat(path).st_mode)
    assert mode & 0o077 == 0, f"private key mode {mode:o} readable by group or others"


def test_export_rsa_key_writes_rsa_private_key_object_owner_only(tmp_path):
    previous = os.umask(0o022)
    try:
        _public, secret = create_RSA_key()
        path = str(tmp_path / "key.pem")
        export_RSA_key(RSA.import_key(secret), path)
    finally:
        os.umask(previous)
    mode = stat.S_IMODE(os.stat(path).st_mode)
    assert mode & 0o077 == 0, f"private key mode {mode:o} readable by group or others"


def test_export_rsa_key_writes_an_encrypted_pem_owner_only(tmp_path):
    key = RSA.generate(2048).export_key(format="PEM", passphrase="secret")
    path = tmp_path / "key.pem"
    previous = os.umask(0o022)
    try:
        export_RSA_key(key, str(path))
    finally:
        os.umask(previous)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert path.read_bytes() == key


def test_export_rsa_key_writes_a_der_private_key_owner_only(tmp_path):
    key = RSA.generate(2048).export_key(format="DER")
    path = tmp_path / "key.der"
    previous = os.umask(0o022)
    try:
        export_RSA_key(key, str(path))
    finally:
        os.umask(previous)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert path.read_bytes() == key


def test_export_rsa_key_creates_a_private_key_file_owner_only(
        tmp_path, monkeypatch):
    _public, secret = create_RSA_key()
    path = tmp_path / "key.pem"
    # without fchmod, the file keeps the mode that it was created with
    monkeypatch.setattr(os, "fchmod", lambda fd, mode: None)
    previous = os.umask(0o022)
    try:
        export_RSA_key(secret, str(path))
    finally:
        os.umask(previous)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_export_rsa_key_tightens_an_existing_file(tmp_path):
    _public, secret = create_RSA_key()
    path = tmp_path / "key.pem"
    path.write_text("old key")
    path.chmod(0o644)

    export_RSA_key(secret, str(path))

    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert path.read_text() == secret


def test_export_rsa_key_keeps_the_old_file_when_the_mode_cannot_be_set(
        tmp_path, monkeypatch):
    _public, secret = create_RSA_key()
    path = tmp_path / "key.pem"
    path.write_bytes(b"old key")

    def refuse(fd, mode):
        raise PermissionError("not the owner")

    monkeypatch.setattr(os, "fchmod", refuse)
    with pytest.raises(PermissionError):
        export_RSA_key(secret, str(path))

    assert path.read_bytes() == b"old key"


def test_export_rsa_key_leaves_no_bytes_of_a_longer_file(tmp_path):
    _public, secret = create_RSA_key()
    path = tmp_path / "key.pem"
    path.write_bytes(b"x" * 10000)

    export_RSA_key(secret, str(path))

    assert path.read_bytes() == secret.encode("utf-8")


def test_export_rsa_key_keeps_public_key_default_permissions(tmp_path):
    previous = os.umask(0o022)
    try:
        public, _secret = create_RSA_key()
        path = str(tmp_path / "public.pem")
        export_RSA_key(public, path)
    finally:
        os.umask(previous)
    mode = stat.S_IMODE(os.stat(path).st_mode)
    assert mode & 0o077 != 0


def test_hybrid_encrypt_decrypt():
    """Test hybrid RSA+AES-GCM encryption for large payloads."""
    pub, sec = create_RSA_key()
    # Plaintext larger than RSA can handle directly
    plaintext = b"This is a much longer message that exceeds RSA plaintext limit" * 10

    ciphertext = hybrid_encrypt_RSA(pub, plaintext)
    assert isinstance(ciphertext, bytes)
    assert len(ciphertext) > 0

    decrypted = hybrid_decrypt_RSA(sec, ciphertext)
    assert decrypted == plaintext


def test_hybrid_encrypt_string():
    """Test hybrid encryption with string input."""
    pub, sec = create_RSA_key()
    plaintext = "test message for hybrid"

    ciphertext = hybrid_encrypt_RSA(pub, plaintext)
    decrypted = hybrid_decrypt_RSA(sec, ciphertext).decode("utf-8")

    assert decrypted == plaintext


def test_hybrid_tamper_detection():
    """Test that hybrid encryption detects tampering."""
    pub, sec = create_RSA_key()
    plaintext = b"important data"

    ciphertext = hybrid_encrypt_RSA(pub, plaintext)
    # Tamper with the ciphertext
    tampered = bytes([b ^ 0xFF for b in ciphertext[:20]]) + ciphertext[20:]

    # Should raise an exception due to failed authentication tag
    with pytest.raises(Exception):  # ValueError or struct.error
        hybrid_decrypt_RSA(sec, tampered)


def test_sign_verify_string():
    """Test signing and verifying with string message."""
    pub, sec = create_RSA_key()
    message = "test message"

    signature = sign_RSA(sec, message)
    assert verify_RSA(pub, message, signature)



# --- load_RSA_key memoization -------------------------------------------
# RSA.import_key runs a full consistency check on private keys (~100ms on
# constrained hosts) and servers construct a HandShake per client connection
# from one identity file -- a connection storm re-paid that cost per client.

def test_rsa_key_cache_repeat_loads_share_object(tmp_path):
    # create_RSA_key returns (public, private); bind the PRIVATE key so the
    # consistency-check path this cache optimizes is what gets exercised
    from poorman_handshake.asymmetric.utils import load_RSA_key, create_RSA_key
    _, priv = create_RSA_key()
    path = tmp_path / "id.pem"
    path.write_text(priv)
    first = load_RSA_key(str(path))
    assert first.has_private()
    assert load_RSA_key(str(path)) is first, \
        "unchanged content must serve the cached key"


def test_rsa_key_cache_rewritten_file_reloads(tmp_path):
    from poorman_handshake.asymmetric.utils import load_RSA_key, create_RSA_key
    _, priv1 = create_RSA_key()
    _, priv2 = create_RSA_key()
    path = tmp_path / "id.pem"
    path.write_text(priv1)
    first = load_RSA_key(str(path))
    # content-digest validation: a rewrite is detected deterministically,
    # independent of filesystem timestamp resolution
    path.write_text(priv2)
    second = load_RSA_key(str(path))
    assert second is not first, "rewritten key content must reload"
    assert first.n != second.n


def test_rsa_key_cache_missing_file_still_raises():
    from poorman_handshake.asymmetric.utils import load_RSA_key
    with pytest.raises(OSError):
        load_RSA_key("/nonexistent/key.pem")
