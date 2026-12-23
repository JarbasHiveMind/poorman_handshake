"""An error for a secret that is not valid UTF-8 holds no part of the secret.

Python keeps an invalid byte of a command line or an environment variable as a
surrogate. Its ``UnicodeEncodeError`` holds the whole text that it can not encode.
"""
import traceback

import pytest
from Cryptodome.PublicKey import RSA

from poorman_handshake import NoiseHandShake, PasswordHandShake
from poorman_handshake.asymmetric.utils import (
    decrypt_RSA, export_RSA_key, hybrid_decrypt_RSA, sign_RSA)
from poorman_handshake.noise import derive_psk
from poorman_handshake.symmetric.utils import create_hsub, match_hsub

SECRET = "correct horse"
PASSWORD = SECRET + " \udcff battery staple"


def _handshake_secret():
    shake = PasswordHandShake(PASSWORD, min_bits=0)
    shake.salt = b"0" * 8
    return shake.secret


@pytest.mark.parametrize("call", [
    lambda: derive_psk(PASSWORD),
    lambda: NoiseHandShake(initiator=True, password=PASSWORD),
    lambda: create_hsub(PASSWORD),
    lambda: match_hsub("ab" * 24, PASSWORD),
    lambda: PasswordHandShake(PASSWORD, min_bits=0).generate_handshake(),
    lambda: PasswordHandShake(PASSWORD, min_bits=0).receive_and_verify("ab" * 24),
    _handshake_secret,
], ids=["derive_psk", "NoiseHandShake", "create_hsub", "match_hsub",
        "generate_handshake", "receive_and_verify", "secret"])
def test_password(call):
    _assert_no_secret(call, SECRET)


@pytest.mark.parametrize("call", [
    lambda key, path: export_RSA_key(key, path),
    lambda key, path: sign_RSA(key, "message"),
    lambda key, path: decrypt_RSA(key, b"0" * 128),
    lambda key, path: hybrid_decrypt_RSA(key, b"0" * 256),
], ids=["export_RSA_key", "sign_RSA", "decrypt_RSA", "hybrid_decrypt_RSA"])
def test_private_key(call, tmp_path):
    key = RSA.generate(1024).export_key().decode("utf-8") + "\udcff"
    path = tmp_path / "key.pem"
    _assert_no_secret(lambda: call(key, str(path)), key.splitlines()[1])
    assert not path.exists()


def _assert_no_secret(call, secret):
    with pytest.raises(ValueError, match="not valid UTF-8") as caught:
        call()
    error = caught.value
    assert secret not in repr(error)
    assert error.__cause__ is None and error.__context__ is None
    assert secret not in "".join(traceback.format_exception(error))


def test_text_outside_ascii_is_accepted():
    password = "\u00e7\U0001f41d correct horse"
    assert derive_psk(password) == derive_psk(password.encode("utf-8"))
    assert match_hsub(create_hsub(password), password)
