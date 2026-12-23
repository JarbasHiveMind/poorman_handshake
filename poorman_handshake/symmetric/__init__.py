from poorman_handshake._text import encode_secret
from poorman_handshake.symmetric.utils import *
from poorman_handshake.symmetric.strength import (
    check_password_strength,
    WeakPasswordError,
    DEFAULT_MIN_BITS,
)
import hashlib
import warnings


class PasswordHandShake:
    """Password-based key agreement (legacy; **discouraged**).

    Refuses low-entropy, guessable passwords: the constructor raises
    :class:`WeakPasswordError` unless the password's estimated guess resistance
    reaches ``min_bits`` (default :data:`DEFAULT_MIN_BITS`). Pass ``min_bits=0``
    to disable the check.

    Not a PAKE — the on-wire verifier is an offline-crackable image of the
    password. Prefer :class:`poorman_handshake.noise.NoiseHandShake`
    (see docs/security.md).
    """

    def __init__(self, password, min_bits: float = DEFAULT_MIN_BITS):
        warnings.warn(
            "PasswordHandShake is not a PAKE: it sends a salted-hash verifier of "
            "the password that a passive observer can attack offline, and it has "
            "no forward secrecy. It is kept for HiveMind protocol v0-v2 "
            "interoperability; for new code use "
            "poorman_handshake.noise.NoiseHandShake, or only use this with a "
            "high-entropy shared secret (see docs/security.md).",
            DeprecationWarning,
            stacklevel=2,
        )
        check_password_strength(password, min_bits)
        self.password = password
        self.iv = None
        self.salt = None

    def generate_handshake(self):
        self.iv = generate_iv()
        return create_hsub(self.password, self.iv)

    def _is_own_iv(self, shake) -> bool:
        """True when ``shake`` carries the IV of this object's own envelope.

        A peer that does not know the password can send this object's envelope
        back: the hash over the same IV matches, and the salt (XOR of the two
        IVs) becomes all zero bytes. A genuine peer draws its own random IV.
        """
        return self.iv is not None and iv_from_hsub(shake) == self.iv

    def receive_handshake(self, shake):
        if self._is_own_iv(shake):
            raise ValueError("refusing a handshake that carries this side's own IV")
        self.salt = bytes(a ^ b for (a, b) in
                          zip(self.iv, iv_from_hsub(shake)))

    def receive_and_verify(self, shake):
        if self.verify(shake):
            self.receive_handshake(shake)
            return True
        return False

    def verify(self, shake):
        if self._is_own_iv(shake):
            return False
        if match_hsub(shake, self.password):
            return True
        return False

    @property
    def secret(self):
        dk = hashlib.pbkdf2_hmac('sha256', encode_secret(self.password, "password"),
                                 self.salt, 100000)
        return dk

