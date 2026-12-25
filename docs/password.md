# Password handshake
<!-- agent-hint
covers: how to use PasswordHandShake and the password strength check
source: poorman_handshake/symmetric/__init__.py, poorman_handshake/symmetric/strength.py, tests/test_password_handshake.py, tests/test_password_strength.py
generated: no
verify: python3 docs/check_examples.py
see: protocol.md, security.md
-->

This page shows `PasswordHandShake`, which derives a key from a password that both peers hold. It is for peers that use the password handshake of HiveMind protocol v1 or v2. For other work, use the [Noise handshake](noise.md).

## Example

```python
import secrets
from secrets import compare_digest

from poorman_handshake import PasswordHandShake

password = secrets.token_hex(32)  # give both peers the same value
alice = PasswordHandShake(password)
bob = PasswordHandShake(password)

alice_shake = alice.generate_handshake()
bob_shake = bob.generate_handshake()

assert alice.receive_and_verify(bob_shake)
assert bob.receive_and_verify(alice_shake)
assert compare_digest(alice.secret, bob.secret)
```

## Steps

1. Make one object on each peer with the same password. The password is a `str`.
2. Call `generate_handshake` one time on each peer, and send the result to the other peer.
3. Call `receive_and_verify` with the message of the peer. A `False` result means that the message was refused.
4. Read `secret` and use it as the key of an authenticated cipher.

Call `generate_handshake` before `receive_and_verify`. Treat the peer as authenticated only after data from it decrypts with the key.

`verify` and `receive_and_verify` return `False` for a message that carries the IV of the same object. `receive_handshake` raises `ValueError` for it.

The messages of this class let a listener test password guesses offline. Use a long random password. The [security page](security.md#password-handshake) explains this.

## Password strength

The constructor refuses a password that is easy to guess. It uses [zxcvbn](https://github.com/dropbox/zxcvbn) to estimate the strength and raises `WeakPasswordError`, which is a `ValueError`. You can run the same check in your own program.

```python
from poorman_handshake import WeakPasswordError, check_password_strength

try:
    check_password_strength("Password123!")
except WeakPasswordError:
    print("refused")
```

```text
refused
```

The limit is `DEFAULT_MIN_BITS`, 40 bits. Pass `min_bits` to change it. A value of 0 turns the check off. The estimate reads the first 72 characters of the password. The handshake uses the full password.

## Errors

| Condition | Result |
| :--- | :--- |
| The password is weak or empty | The constructor raises `WeakPasswordError` |
| The password is not valid UTF-8 text | The method that encodes it raises `ValueError`. The error text does not contain the password |
| The message does not match the password | `receive_and_verify` returns `False` |

## Members

<!-- table: password-members -->
| Member | What it does |
| :--- | :--- |
| `PasswordHandShake(password, min_bits=DEFAULT_MIN_BITS)` | Checks the password and makes the object |
| `generate_handshake()` | Returns the message for the peer as hex text |
| `verify(shake)` | Tells if a message matches the password |
| `receive_handshake(shake)` | Takes the IV of the peer and makes the salt. It does not check the password |
| `receive_and_verify(shake)` | Runs `verify`, then `receive_handshake`. Returns `True` or `False` |
| `secret` | 32-byte key. Read it after an accepted message |
| `check_password_strength(password, min_bits=DEFAULT_MIN_BITS)` | Raises `WeakPasswordError` for a weak password |
| `password_bits(password)` | Returns the estimated strength in bits |

---
[← Prev](noise.md) · [Home](index.md) · [Next →](rsa.md)
