# poorman_handshake documentation
<!-- agent-hint
covers: the reading order of the pages, the public names and the example scripts
source: poorman_handshake/__init__.py, examples/
generated: no
verify: python3 docs/check_examples.py
see: ../README.md
-->

`poorman_handshake` gives two peers a shared secret key over a channel that is not secure. The [README](../README.md) tells how to install it.

## Pages

| Page | What you get there |
| :--- | :--- |
| [Noise handshake](noise.md) | Run the handshake, keep and pin static keys, know the limits |
| [Password handshake](password.md) | Use `PasswordHandShake` and the password strength check |
| [RSA handshake](rsa.md) | Use `HandShake`, `HalfHandShake` and the RSA helper functions |
| [Protocol reference](protocol.md) | Message layouts, key derivation and constants |
| [Security](security.md) | What each handshake protects and what it does not |

## Public names

You can import each of these names from `poorman_handshake`.

<!-- table: public-names -->
| Name | What it is |
| :--- | :--- |
| `NoiseHandShake` | [Noise handshake](noise.md) class |
| `PasswordHandShake` | [Password handshake](password.md) class |
| `HandShake` | [RSA handshake](rsa.md) class, both peers give key material |
| `HalfHandShake` | [RSA handshake](rsa.md) class, the sender gives the key |
| `InvalidSignatureError` | Error for an RSA handshake message with a bad signature |
| `check_password_strength` | Function that refuses a weak password |
| `password_bits` | Function that estimates the strength of a password |
| `WeakPasswordError` | Error for a weak password |
| `DEFAULT_MIN_BITS` | Default strength limit in bits |

## Example scripts

| Script | What it shows |
| :--- | :--- |
| [noise_handshake.py](../examples/noise_handshake.py) | `XXpsk2`, both peers learn the other static key |
| [noise_kk.py](../examples/noise_kk.py) | `KKpsk0` with static keys that both peers hold |
| [simple_handshake.py](../examples/simple_handshake.py) | RSA handshake with temporary keys |
| [static_handshake.py](../examples/static_handshake.py) | RSA handshake with keys in files |
| [tofu_handshake.py](../examples/tofu_handshake.py) | RSA handshake that trusts the first key it sees |
| [half_handshake.py](../examples/half_handshake.py) | One-way RSA handshake |
| [simple_mitm.py](../examples/simple_mitm.py), [static_mitm.py](../examples/static_mitm.py), [tofu_mitm.py](../examples/tofu_mitm.py) | What an attacker in the middle can and cannot do |

Some scripts write key files in the current directory.
