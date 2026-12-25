# Poor Man's Handshake
<!-- agent-hint
covers: what poorman_handshake does, how to install it and one Noise handshake example
source: poorman_handshake/__init__.py, poorman_handshake/noise/__init__.py, pyproject.toml
generated: no
verify: python3 docs/check_examples.py
see: docs/index.md
-->

`poorman_handshake` is a Python library that gives two peers a shared secret key over a channel that is not secure. [HiveMind](https://github.com/JarbasHiveMind) uses it between hivemind-core and its satellites and clients.

## Install

```bash
uv pip install --prerelease=allow poorman_handshake
```

`--prerelease=allow` is necessary because `NoiseHandShake` and the password strength check are in prereleases, not in the stable release.

The HiveMind packages declare this library as a dependency. To run HiveMind, you do not install it separately.

## Example

This program runs a Noise handshake between two peers in one process. Then one peer encrypts a message and the other peer decrypts it.

```python
import secrets

from poorman_handshake import NoiseHandShake

password = secrets.token_hex(32)  # give both peers the same value
alice = NoiseHandShake(initiator=True, password=password, node_id="server-01")
bob = NoiseHandShake(initiator=False, password=password, node_id="server-01")

bob.read_message(alice.write_message())
alice.read_message(bob.write_message())
bob.read_message(alice.write_message())

print(bob.decrypt(alice.encrypt(b"only once")))
```

```text
b'only once'
```

In a real program, each peer holds one object and sends the message bytes over your transport.

## Choose a class

| Class | Use it for |
| :--- | :--- |
| `NoiseHandShake` | All work that does not need an older peer. It is the key exchange of HiveMind protocol v3. |
| `PasswordHandShake` | Peers that use the password handshake of HiveMind protocol v1 or v2. |
| `HandShake`, `HalfHandShake` | Peers that use an RSA key exchange. |

`PasswordHandShake` and the RSA classes have no forward secrecy, and they emit a `DeprecationWarning`. Read the [security page](docs/security.md) before you use one of them.

## Documentation

| Page | What you get there |
| :--- | :--- |
| [Noise handshake](docs/noise.md) | Run the handshake, keep and pin static keys, know the limits |
| [Password handshake](docs/password.md) | Use `PasswordHandShake` and the password strength check |
| [RSA handshake](docs/rsa.md) | Use `HandShake`, `HalfHandShake` and the RSA helper functions |
| [Protocol reference](docs/protocol.md) | Message layouts, key derivation and constants |
| [Security](docs/security.md) | What each handshake protects and what it does not |
| [HiveMind security manual](https://jarbashivemind.github.io/HiveMind-community-docs/concepts/security/) | How hivemind-core and its satellites use credentials and the handshake |

## License

Apache License 2.0. See [LICENSE.md](LICENSE.md).
