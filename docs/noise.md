# Noise handshake
<!-- agent-hint
covers: how to use NoiseHandShake and derive_psk, their limits and their public members
source: poorman_handshake/noise/__init__.py, tests/test_noise_handshake.py
generated: no
verify: python3 docs/check_examples.py
see: protocol.md, security.md
-->

This page shows how to run `NoiseHandShake` between two peers. Both peers hold the same password or the same 32-byte pre-shared key.

## Example

```python
import secrets

from poorman_handshake import NoiseHandShake

password = secrets.token_hex(32)  # give both peers the same value
alice = NoiseHandShake(initiator=True, password=password, node_id="server-01")
bob = NoiseHandShake(initiator=False, password=password, node_id="server-01")

bob.read_message(alice.write_message())  # message 1
alice.read_message(bob.write_message())  # message 2
bob.read_message(alice.write_message())  # message 3

assert alice.handshake_finished and bob.handshake_finished
assert alice.remote_pubkey == bob.pubkey_bytes
assert bob.remote_pubkey == alice.pubkey_bytes
assert alice.handshake_hash == bob.handshake_hash

assert bob.decrypt(alice.encrypt(b"only once")) == b"only once"
```

## Steps

1. Make one object on each peer. Set `initiator=True` on the peer that sends the first message.
2. Give both peers the same `password` and `node_id`. In HiveMind, `node_id` is the ID of the server.
3. Send the bytes from `write_message` to the peer, and give them to its `read_message`. Do this in turns until `handshake_finished` is `True` on both sides.
4. Compare `remote_pubkey` with the key that you stored for this peer.
5. Send data with `encrypt` and read it with `decrypt`. After the handshake, `write_message` and `read_message` raise an exception.

`read_message` raises an exception when the password, the pre-shared key, the prologue or the `KKpsk0` static key does not agree. It also raises when a message was changed. After an exception, discard both objects and start again.

`write_message(payload)` can carry data with a handshake message. The `read_message` call of the peer returns it. The payload of the first `XXpsk2` message is not confidential.

## Keep a static key

Without `path`, each object makes a temporary X25519 static key. With `path`, the object loads the key from the file. When the file does not exist, it makes a key and saves it.

```python
server = NoiseHandShake(initiator=False, password=password, node_id="server-01",
                        path="server_noise.key")
```

The file holds the private key as hex text. The library writes it with owner-only permissions (0600). Windows gets no owner-only protection from this mode. The directory of the file must exist.

## Pin the peer key

In the `XXpsk2` pattern, each peer learns the static key of the other. The library does not compare this key with a stored one. Your program must store it and compare it.

```python
def check_pin(handshake, pinned):
    if handshake.remote_pubkey != pinned:
        raise ValueError("the static key of the peer changed")
```

## Use keys that both peers hold

When each peer holds the static public key of the other, pass it as `remote_pubkey`. The object then uses the two-message `KKpsk0` pattern. The value is 32 bytes or the hex text from `pubkey`.

```python
import secrets

from poorman_handshake import NoiseHandShake
from poorman_handshake.noise import derive_psk

psk = derive_psk(secrets.token_hex(32), node_id="server-01")

# Each peer makes its static key one time and gives the public key to the other.
alice_pub = NoiseHandShake(initiator=True, psk=psk, path="alice_noise.key").pubkey
bob_pub = NoiseHandShake(initiator=False, psk=psk, path="bob_noise.key").pubkey

alice = NoiseHandShake(initiator=True, psk=psk, path="alice_noise.key", remote_pubkey=bob_pub)
bob = NoiseHandShake(initiator=False, psk=psk, path="bob_noise.key", remote_pubkey=alice_pub)

bob.read_message(alice.write_message())  # message 1
alice.read_message(bob.write_message())  # message 2

assert bob.decrypt(alice.encrypt(b"kk!")) == b"kk!"
```

## Bind the negotiation

Peers often agree on a protocol version or a cipher list before the handshake. Pass those bytes as `prologue` on both sides. The handshake fails when the two values are different.

```python
alice = NoiseHandShake(initiator=True, password=password, prologue=b"version=3")
```

## Derive the key one time

`derive_psk` runs argon2id with 64 MiB of memory. A peer that connects often can derive the key one time and pass it as `psk`. When you give `psk`, the object ignores `password`.

The salt of the key is `SHA-256(node_id)`. Without `node_id`, the salt is a fixed public constant, so give `node_id`.

## Limits

- Use a long random password. `NoiseHandShake` does not check the strength of the password. Call [check_password_strength](password.md#password-strength) if a person chooses the password.
- `encrypt` and `decrypt` accept `bytes` only. A `bytearray`, such as the result of `read_message`, raises an exception.
- One transport message holds at most 65519 bytes of data. The library does not split longer data.
- Messages must arrive in order. A replayed message raises `NoiseInvalidMessage`. After a lost message, the later messages do not decrypt.

## Constructor

<!-- table: noise-constructor -->
| Parameter | Default | Effect |
| :--- | :--- | :--- |
| `initiator` | required | `True` for the peer that sends the first message |
| `path` | `None` | File for the static private key |
| `password` | `None` | Shared password. Give `password` or `psk` |
| `node_id` | `None` | Salt input for the key derivation |
| `psk` | `None` | Pre-shared key of 32 bytes |
| `remote_pubkey` | `None` | Static public key of the peer. Selects `KKpsk0` |
| `prologue` | `b''` | Bytes that both peers must hold before the handshake |
| `pattern` | `None` | Full Noise protocol name, in place of the automatic choice |

## Members

<!-- table: noise-members -->
| Member | What it does |
| :--- | :--- |
| `write_message(payload=b'')` | Makes the next handshake message |
| `read_message(data)` | Reads a handshake message and returns its payload |
| `handshake_finished` | `True` when the transport keys exist |
| `complete` | The same as `handshake_finished` |
| `encrypt(data)` | Encrypts a transport message |
| `decrypt(data)` | Decrypts a transport message |
| `split()` | Returns the send and receive `CipherState` objects. Raises `RuntimeError` before the handshake is finished |
| `handshake_hash` | 32-byte hash of the handshake, or `None` before the end. Both peers get the same value |
| `pubkey` | Own static public key as hex text |
| `pubkey_bytes` | Own static public key as 32 bytes |
| `remote_pubkey` | Static public key of the peer, or `None` before it is known |
| `load_private(path)` | Loads a static private key from a file |
| `export_private_key(path)` | Saves the static private key to a file |
| `derive_psk(password, node_id=None, salt=None)` | Module function in `poorman_handshake.noise`. Returns the 32-byte key |

---
[Home](index.md) · [Next →](password.md)
