# RSA handshake
<!-- agent-hint
covers: how to use HandShake, HalfHandShake, their key files and the RSA helper functions
source: poorman_handshake/asymmetric/__init__.py, poorman_handshake/asymmetric/utils.py, tests/test_handshake.py
generated: no
verify: python3 docs/check_examples.py
see: protocol.md, security.md
-->

This page shows the RSA handshake classes and the RSA helper functions. The classes have no forward secrecy. For other work, use the [Noise handshake](noise.md).

## Both peers give key material

Each peer needs the public key of the other. Both peers must call `generate_handshake` before they receive.

```python
from secrets import compare_digest

from poorman_handshake import HandShake

alice = HandShake()
bob = HandShake()

alice.load_public(bob.pubkey)  # exchange public keys over a trusted channel
bob.load_public(alice.pubkey)

alice_shake = alice.generate_handshake()
bob_shake = bob.generate_handshake()

alice.receive_and_verify(bob_shake)
bob.receive_and_verify(alice_shake)

assert compare_digest(alice.secret, bob.secret)
```

## The sender gives the key

With `HalfHandShake`, the sender chooses the key. The sender needs the public key of the receiver to encrypt. The receiver needs the public key of the sender to check the signature.

```python
from secrets import compare_digest

from poorman_handshake import HalfHandShake

sender = HalfHandShake()
receiver = HalfHandShake()

receiver.load_public(sender.pubkey)
shake = sender.generate_handshake(receiver.pubkey)
receiver.receive_and_verify(shake)

assert compare_digest(receiver.secret, sender.secret)
```

## Keys and key files

Without `path`, each object makes a temporary RSA key. With `path`, the object loads the key from the file. When the file does not exist, it makes a key and saves it in PEM format.

```python
node = HandShake(path="node.pem")
```

When the file does not parse as an RSA key, the object copies it to `node.pem.bak`, logs a warning and makes a key.

The library writes a private key file with owner-only permissions (0600), also when the file exists. When it cannot set this mode, it raises `PermissionError` and leaves the old file unchanged. It does not recognize an encrypted DER key as private. A public key file gets the permissions of the process umask. Windows gets no owner-only protection from this mode.

Use the same RSA key size on both peers. A peer cannot read a message from a peer with a different size.

## Trust in public keys

The library does not check who owns a public key. Send the public keys over a channel that you trust, or store the first key that you see and refuse a different one. The [example scripts](index.md#example-scripts) show both methods.

## Errors

`receive_and_verify` raises `InvalidSignatureError`, a `ValueError`, when the signature does not verify. `secret` does not change.

## Class members

<!-- table: rsa-members -->
| Member | What it does |
| :--- | :--- |
| `HandShake(path=None, key_size=2048)` | Loads or makes the RSA key |
| `pubkey` | Own public key as PEM text |
| `load_public(pub)` | Stores the public key of the peer (PEM text, bytes or `RsaKey`) |
| `generate_handshake(pub=None)` | Chooses 32 random bytes and returns them encrypted and signed, as hex text |
| `verify(shake, pub)` | Tells if the signature is valid |
| `receive_handshake(shake)` | Decrypts a message. It does not check the signature |
| `receive_and_verify(shake, pub=None)` | Checks the signature, then decrypts. Returns `True` |
| `load_private(path)` | Loads a private key from a file |
| `export_private_key(path)` | Saves the private key to a file |

`HalfHandShake` has the same members. Its `receive_handshake` takes the decrypted bytes as `secret`, and `HandShake` XORs them with its own bytes.

## Helper functions

Import these functions from `poorman_handshake.asymmetric.utils`. A key argument takes PEM text or bytes, or an `RsaKey` object. It does not take a file path.

<!-- table: rsa-helpers -->
| Function | What it does |
| :--- | :--- |
| `create_RSA_key(key_size=2048)` | Returns the public key and the private key as PEM text |
| `load_RSA_key(path)` | Loads a key from a file. It returns the same object while the file content is the same |
| `export_RSA_key(key, path)` | Writes a key to a file and makes the parent directory |
| `encrypt_RSA(public_key, plaintext)` | RSA-OAEP encryption of a short message |
| `decrypt_RSA(secret_key, ciphertext)` | RSA-OAEP decryption |
| `sign_RSA(secret_key, message)` | RSA-PSS signature with SHA-256 |
| `verify_RSA(public_key, message, signature)` | Returns `True` or `False` |
| `hybrid_encrypt_RSA(public_key, plaintext)` | AES-GCM for the data, RSA-OAEP for the AES key. No RSA size limit |
| `hybrid_decrypt_RSA(secret_key, ciphertext)` | Decrypts the output of `hybrid_encrypt_RSA` |
| `export_private_key(path, key=None)` | Deprecated. Use `export_RSA_key` |
| `create_private_key(name='PoorManHandshake', expires=None)` | Deprecated. Use `create_RSA_key` |

---
[← Prev](password.md) · [Home](index.md) · [Next →](protocol.md)
