# Protocol reference
<!-- agent-hint
covers: message layouts, key derivation, constants and the HiveMind use of the library
source: poorman_handshake/noise/__init__.py, poorman_handshake/symmetric/utils.py, poorman_handshake/symmetric/__init__.py, poorman_handshake/asymmetric/__init__.py, poorman_handshake/asymmetric/utils.py
generated: no
verify: python3 docs/check_examples.py
see: security.md
-->

This page tells how each handshake builds its messages and its key. Use it to write a peer in another language or to check a change to the wire format.

## Noise handshake

`NoiseHandShake` uses the [Noise Protocol Framework](https://noiseprotocol.org/noise.html) through the `noiseprotocol` library. The cipher suite is X25519, ChaCha20-Poly1305 and SHA-256. The default pattern is `XXpsk2`:

```mermaid
sequenceDiagram
    participant I as Initiator
    participant R as Responder
    I->>R: e
    R->>I: e, ee, s, es, psk
    I->>R: s, se
```

With `remote_pubkey`, the pattern is `KKpsk0`. Each peer holds the static public key of the other before the first message:

```mermaid
sequenceDiagram
    participant I as Initiator
    participant R as Responder
    I->>R: psk, e, es, ss
    R->>I: e, ee, se
```

The pre-shared key is `argon2id(password, salt)` with a 32-byte output. The salt is `SHA-256(node_id)`. You can give a different `salt` to `derive_psk`. After the last message, each direction has its own `CipherState` with a message counter.

## Password handshake

```mermaid
sequenceDiagram
    participant A as Peer A
    participant B as Peer B
    A->>B: hex(IV_A, SHA256(IV_A, password)), 48 characters
    B->>A: hex(IV_B, SHA256(IV_B, password)), 48 characters
    Note over A,B: salt = IV_A XOR IV_B
    Note over A,B: key = PBKDF2-HMAC-SHA256(password, salt)
```

1. Each peer makes a random 8-byte IV.
2. The message (an hSub, or hashed subject) is the IV followed by `SHA256(IV, password)`, as hex text cut to 48 characters.
3. A receiver computes the hash again with the IV of the sender and compares. `match_hsub` accepts 48 to 80 characters.
4. The salt is the XOR of the two IVs. The key is PBKDF2-HMAC-SHA256 of the password and the salt.

The module `poorman_handshake.symmetric.utils` has these functions:

<!-- table: symmetric-utils -->
| Function | What it does |
| :--- | :--- |
| `generate_iv(key_length=8)` | Returns random bytes |
| `create_hsub(text, iv=None, hsublen=48)` | Returns the hex message for a text |
| `match_hsub(hsub, subject)` | Tells if a message matches a text |
| `iv_from_hsub(hsub, digits=16)` | Returns the IV of a message, or `False` |

## RSA handshake

Each peer makes 32 random bytes. It encrypts them with the public key of the peer (RSA-OAEP, with the PyCryptodome default hash SHA-1). It signs the ciphertext with its own private key (RSA-PSS with SHA-256). The message is `hex(signature, ciphertext)`.

```mermaid
sequenceDiagram
    participant A as Peer A
    participant B as Peer B
    A->>B: hex(signature_A, OAEP(pub_B, secret_A))
    B->>A: hex(signature_B, OAEP(pub_A, secret_B))
    Note over A,B: key = secret_A XOR secret_B
```

`HalfHandShake` sends one message. The key is the 32 bytes of the sender.

The output of `hybrid_encrypt_RSA` has these parts, in order:

1. Length of the RSA ciphertext, 2 bytes, big-endian.
2. The RSA-OAEP ciphertext of a 32-byte AES key.
3. The AES-GCM nonce, 16 bytes.
4. The AES-GCM tag, 16 bytes.
5. The AES-GCM ciphertext.

## Constants

<!-- table: constants -->
| Name | Value | Meaning |
| :--- | :--- | :--- |
| `XX_PSK2` | `Noise_XXpsk2_25519_ChaChaPoly_SHA256` | Default Noise pattern |
| `KK_PSK0` | `Noise_KKpsk0_25519_ChaChaPoly_SHA256` | Pattern when `remote_pubkey` is given |
| `_PSK_SALT` | `poorman_handshake:noise:psk:v1` | Salt when there is no `node_id` and no `salt` |
| `time_cost` | `3` | argon2id iterations |
| `memory_cost` | `65536` | argon2id memory in KiB |
| `parallelism` | `1` | argon2id lanes |
| `hash_len` | `32` | Length of the pre-shared key in bytes |
| `pbkdf2_iterations` | `100000` | PBKDF2 iterations of the password handshake |
| `hsublen` | `48` | Characters in a password handshake message |
| `DEFAULT_MIN_BITS` | `40.0` | Password strength limit in bits |
| `_ZXCVBN_MAX_LEN` | `72` | Characters that the strength estimate reads |
| `key_size` | `2048` | Default RSA key size in bits |
| `secret_bytes` | `32` | Random bytes that an RSA peer makes |

## Use in HiveMind

The prereleases of [hivemind-core](https://github.com/JarbasHiveMind/HiveMind-core) and [hivemind-bus-client](https://github.com/JarbasHiveMind/hivemind-websocket-client) run the protocol v3 handshake with `NoiseHandShake`. The stable release of hivemind-core does not.

In those prereleases, `hivemind-core add-client` checks a password that you give with `check_password_strength`, unless you pass `--allow-weak-password`. The `hivemind-core derive-psk` command prints the result of `derive_psk`. The access key is an identifier, not the password.

## References

- T. Perrin, [The Noise Protocol Framework](https://noiseprotocol.org/noise.html).
- RFC 9106, Argon2 Memory-Hard Function for Password Hashing and Proof-of-Work Applications, [doi:10.17487/RFC9106](https://doi.org/10.17487/RFC9106).
- RFC 8018, PKCS #5: Password-Based Cryptography Specification Version 2.1, [doi:10.17487/RFC8018](https://doi.org/10.17487/RFC8018).
- RFC 8017, PKCS #1: RSA Cryptography Specifications Version 2.2, [doi:10.17487/RFC8017](https://doi.org/10.17487/RFC8017).

---
[← Prev](rsa.md) · [Home](index.md) · [Next →](security.md)
