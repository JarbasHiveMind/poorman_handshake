# Security
<!-- agent-hint
covers: what each handshake protects and what it does not
source: poorman_handshake/noise/__init__.py, poorman_handshake/symmetric/, poorman_handshake/asymmetric/
generated: no
verify: python3 docs/check_examples.py
see: protocol.md
-->

This page tells what each handshake protects and what it does not. Read the [protocol reference](protocol.md) first for the message layouts.

## Terms

| Term | Meaning |
| :--- | :--- |
| Passive attacker | Records the traffic and can study it later |
| Active attacker | Can also send, drop, change and replay messages |
| Offline guessing | A test of password guesses on a computer of the attacker, with no contact with the peers |
| PAKE | Password-authenticated key exchange, a protocol made so that each password guess needs a contact with a peer |
| Forward secrecy | A key that leaks later does not decrypt recorded sessions |

## Noise handshake

`NoiseHandShake` gives these properties:

- Forward secrecy. Each handshake uses temporary X25519 keys.
- Static keys. Each peer proves that it holds its static private key.
- Shared key check. A peer without the password or the pre-shared key cannot complete the handshake.
- Negotiation binding. A different `prologue` makes the handshake fail.
- Replay rejection in the transport. Each message has a counter.

Your program must do these tasks:

- Use a long random password. The class does not check the strength of the password.
- Pin the static keys. The class does not do this. Compare `remote_pubkey` with a stored value. See [Pin the peer key](noise.md#pin-the-peer-key).

## Password handshake

`PasswordHandShake` is not a PAKE. It never sends the password. It sends `SHA256(IV, password)` with the IV in clear text. A passive attacker who records one message can compute this hash for each guess:

```text
for guess in wordlist:
    if SHA256(IV, guess)[:16 bytes] == captured_hash:
        password = guess
```

- No peer takes part in this test, so no peer can limit or detect it.
- SHA-256 is fast. The PBKDF2 step does not help, because the attacker tests the guess on the hash first.
- The salt is the XOR of the two IVs, which are public.
- There is no forward secrecy. A person who knows the password can compute the key of each recorded session.

Against this test, use a long random password of at least 128 bits. The strength check of the constructor refuses weak passwords, but it does not make a password random.

The message layout is that of hSub (hashed subject), from the Usenet remailers. There, a recipient computes the hash again for each subject line to find its own mail. In that use, a separate encryption layer protects the content. In this class there is no other layer.

## RSA handshake

`HandShake` and `HalfHandShake` encrypt 32 random bytes with RSA-OAEP and sign them with RSA-PSS.

- There is no forward secrecy. A person who records a `HalfHandShake` session and later gets the private key of the receiver can compute the session key. For `HandShake`, this person needs the private keys of both peers.
- Authentication depends on the public key. A signature shows something only when you know who owns the key. The scripts `examples/simple_mitm.py` and `examples/tofu_mitm.py` show an attacker in the middle when the keys are not checked.
- `HalfHandShake` uses the random bytes of the sender only.

## Rules for your program

1. Use `NoiseHandShake` unless the peer does not have it.
2. Use a long random password.
3. Store the static key of each peer and refuse a change.
4. With `PasswordHandShake` or the RSA classes, use the key only with authenticated encryption, for example AES-GCM or ChaCha20-Poly1305.
5. Protect private key files and passwords.

## A lesson for protocol design

The primitives in the password handshake are sound. The weakness is in the way the class combines them. "The secret never crosses the wire" does not show that a protocol is safe, when a value that tests a guess does cross it. A test where both peers are honest does not show what an attacker can do. Use a reviewed key exchange protocol, and read its requirements.

---
[← Prev](protocol.md) · [Home](index.md)
