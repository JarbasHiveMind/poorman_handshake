"""Encoding of passwords and private keys."""


def encode_secret(text: str, name: str) -> bytes:
    """Return ``text`` as UTF-8 bytes.

    Raises ``ValueError`` when that is not possible. The error holds no part
    of ``text``, and the ``UnicodeEncodeError`` that holds all of it is not
    attached to it.
    """
    try:
        return text.encode("utf-8")
    except UnicodeEncodeError:
        pass
    raise ValueError(f"the {name} is not valid UTF-8 text. Check the encoding of "
                     "the terminal, file or environment variable that it comes from")
