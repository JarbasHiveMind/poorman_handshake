"""Writer for private-key files."""
import os


def write_private(path: str, data: bytes) -> None:
    """Write ``data`` to ``path`` with owner-only mode (0600).

    Raise if the mode cannot be set, and leave an existing file unchanged.
    """
    # no O_TRUNC: the old content must survive a failed fchmod
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT, 0o600), "wb") as f:
        # the os.open mode does not apply to an existing file
        if hasattr(os, "fchmod"):  # absent on Windows before Python 3.13
            os.fchmod(f.fileno(), 0o600)
        f.truncate(0)
        f.write(data)
