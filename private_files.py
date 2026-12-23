"""Owner-only log files; raw frames contain band identifiers and keys."""

import os


def open_private_log(path):
    """Append to `path`, creating the file with mode 600 and a missing directory with mode 700."""
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    return open(path, 'a', encoding='utf-8', opener=lambda name, flags: os.open(name, flags, 0o600))
