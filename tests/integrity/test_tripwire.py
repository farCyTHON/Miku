"""Implementation-identity tripwire (spec 11.5): reviewed source hashes.

This test is a review mechanism, not a runtime control: it hashes the source of
the security-relevant implementation files and compares against explicit
reviewed baselines. A change to any of these files without a deliberate update
of this baseline — and, for security-relevant behavior changes, a bump of
``implementation.version`` plus manifest regeneration in the same reviewed
change — fails loudly in review. No runtime hashing of installed files happens.
"""

import hashlib
from pathlib import Path

import pytest

# Reviewed baseline for M4.4: service.py, sandbox.py and server.py carry the
# reviewed permit-gate/commit-gate implementation. The M4.4 independent audit
# added permits.py (permit gate, secret registry, redemption) and
# repositories.py (every durable transition and transaction primitive).
# Previously for M4.2: sandbox.py
# included the intentional M4.2 change
# (the read-only root_identity property); that addition does not alter any
# filesystem enforcement behavior, so implementation.version stays 1.
# Recompute with LF normalization when a reviewed change lands:
#   hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()
EXPECTED_HASHES: dict[str, str] = {
    "src/miku/audit/chain.py": (
        "sha256:e7f39fb435f2479a4d52de255d0569b3e4c9f1f3fabf6107fef129ff5dfb707a"
    ),
    "src/miku/authorization/service.py": (
        "sha256:f2f9311dde83ceef4bdb5fd002496f864621be6aa3d92d85038ab93592735fec"
    ),
    "src/miku/authorization/permits.py": (
        "sha256:054dbf3701730fc2fb743dda3d0354f3186e31ff0aff0efefe4f636e611e8f1a"
    ),
    "src/miku/storage/repositories.py": (
        "sha256:7243005c153fb2feee513992a7507d7688c7720fd893552c53736bad1dd9d1bd"
    ),
    "src/miku/workspace/sandbox.py": (
        "sha256:841bcb4d6ac48381ebaaa4c008cdd261ee114020126f937eb179d4b7bcfbad9d"
    ),
    "src/miku/workspace/_windows.py": (
        "sha256:93f3a18566d9ad9acc8291d312fa8019681834f9a0e1354ecf876a893b5c8e69"
    ),
    "src/miku/workspace/paths.py": (
        "sha256:6a791baa3e8fb453d5d78cb8a756173327f2deb27d757282dbb82596113e09fb"
    ),
    "src/miku/gateway/server.py": (
        "sha256:7e827b25b1e1f408e68dce1de03d27f24b1299236a6ff944401bda52543f3f3a"
    ),
}

REPO_ROOT = Path(__file__).resolve().parents[2]


def _normalized_digest(path: Path) -> str:
    data = path.read_bytes().replace(b"\r\n", b"\n")
    return "sha256:" + hashlib.sha256(data).hexdigest()


@pytest.mark.parametrize("relative", sorted(EXPECTED_HASHES))
def test_security_source_matches_reviewed_baseline(relative: str) -> None:
    path = REPO_ROOT / relative
    assert path.is_file(), f"{relative} is missing"
    actual = _normalized_digest(path)
    assert actual == EXPECTED_HASHES[relative], (
        f"{relative} changed without a reviewed tripwire baseline update; "
        "review whether implementation.version and the tool manifest must change too"
    )
