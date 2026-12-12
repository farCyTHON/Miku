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

# Reviewed baseline for M4.2. sandbox.py includes the intentional M4.2 change
# (the read-only root_identity property); that addition does not alter any
# filesystem enforcement behavior, so implementation.version stays 1.
# Recompute with LF normalization when a reviewed change lands:
#   hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()
EXPECTED_HASHES: dict[str, str] = {
    "src/miku/authorization/service.py": (
        "sha256:7605edf30855c4c3c69a99f3ede430c53a24e1b92c98bc9c4ff54ff15aa3de36"
    ),
    "src/miku/workspace/sandbox.py": (
        "sha256:5a59478e0e9829ae1acbcab9823ed0fa27e1ff929475f4d2d5d347c593ad547f"
    ),
    "src/miku/workspace/_windows.py": (
        "sha256:93f3a18566d9ad9acc8291d312fa8019681834f9a0e1354ecf876a893b5c8e69"
    ),
    "src/miku/workspace/paths.py": (
        "sha256:6a791baa3e8fb453d5d78cb8a756173327f2deb27d757282dbb82596113e09fb"
    ),
    "src/miku/gateway/server.py": (
        "sha256:94f2a5fe710429af00b499590821ee23e4ad9c4c7337a6201e2ce6c4c5c28c35"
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
