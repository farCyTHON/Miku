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

# Reviewed baseline for M4.5: recovery.py is added to the reviewed set because
# it coordinates durable recovery transitions and handle-relative staging
# reconciliation. The M4.5 changes to audit/chain.py, storage/repositories.py
# and workspace/sandbox.py implement startup recovery and are security-relevant,
# so implementation.version is bumped to 2 and the manifest regenerated in the
# same reviewed change. The unchanged M4.4 hashes remain as the reviewed
# baselines for service.py, permits.py, _windows.py, paths.py and server.py.
# M4.5 audit remediation (M4.5-002, write-ahead staging deletion) re-baselines
# chain.py, recovery.py and repositories.py inside the same uncheckpointed M4.5
# change, so implementation.version stays 2 and the manifest is unchanged.
# The RA-1/RA-2/RA-3 re-audit remediation re-baselines recovery.py and
# repositories.py again and adds storage/database.py to the reviewed set: RA-1
# makes it the enforcement point for audit-chain identity across migration, so
# later changes to it must trip review. Still inside the same uncheckpointed
# M4.5 change, so implementation.version stays 2 and the manifest is unchanged.
# The IF-1 remediation re-baselines database.py once more for the additive
# registration of migration 0004 (strengthened cleanup-identity trigger);
# still the same uncheckpointed M4.5 change, implementation.version stays 2.
# The independent-audit remediation (F-01) re-baselines database.py once more
# for the pre-write foreign-key check ordering correction; still the same
# uncheckpointed M4.5 change, implementation.version stays 2.
# Recompute with LF normalization when a reviewed change lands.
EXPECTED_HASHES: dict[str, str] = {
    "src/miku/audit/chain.py": (
        "sha256:d9bb2d2f2a5a7a0f4b0535b8f298e6e3ce94c570639f9c7e771767280a1f2186"
    ),
    "src/miku/authorization/recovery.py": (
        "sha256:8e0d16d3b568a0ec2525c63573c2a742ba686293a5da20a5fd1be86ef826c968"
    ),
    "src/miku/authorization/service.py": (
        "sha256:f2f9311dde83ceef4bdb5fd002496f864621be6aa3d92d85038ab93592735fec"
    ),
    "src/miku/authorization/permits.py": (
        "sha256:054dbf3701730fc2fb743dda3d0354f3186e31ff0aff0efefe4f636e611e8f1a"
    ),
    "src/miku/storage/repositories.py": (
        "sha256:64cd28392a59406c0419c85e05aa879f6d6caca76b58053e9fb8262c067c7590"
    ),
    "src/miku/storage/database.py": (
        "sha256:1b9a7370f7eb507884aac653be2efed5aed90254e4bfeb6c6d4510be59b69b49"
    ),
    "src/miku/workspace/sandbox.py": (
        "sha256:c0a0cd1a12dcb86f3395f720c467bb8d461dace426a52b34baa6e6ccac44950a"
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
