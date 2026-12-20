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
# M4.6.2 (ADR-055): permits.py is re-baselined for the PermitGate protocol
# docstring correction that retires the old I12 sentence — a documentation-only
# change; no executable behavior in permits.py changed, so implementation.version
# stays 2 and the manifest is unchanged. The production authorization composition
# itself does not alter the fingerprinted tool contract, the executor, or any
# security-domain behavior — it wires existing hardened components — so no
# version bump or manifest regeneration is required. server_cli.py, deferred.py
# and bundle_files.py are ADDED to the reviewed set: the composition ordering,
# the fail-closed set-once gate adapter and the policy-file validation are now
# enforcement points, so later changes to them must trip review.
# M4.6.3: service.py is re-baselined for the correction of its own stale I12
# docstring sentence (missed in M4.6.2 when the PermitGate docstring was
# corrected) — documentation-only; no executable behavior changed, so
# implementation.version stays 2 and the manifest is unchanged.
# M4.7.1 (D1–D4 composition): server_cli.py is re-baselined for the production
# control-plane composition — the ControlPlaneListener lifecycle, the shared
# SecretRegistry/BootState wiring, and the start/stop ordering. The composition
# wires existing hardened components; it alters no fingerprinted tool contract,
# no executor behavior, and no security-domain semantics, so
# implementation.version stays 2 and the manifest is unchanged. logging.py is
# ADDED to the reviewed set: its closed operational-event vocabulary now carries
# the control-plane termination and shutdown-incomplete detection contract
# (D6) — removal or alteration of those events would silently weaken degraded-
# operation detection, so later changes to it must trip review.
# M4.7.2 (cross-plane validation defect fix): _windows.py is re-baselined for
# the open_child access-mask repair — untyped opens now request the
# type-appropriate 0x0001 bit (FILE_READ_DATA on files, FILE_LIST_DIRECTORY on
# directories), fixing a genuine production defect the cross-plane harness
# exposed: scan_recovery_staging could not recurse into any subdirectory, so
# every Cedar-configured restart failed closed forever after one write into a
# policy-permitted subdirectory. This is a defect repair inside the same
# uncheckpointed M4.5-M4.7 series (HEAD remains the M4.5 finalize commit; the
# scan itself was introduced in this uncommitted series and never released):
# it restores the already-documented scan contract, alters no fingerprinted
# tool contract and no security-domain invariant — handles never read file
# contents through this bit in inspection paths, and confinement is enforced
# by handle-relative operations, not access-bit minimalism — so
# implementation.version stays 2 and the manifest is unchanged, consistent
# with every prior in-series remediation precedent.
# M4.7.3 (ADR-056 operator annotation): chain.py is re-baselined for the
# additive closed-vocabulary extensions — OperatorAnnotationReason, the
# ANNOTATE_ATTEMPT capability, and the disjoint reason union on
# AttemptAnnotatedPayload; repositories.py is re-baselined for the additive
# annotate_attempt_operator transition (insert-only by construction) and the
# get_attempt_row metadata read. control_api/app.py and control_api/auth.py
# are ADDED to the reviewed set: with the annotate endpoint the control
# application is a live production enforcement surface (D5/plan §4), and
# auth.py's explicit role-to-capability mapping is the enforcement point of
# the entire role model — a silent change there (e.g. admin implying
# approver) would defeat role separation, so later changes to either must
# trip review. All four diffs are strictly additive: no existing enum member,
# payload model, endpoint, transition, or capability mapping was altered.
# Annotation alters no fingerprinted tool contract, no permit/approval/
# execution semantics, and no security-domain invariant — it is audit-only
# evidence — so implementation.version stays 2 and the manifest is unchanged,
# consistent with every prior in-series remediation precedent.
# Security audit M0-M4.7 (ADR-057): control_api/app.py is re-baselined for the
# closed failure boundary, the closed mapping of audit-append driver failures,
# the not_found mapping of a malformed approval id on the content endpoint and
# the invalid_request mapping of invalid listing filters (AUD-01, AUD-05);
# control_api/auth.py for auditing a rate-limited rejection once per saturation
# episode (AUD-02); logging.py for the closed control_request_failed event.
# storage/_win32.py is ADDED to the reviewed set: acl_is_owner_only is the
# enforcement point for the state directory and policy files and now also
# verifies the object's owner (AUD-03), so later changes to it must trip
# review. No tool contract, permit, approval, execution or audit-chain
# semantics changed, so implementation.version stays 2 and the manifest is
# unchanged.
# Audit-conditions remediation (ADR-058, AUD-06): config.py is ADDED to the
# reviewed set — load_private_settings is the enforcement point that validates
# the ownership, type, reparse status and DACL of the configuration file
# holding the MCP bearer token before anything in it is trusted, so a silent
# weakening of that validation must trip review. server_cli.py is re-baselined
# for consuming load_private_settings with a closed reason-coded rejection;
# repositories.py for the additive record_content_retrieval transition and the
# in-transaction retrieval-evidence check inside approve_approval; permits.py
# for the additive retrieve_content_for_review service and the closed
# CONTENT_NOT_RETRIEVED failure mapping; control_api/app.py for routing the
# content endpoint through the retrieval-recording service and the closed 409
# content_not_retrieved decision response. storage/errors.py gained exactly
# one closed enum member and stays outside the reviewed set: it carries no
# enforcement logic, and every consumer of the vocabulary is already reviewed.
# implementation.version stays 2: the fingerprinted tool contract is unchanged
# (same catalog, schemas and approval-required mapping), no executor,
# workspace, permit-redemption or audit-chain behavior changed, and spec 11.5
# scopes the version to the execution implementation — the retrieval
# requirement is an operator-workflow precondition inside the control plane,
# invisible to the MCP contract, so a bump would invalidate pending permits
# against fingerprints whose security meaning did not change.
# Recompute with LF normalization when a reviewed change lands.
EXPECTED_HASHES: dict[str, str] = {
    "src/miku/audit/chain.py": (
        "sha256:578912cf65650edef3dcb62187c571029e1e1523ff2835f2e512214d01f24d25"
    ),
    "src/miku/authorization/recovery.py": (
        "sha256:8e0d16d3b568a0ec2525c63573c2a742ba686293a5da20a5fd1be86ef826c968"
    ),
    "src/miku/authorization/service.py": (
        "sha256:b124af4fb205c9c89be704faa663080620aade28dac3948a46f5ffcc70ae20e9"
    ),
    "src/miku/authorization/permits.py": (
        "sha256:856c9a29a91d0778d8c89743ebf48a59e0d832510859834d1b6d2a9fa1651ed6"
    ),
    "src/miku/authorization/deferred.py": (
        "sha256:74172c29c2c548ed2a180509301dfffa85fa007cd269890cea011e580fff2096"
    ),
    "src/miku/server_cli.py": (
        "sha256:86848ef18c54c4840d8cd938595c244b0d13d2339462b30a1e071f0b246f5238"
    ),
    "src/miku/logging.py": (
        "sha256:3cd7bee29e9449c55b8216349d5b7596b4ba81587b99155da033d0e75eec2f76"
    ),
    "src/miku/policy/bundle_files.py": (
        "sha256:eca62c5f042b658e8773d1a9e3ef6aa822b3d77814050e123b99d3e3696e0f83"
    ),
    "src/miku/storage/_win32.py": (
        "sha256:701f363b1a0bd6bc9f1bb56a3c1fb5db4c520262dfda5ed1c0c174892748ab08"
    ),
    "src/miku/storage/repositories.py": (
        "sha256:cf44a660dae5943f7db5ab0b53d14e4384e6d6700cbed2b8dcf5ab87829f006a"
    ),
    "src/miku/storage/database.py": (
        "sha256:1b9a7370f7eb507884aac653be2efed5aed90254e4bfeb6c6d4510be59b69b49"
    ),
    "src/miku/workspace/sandbox.py": (
        "sha256:c0a0cd1a12dcb86f3395f720c467bb8d461dace426a52b34baa6e6ccac44950a"
    ),
    "src/miku/workspace/_windows.py": (
        "sha256:973ed208acae0973063a8c2d591e1884fac2500060190c7c185d57f4045b833f"
    ),
    "src/miku/workspace/paths.py": (
        "sha256:6a791baa3e8fb453d5d78cb8a756173327f2deb27d757282dbb82596113e09fb"
    ),
    "src/miku/control_api/app.py": (
        "sha256:8f2f6d837adb8ee2d759d721775f5bf7a8637a2e6c65ffe8f736a676e1783d0c"
    ),
    "src/miku/control_api/auth.py": (
        "sha256:5d520bd2755c3a61f432942ec25718079cfe67efe53e29a0e7ca72bb93d56a73"
    ),
    "src/miku/config.py": (
        "sha256:4d9659eaef9e662b23d4ff6b847a286b7f7e96d9ebf9a92bd38eff2cdfb0117b"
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
