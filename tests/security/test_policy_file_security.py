"""M4.6.1 policy-file security validation: type, reparse, ACL, size, encoding,
substitution and validate-and-read-once semantics.

Windows-only: the ACL and reparse machinery mirrors the state-file model, which
is native to Windows/NTFS by design.
"""

import os
import subprocess
import sys
from pathlib import Path

import pytest

if sys.platform != "win32":
    pytest.skip("Policy-file ACL validation is Windows-native", allow_module_level=True)

from miku.policy.bundle_files import (
    PolicyFileError,
    read_validated_policy_files,
    read_validated_policy_text,
)
from miku.policy.cedar import MAX_BUNDLE_TEXT_BYTES
from tests.windows_acl_support import (
    secure_private_directory_for_inheritance,
    secure_private_file,
)

VALID_POLICY = "permit(principal, action, resource);\n"


def write_policy(path: Path, text: str = VALID_POLICY) -> Path:
    """Write and secure: validation stages ordered after the permission check
    must be reached for their own reason, never because inheritance happened
    to be compliant on this machine."""
    path.write_text(text, encoding="utf-8", newline="")
    secure_private_file(path)
    return path


def test_valid_file_reads_canonical_text(tmp_path):
    target = write_policy(tmp_path / "policies.cedar")
    assert read_validated_policy_text(target) == VALID_POLICY


def test_crlf_is_canonicalized_to_lf(tmp_path):
    target = tmp_path / "policies.cedar"
    target.write_bytes(b"permit(principal, action, resource);\r\n// comment\r\n")
    secure_private_file(target)
    text = read_validated_policy_text(target)
    assert "\r" not in text
    assert text == "permit(principal, action, resource);\n// comment\n"


def test_missing_file_is_closed_error(tmp_path):
    with pytest.raises(PolicyFileError) as error:
        read_validated_policy_text(tmp_path / "absent.cedar")
    assert error.value.code == "policy_file_missing"


def test_directory_is_rejected_as_type(tmp_path):
    with pytest.raises(PolicyFileError) as error:
        read_validated_policy_text(tmp_path)
    assert error.value.code == "policy_file_type"


def test_oversized_file_is_rejected(tmp_path):
    target = tmp_path / "policies.cedar"
    target.write_bytes(b"a" * (MAX_BUNDLE_TEXT_BYTES + 1))
    secure_private_file(target)
    with pytest.raises(PolicyFileError) as error:
        read_validated_policy_text(target)
    assert error.value.code == "policy_file_size"


def test_exact_size_limit_is_accepted(tmp_path):
    target = tmp_path / "policies.cedar"
    target.write_bytes(b"a" * MAX_BUNDLE_TEXT_BYTES)
    secure_private_file(target)
    assert len(read_validated_policy_text(target)) == MAX_BUNDLE_TEXT_BYTES


def test_invalid_utf8_is_rejected(tmp_path):
    target = tmp_path / "policies.cedar"
    target.write_bytes(b"permit(\xff\xfe);")
    secure_private_file(target)
    with pytest.raises(PolicyFileError) as error:
        read_validated_policy_text(target)
    assert error.value.code == "policy_file_encoding"


def test_utf8_bom_is_strictly_preserved_not_decoded_away(tmp_path):
    # The BOM is valid UTF-8 and therefore part of the canonical text — the
    # engine treats bundle bytes exactly; validation must not silently strip.
    target = tmp_path / "policies.cedar"
    target.write_bytes(b"\xef\xbb\xbf" + VALID_POLICY.encode())
    secure_private_file(target)
    assert read_validated_policy_text(target) == "﻿" + VALID_POLICY


def test_inherited_compliant_acl_file_is_accepted(tmp_path):
    # Inherited entries are accepted when their trustees are restricted — the
    # acceptance the state directory relies on. The machine's own temp tree is
    # not evidence either way (a provisioned CI profile may not grant the user
    # explicitly), so the parent is secured with inheritable entries and the
    # file inside is left completely untouched.
    directory = tmp_path / "operator-private"
    directory.mkdir()
    secure_private_directory_for_inheritance(directory)
    target = directory / "policies.cedar"
    target.write_text(VALID_POLICY, encoding="utf-8", newline="")
    assert read_validated_policy_text(target) == VALID_POLICY


def test_world_readable_acl_is_rejected(tmp_path):
    target = write_policy(tmp_path / "policies.cedar")
    subprocess.run(
        ["icacls", str(target), "/grant", "*S-1-1-0:R"],
        check=True,
        capture_output=True,
        timeout=30,
    )
    with pytest.raises(PolicyFileError) as error:
        read_validated_policy_text(target)
    assert error.value.code == "policy_file_permissions"


def test_acl_inspection_failure_fails_closed(tmp_path, monkeypatch):
    target = write_policy(tmp_path / "policies.cedar")
    monkeypatch.setattr("miku.policy.bundle_files.acl_is_owner_only", lambda path: False)
    with pytest.raises(PolicyFileError) as error:
        read_validated_policy_text(target)
    assert error.value.code == "policy_file_permissions"


def make_symlink(link: Path, target: Path) -> None:
    try:
        os.symlink(target, link)
    except OSError as error:
        if getattr(error, "winerror", None) == 1314:
            pytest.skip("Windows symlink privilege/Developer Mode is unavailable")
        raise


def test_symlink_policy_file_is_rejected(tmp_path):
    target = write_policy(tmp_path / "real.cedar")
    link = tmp_path / "policies.cedar"
    make_symlink(link, target)
    with pytest.raises(PolicyFileError) as error:
        read_validated_policy_text(link)
    assert error.value.code == "policy_file_reparse"


def test_hardlink_to_valid_content_is_accepted(tmp_path):
    # A hard link is not a reparse point: it IS the file, with the same identity.
    # The ACL and identity checks operate on the object itself, so this must pass —
    # unlike a symlink, nothing indirects outside the validated object.
    target = write_policy(tmp_path / "real.cedar")
    link = tmp_path / "policies.cedar"
    os.link(target, link)
    assert read_validated_policy_text(link) == VALID_POLICY


def test_post_read_identity_mismatch_fails_closed(tmp_path, monkeypatch):
    # Windows does not permit deleting a file object validation still holds open,
    # so a true mid-sequence substitution cannot be staged on disk. What must be
    # proven is the check itself: if the path ever resolves to a different object
    # than the handle the content was read from, validation fails closed. The
    # post-read lstat is steered to a genuinely different real file — real stat
    # data, real identity mismatch, no fabricated internals.
    target = write_policy(tmp_path / "policies.cedar", "original-content();\n")
    other = write_policy(tmp_path / "other.cedar", "other-content();\n")
    real_lstat = os.lstat
    calls = 0

    def diverging_lstat(path):
        nonlocal calls
        calls += 1
        if calls == 2 and Path(path) == target:
            return real_lstat(other)
        return real_lstat(path)

    monkeypatch.setattr("miku.policy.bundle_files._lstat", diverging_lstat)
    with pytest.raises(PolicyFileError) as error:
        read_validated_policy_text(target)
    assert error.value.code == "policy_file_substituted"


def test_opened_object_diverging_from_prechecked_object_fails_closed(tmp_path, monkeypatch):
    # The pre-open window counterpart: if the object opened is not the object the
    # path pre-validation and ACL check described, validation must fail closed.
    # Simulated by steering the pre-check lstat to a different real file.
    target = write_policy(tmp_path / "policies.cedar", "original-content();\n")
    other = write_policy(tmp_path / "other.cedar", "other-content();\n")
    real_lstat = os.lstat
    calls = 0

    def diverging_pre_lstat(path):
        nonlocal calls
        calls += 1
        if calls == 1 and Path(path) == target:
            return real_lstat(other)
        return real_lstat(path)

    monkeypatch.setattr("miku.policy.bundle_files._lstat", diverging_pre_lstat)
    with pytest.raises(PolicyFileError) as error:
        read_validated_policy_text(target)
    assert error.value.code == "policy_file_substituted"


def test_validated_text_is_immune_to_later_substitution(tmp_path):
    # The U2 guarantee: validation returns the content itself. Whatever happens
    # to the path afterwards cannot change what was validated — prove that a
    # complete replacement after validation does not alter the returned text.
    target = write_policy(tmp_path / "policies.cedar", "original-content();\n")
    text = read_validated_policy_text(target)
    target.unlink()
    write_policy(target, "attacker-content();\n")
    assert text == "original-content();\n"


def test_read_validated_policy_files_reads_both(tmp_path):
    policies = write_policy(tmp_path / "policies.cedar")
    schema = tmp_path / "schema.cedarschema"
    schema.write_text("entity Agent;\n", encoding="utf-8")
    secure_private_file(schema)
    result = read_validated_policy_files(policies, schema)
    assert result.policies_text == VALID_POLICY
    assert result.schema_text == "entity Agent;\n"


def test_read_validated_policy_files_schema_absent_means_packaged(tmp_path):
    policies = write_policy(tmp_path / "policies.cedar")
    result = read_validated_policy_files(policies)
    assert result.schema_text is None


def test_errors_never_echo_paths_or_content(tmp_path):
    secret_name = "SECRET_CANARY_PATH"
    target = tmp_path / secret_name
    with pytest.raises(PolicyFileError) as error:
        read_validated_policy_text(target)
    assert secret_name not in str(error.value)
    big = write_policy(tmp_path / "big.cedar", "x")
    big.write_bytes(b"z" * (MAX_BUNDLE_TEXT_BYTES + 10))
    with pytest.raises(PolicyFileError) as error:
        read_validated_policy_text(big)
    assert "zzzz" not in str(error.value)
