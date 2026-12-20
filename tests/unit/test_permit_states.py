"""M4.0: approval, permit and attempt state machines, revocation and duplicate admission."""

import itertools

import pytest

from miku.domain.permits import (
    ACTIVE_PERMIT_STATES,
    APPROVAL_INITIAL,
    APPROVAL_TRANSITIONS,
    ATTEMPT_INITIAL,
    ATTEMPT_TRANSITIONS,
    PERMIT_INITIAL,
    PERMIT_TRANSITIONS,
    Admission,
    ApprovalState,
    AttemptOutcome,
    AttemptPhase,
    PermitDomainError,
    PermitState,
    admission_for,
    check_approval_transition,
    check_attempt_outcome,
    check_attempt_transition,
    check_permit_revocation,
    check_permit_transition,
    is_terminal,
)

A, P, X = ApprovalState, PermitState, AttemptPhase

# Written independently from the specification's transition table (section 7.4).
EXPECTED_APPROVAL = {
    (A.PENDING_APPROVAL, A.APPROVED),
    (A.PENDING_APPROVAL, A.REJECTED),
    (A.PENDING_APPROVAL, A.EXPIRED),
    (A.PENDING_APPROVAL, A.CANCELLED),
}
EXPECTED_PERMIT = {
    (P.ISSUED, P.REDEEMING),
    (P.ISSUED, P.EXPIRED),
    (P.ISSUED, P.REVOKED),
    (P.REDEEMING, P.COMMITTED),
    (P.REDEEMING, P.FAILED),
    (P.REDEEMING, P.INDETERMINATE),
    (P.REDEEMING, P.REVOKED),
}
EXPECTED_ATTEMPT = {
    (X.RESERVED, X.COMMIT_ISSUED),
    (X.RESERVED, X.DONE),
    (X.COMMIT_ISSUED, X.DONE),
}
MACHINES = [
    (ApprovalState, APPROVAL_TRANSITIONS, EXPECTED_APPROVAL, check_approval_transition),
    (PermitState, PERMIT_TRANSITIONS, EXPECTED_PERMIT, check_permit_transition),
    (AttemptPhase, ATTEMPT_TRANSITIONS, EXPECTED_ATTEMPT, check_attempt_transition),
]


def test_state_sets_are_exactly_the_specified_ones():
    assert [s.value for s in ApprovalState] == [
        "PENDING_APPROVAL",
        "APPROVED",
        "REJECTED",
        "EXPIRED",
        "CANCELLED",
    ]
    assert [s.value for s in PermitState] == [
        "ISSUED",
        "REDEEMING",
        "COMMITTED",
        "FAILED",
        "INDETERMINATE",
        "EXPIRED",
        "REVOKED",
    ]
    assert [s.value for s in AttemptPhase] == ["RESERVED", "COMMIT_ISSUED", "DONE"]
    assert (APPROVAL_INITIAL, PERMIT_INITIAL, ATTEMPT_INITIAL) == (
        A.PENDING_APPROVAL,
        P.ISSUED,
        X.RESERVED,
    )


@pytest.mark.parametrize(("kind", "table", "expected", "check"), MACHINES)
def test_transition_tables_match_the_specification(kind, table, expected, check):
    assert set(table) == set(kind)
    actual = {(a, b) for a, targets in table.items() for b in targets}
    assert actual == expected


@pytest.mark.parametrize(("kind", "table", "expected", "check"), MACHINES)
def test_every_pair_is_allowed_or_forbidden_exactly_per_table(kind, table, expected, check):
    for current, target in itertools.product(kind, repeat=2):
        if (current, target) in expected:
            check(current, target)
        else:
            with pytest.raises(PermitDomainError) as caught:
                check(current, target)
            assert caught.value.code == "illegal_transition"


@pytest.mark.parametrize(("kind", "table", "expected", "check"), MACHINES)
def test_terminal_states_have_no_outgoing_transitions(kind, table, expected, check):
    sources = {a for a, _ in expected}
    for state in kind:
        assert is_terminal(state) == (state not in sources)
        if is_terminal(state):
            assert table[state] == frozenset()


def test_terminal_sets():
    assert {s for s in ApprovalState if is_terminal(s)} == {
        A.APPROVED,
        A.REJECTED,
        A.EXPIRED,
        A.CANCELLED,
    }
    assert {s for s in PermitState if is_terminal(s)} == {
        P.COMMITTED,
        P.FAILED,
        P.INDETERMINATE,
        P.EXPIRED,
        P.REVOKED,
    }
    assert {s for s in AttemptPhase if is_terminal(s)} == {X.DONE}


def test_nothing_ever_returns_to_an_active_or_initial_state():
    for state in PermitState:
        assert P.ISSUED not in PERMIT_TRANSITIONS[state]
    for state in ACTIVE_PERMIT_STATES:
        for terminal in (s for s in PermitState if is_terminal(s)):
            with pytest.raises(PermitDomainError):
                check_permit_transition(terminal, state)
    for state in ApprovalState:
        assert A.PENDING_APPROVAL not in APPROVAL_TRANSITIONS[state]


def test_tables_are_read_only():
    with pytest.raises(TypeError):
        PERMIT_TRANSITIONS[P.COMMITTED] = frozenset({P.ISSUED})  # type: ignore[index]


def test_states_of_one_machine_cannot_be_used_in_another():
    # StrEnum members compare equal by value ("EXPIRED"); the checks require exact types.
    assert A.EXPIRED == P.EXPIRED
    with pytest.raises(PermitDomainError):
        check_permit_transition(A.PENDING_APPROVAL, P.ISSUED)  # type: ignore[arg-type]
    with pytest.raises(PermitDomainError):
        check_permit_transition(P.ISSUED, A.EXPIRED)  # type: ignore[arg-type]
    with pytest.raises(PermitDomainError):
        check_permit_transition("ISSUED", "REDEEMING")  # type: ignore[arg-type]
    with pytest.raises(PermitDomainError):
        is_terminal("COMMITTED")  # type: ignore[arg-type]


def test_revocation_rules():
    check_permit_revocation(P.ISSUED, None)
    check_permit_revocation(P.REDEEMING, X.RESERVED)
    with pytest.raises(PermitDomainError, match="revoke_too_late"):
        check_permit_revocation(P.REDEEMING, X.COMMIT_ISSUED)
    with pytest.raises(PermitDomainError, match="revoke_too_late"):
        check_permit_revocation(P.REDEEMING, X.DONE)
    with pytest.raises(PermitDomainError, match="state_invariant_violated"):
        check_permit_revocation(P.ISSUED, X.RESERVED)
    with pytest.raises(PermitDomainError, match="state_invariant_violated"):
        check_permit_revocation(P.REDEEMING, None)
    for terminal in (s for s in PermitState if is_terminal(s)):
        with pytest.raises(PermitDomainError, match="illegal_transition"):
            check_permit_revocation(terminal, None)


@pytest.mark.parametrize(
    ("phase", "outcome", "permit_state"),
    [
        (X.RESERVED, AttemptOutcome.FAILED, P.FAILED),
        (X.RESERVED, AttemptOutcome.INDETERMINATE, P.INDETERMINATE),
        (X.COMMIT_ISSUED, AttemptOutcome.COMMITTED, P.COMMITTED),
        (X.COMMIT_ISSUED, AttemptOutcome.FAILED, P.FAILED),
        (X.COMMIT_ISSUED, AttemptOutcome.INDETERMINATE, P.INDETERMINATE),
    ],
)
def test_legal_attempt_outcomes(phase, outcome, permit_state):
    assert check_attempt_outcome(phase, outcome) is permit_state


@pytest.mark.parametrize(
    ("phase", "outcome"),
    [
        # The rename was never issued, so success would always be false.
        (X.RESERVED, AttemptOutcome.COMMITTED),
        (X.DONE, AttemptOutcome.COMMITTED),
        (X.DONE, AttemptOutcome.FAILED),
    ],
)
def test_illegal_attempt_outcomes(phase, outcome):
    with pytest.raises(PermitDomainError, match="illegal_transition"):
        check_attempt_outcome(phase, outcome)


def test_attempt_outcome_requires_the_outcome_enum():
    with pytest.raises(PermitDomainError, match="illegal_transition"):
        check_attempt_outcome(X.COMMIT_ISSUED, P.COMMITTED)  # type: ignore[arg-type]


# --- Duplicate admission (refinements 4-6) -------------------------------------------


def test_admission_table():
    assert admission_for(pending_approval=False, active_permit=None) is Admission.CREATE_APPROVAL
    assert (
        admission_for(pending_approval=True, active_permit=None)
        is Admission.RETURN_PENDING_APPROVAL
    )
    assert (
        admission_for(pending_approval=False, active_permit=P.ISSUED)
        is Admission.REDEEM_ISSUED_PERMIT
    )
    assert (
        admission_for(pending_approval=False, active_permit=P.REDEEMING)
        is Admission.OPERATION_IN_PROGRESS
    )


def test_duplicates_during_pending_or_redeeming_never_create_approvals_or_attempts():
    for state in (None, P.REDEEMING):
        pending = state is None
        result = admission_for(pending_approval=pending, active_permit=state)
        assert result not in (Admission.CREATE_APPROVAL, Admission.REDEEM_ISSUED_PERMIT)


def test_terminal_permits_are_never_active_so_they_authorize_nothing():
    for terminal in (s for s in PermitState if is_terminal(s)):
        assert terminal not in ACTIVE_PERMIT_STATES
        with pytest.raises(PermitDomainError, match="state_invariant_violated"):
            admission_for(pending_approval=False, active_permit=terminal)
    # After a terminal permit the caller passes no active permit: a deliberate repeat
    # of the identical intent needs a brand-new approval (and later a new permit).
    assert admission_for(pending_approval=False, active_permit=None) is Admission.CREATE_APPROVAL


def test_pending_approval_with_active_permit_is_an_invariant_violation():
    for state in ACTIVE_PERMIT_STATES:
        with pytest.raises(PermitDomainError, match="state_invariant_violated"):
            admission_for(pending_approval=True, active_permit=state)


def test_admission_rejects_wrong_types():
    with pytest.raises(PermitDomainError, match="state_invariant_violated"):
        admission_for(pending_approval=1, active_permit=None)  # type: ignore[arg-type]
    with pytest.raises(PermitDomainError, match="state_invariant_violated"):
        admission_for(pending_approval=False, active_permit="ISSUED")  # type: ignore[arg-type]
    with pytest.raises(PermitDomainError, match="state_invariant_violated"):
        admission_for(pending_approval=False, active_permit=A.EXPIRED)  # type: ignore[arg-type]
