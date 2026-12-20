"""Safe placeholder until a validated Cedar adapter is introduced."""

from typing import Final

from miku.domain import canonical
from miku.domain.models import AuthorizationDecision, Resource, ToolRequest

DENY_ALL_POLICY_DOCUMENT: Final = {"v": "miku-policy/1", "name": "deny_all", "revision": 0}
"""The vacuous policy descriptor for the deny-all composition (M4.2).

DenyAll evaluates nothing, so there is no policy text to hash; the revision is
instead the domain-separated digest of this fixed descriptor — a deterministic
sentinel that cannot collide with any future Cedar-backed revision, which hashes
real policy text and the mapping version through the same ``miku-policy/1`` tag.
"""

DENY_ALL_POLICY_REVISION: Final = canonical.policy_revision_digest(DENY_ALL_POLICY_DOCUMENT)
"""The fixed trusted sentinel revision recorded in boot rows while production
remains deny-all. Tests pin this value so a silent change is visible in review."""


class DenyAllPolicyEngine:
    """Always deny; this is not a Python replacement for Cedar policies."""

    def evaluate(self, request: ToolRequest, resource: Resource) -> AuthorizationDecision:
        """Deny every request without examining content or performing I/O."""
        return AuthorizationDecision()
