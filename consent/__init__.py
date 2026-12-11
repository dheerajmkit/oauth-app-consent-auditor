"""oauth-app-consent-auditor: audit Entra ID OAuth app consent grants."""

from .loader import load_grants
from .scoring import score_grants, tier_counts, summarize, remediation_list
from .report import to_text

__all__ = ["load_grants", "score_grants", "tier_counts", "summarize",
           "remediation_list", "to_text"]
__version__ = "0.1.0"
