"""oauth-app-consent-auditor: audit Entra ID OAuth app consent grants."""

from .loader import load_grants
from .scoring import score_grants, tier_counts, summarize, remediation_list
from .report import to_text, to_json
from .analysis import (publisher_breakdown, consent_breakdown,
                       permission_analysis)

__all__ = ["load_grants", "score_grants", "tier_counts", "summarize",
           "remediation_list", "to_text", "to_json",
           "publisher_breakdown", "consent_breakdown",
           "permission_analysis"]
__version__ = "0.2.0"
