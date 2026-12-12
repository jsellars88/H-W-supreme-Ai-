"""
WhiteSwan Governance Kernel v3.4 — Re-export Module

Provides ``import kernel_v34 as k34`` compatibility for scripts run from the
repository root by re-exporting everything from
whiteswan.whiteswan_governance_kernel_v3_4. Code inside the whiteswan package
imports that module directly, because an installed package doesn't ship this file.
"""

from whiteswan.whiteswan_governance_kernel_v3_4 import *  # noqa: F401,F403

# Private helper, not included in the wildcard import, kept for old callers
from whiteswan.whiteswan_governance_kernel_v3_4 import _json_canon  # noqa: F401
