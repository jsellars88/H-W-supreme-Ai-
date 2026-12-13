"""WhiteSwan OS governance package.

Modules:
  whiteswan.whiteswan_governance_kernel_v3_4  v3.4 Governor, MGI and audit vault
  whiteswan.kernel_v35                        v3.5 kernel (HSM custody, measured boot)
  whiteswan.whiteswan_api_v35                 FastAPI app for the v3.5 kernel

Every module here imports only from this package, the standard library and
the declared dependencies, so ``pip install whiteswan-os`` works on its own.
"""

__version__ = "3.5.0"
