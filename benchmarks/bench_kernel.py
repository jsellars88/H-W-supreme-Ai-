"""Benchmark cases for the WhiteSwan v3.5 kernel's decision path.

The v3.5 kernel (``whiteswan.kernel_v35.WhiteSwanKernel35``) wraps the v3.4
Governor and MGI, which do the decision work:

* ``Governor.issue()`` checks the session, rate limit, geofence and model
  context, signs the operator payload and the kernel attestation, and stores
  the handshake.
* ``MGI.authorize()`` finds and verifies the handshake (operator and kernel
  signatures), consumes the nonce, reads governance health, signs the decision
  envelope and persists it.

Nothing here changes kernel behaviour. Two kernel rules shape the setup:

* The Governor allows 120 handshakes per operator key per minute, so the cases
  spread issuing over a pool of operators, 100 handshakes each.
* The Governor panics into Safe Arrest once 95% of its 50,000-nonce replay
  window is used, so every round starts a fresh kernel in a new temp folder.
"""

from __future__ import annotations

import secrets
import shutil
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from whiteswan import whiteswan_governance_kernel_v3_4 as k34
from whiteswan.kernel_v35 import WhiteSwanKernel35

from .harness import Case

ISSUES_PER_OPERATOR = 100  # stays under the kernel's 120 per key per minute

# MGI.authorize() checks only the audit entries added since the last verified
# head, so decisions no longer slow down as the chain grows. Authorization
# cases still cap a round at 50 decisions, so results stay comparable with the
# Dec 15 baseline. The vault_* cases check that history size doesn't matter,
# and kernel.vault.verify_chain.10000 times the full check that still walks it.
AUTHORIZE_OPS_PER_ROUND = 50
VAULT_SIZES = (1_000, 10_000)

MODEL_CTX = k34.ModelContext(
    model_provider="bench",
    model_id="bench-model",
    model_fingerprint_hash="0" * 64,
    drift_score=0.01,
    drift_threshold=0.2,
)


@dataclass
class KernelState:
    tmp: Path
    kernel: WhiteSwanKernel35
    operators: list[tuple[k34.OperatorIdentity, str]] = field(default_factory=list)

    @property
    def gov(self) -> k34.Governor:
        return self.kernel.gov

    @property
    def mgi(self) -> k34.MGI:
        return self.kernel.mgi

    def operator(self, index: int) -> tuple[k34.OperatorIdentity, str]:
        """Operator number ``index`` and its session, registering it if needed (untimed)."""
        while len(self.operators) <= index:
            op = k34.OperatorIdentity.generate(f"bench-op-{len(self.operators)}", "operator")
            self.gov.register_operator(op, set(k34.ActionScope))
            sid = self.gov.create_session(op)
            self.operators.append((op, sid))
        return self.operators[index]


def new_kernel(vault_filler: int = 0) -> KernelState:
    tmp = Path(tempfile.mkdtemp(prefix="ws-bench-"))
    kernel = WhiteSwanKernel35(
        db_file=str(tmp / "kernel.db"), key_file=str(tmp / "kernel.key"), seal_interval=100
    )
    for i in range(vault_filler):
        kernel.vault.log("BENCH", "FILLER", seq_hint=i, note="pre-filled audit entry")
    return KernelState(tmp=tmp, kernel=kernel)


def close_kernel(state: KernelState) -> None:
    state.kernel.close()
    shutil.rmtree(state.tmp, ignore_errors=True)


def _nonce() -> str:
    return secrets.token_hex(16)


def _issue(state: KernelState, i: int, scope: k34.ActionScope, op_index: int | None = None) -> str:
    op, sid = state.operator(i // ISSUES_PER_OPERATOR if op_index is None else op_index)
    nonce = _nonce()
    model_ctx = MODEL_CTX if k34.SCOPE_TIER_MAP[scope].value >= 3 else None
    state.gov.issue(op, sid, scope, nonce, model_ctx=model_ctx)
    return nonce


def _expect(outcome: str):
    def check(env: dict) -> None:
        if env.get("outcome") != outcome:
            refusal = env.get("refusal")
            raise AssertionError(f"expected {outcome}, got {env.get('outcome')} ({refusal})")

    return check


def _expect_handshake(hs: k34.Handshake) -> None:
    if not hs.kernel_sig or not hs.operator_sig:
        raise AssertionError("handshake was not signed")


def _expect_true(result: bool) -> None:
    if result is not True:
        raise AssertionError(f"expected True, got {result!r}")


def _expect_invariants(result: dict) -> None:
    if not result.get("all_invariants_hold"):
        raise AssertionError(f"invariants failed: {result}")


def _authorize_case(
    name: str, description: str, scope: k34.ActionScope, filler: int = 0, heavy: bool = False
) -> Case:
    model_ctx = MODEL_CTX if k34.SCOPE_TIER_MAP[scope].value >= 3 else None
    return Case(
        name=name,
        description=description,
        setup=lambda: new_kernel(filler),
        prepare=lambda s, i: _issue(s, i, scope),
        op=lambda s, nonce: s.mgi.authorize(scope, nonce, model_ctx=model_ctx),
        teardown=close_kernel,
        check=_expect("ALLOW"),
        heavy=heavy,
        max_ops=AUTHORIZE_OPS_PER_ROUND,
    )


def _prepare_dual(state: KernelState, i: int) -> str:
    """Two different operators sign a handshake for the same T4 nonce (untimed)."""
    pair = i // ISSUES_PER_OPERATOR
    op_a, sid_a = state.operator(2 * pair)
    op_b, sid_b = state.operator(2 * pair + 1)
    nonce = _nonce()
    scope = k34.ActionScope.KINETIC_LETHAL
    state.gov.issue(op_a, sid_a, scope, nonce, model_ctx=MODEL_CTX)
    state.gov.issue(op_b, sid_b, scope, nonce, model_ctx=MODEL_CTX)
    return nonce


def cases() -> list[Case]:
    scope_t1 = k34.ActionScope.SENSING
    result = [
        Case(
            name="kernel.issue.t1",
            description="Governor.issue(): sign and store a T1 (sensing) handshake",
            setup=new_kernel,
            prepare=lambda s, i: (s.operator(i // ISSUES_PER_OPERATOR), _nonce()),
            op=lambda s, a: s.gov.issue(a[0][0], a[0][1], scope_t1, a[1]),
            teardown=close_kernel,
            check=_expect_handshake,
        ),
        Case(
            name="kernel.issue.t3",
            description="Governor.issue(): T3 (diagnostic inference) handshake with model context",
            setup=new_kernel,
            prepare=lambda s, i: (s.operator(i // ISSUES_PER_OPERATOR), _nonce()),
            op=lambda s, a: s.gov.issue(
                a[0][0],
                a[0][1],
                k34.ActionScope.DIAGNOSTIC_INFERENCE,
                a[1],
                model_ctx=MODEL_CTX,
            ),
            teardown=close_kernel,
            check=_expect_handshake,
        ),
        _authorize_case(
            "kernel.authorize.t1",
            "MGI.authorize(): verify one T1 handshake and sign an ALLOW envelope",
            scope_t1,
        ),
        _authorize_case(
            "kernel.authorize.t3",
            "MGI.authorize(): T3 decision with model context",
            k34.ActionScope.DIAGNOSTIC_INFERENCE,
        ),
        Case(
            name="kernel.authorize.t4_dual",
            description="MGI.authorize(): T4 (kinetic lethal) decision needing two operators",
            setup=new_kernel,
            prepare=_prepare_dual,
            op=lambda s, nonce: s.mgi.authorize(
                k34.ActionScope.KINETIC_LETHAL, nonce, model_ctx=MODEL_CTX
            ),
            teardown=close_kernel,
            check=_expect("ALLOW"),
            max_ops=AUTHORIZE_OPS_PER_ROUND,
        ),
        Case(
            name="kernel.authorize.deny_no_handshake",
            description="MGI.authorize(): refuse a T1 request with no handshake (DENY path)",
            setup=new_kernel,
            prepare=lambda s, i: _nonce(),
            op=lambda s, nonce: s.mgi.authorize(scope_t1, nonce),
            teardown=close_kernel,
            check=_expect("DENY"),
            max_ops=AUTHORIZE_OPS_PER_ROUND,
        ),
    ]
    for size in VAULT_SIZES:
        result.append(
            _authorize_case(
                f"kernel.authorize.t1.vault_{size}",
                f"MGI.authorize() T1 with {size:,} audit entries already in the vault",
                scope_t1,
                filler=size,
                heavy=size >= 10_000,
            )
        )
    result.append(
        Case(
            name="kernel.vault.verify_chain.10000",
            description="GuardianVaultX.verify_chain(): full pass over 10,000 entries and their signed seals",
            setup=lambda: new_kernel(10_000),
            op=lambda s, _: s.kernel.vault.verify_chain(),
            teardown=close_kernel,
            check=_expect_true,
            heavy=True,
        )
    )
    result.append(
        Case(
            name="kernel35.check_invariants",
            description="WhiteSwanKernel35.check_invariants(): DB, vault chain, boot re-attestation",
            setup=new_kernel,
            op=lambda s, _: s.kernel.check_invariants(),
            teardown=close_kernel,
            check=_expect_invariants,
            heavy=True,
        )
    )
    return result
