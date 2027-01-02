"""WhiteSwan Agent Gateway: put an AI agent's tool calls through a gate and a signed ledger.

An AI agent (an LLM with tools) asks to run a tool. The gateway decides,
from a written policy, whether that tool call may run now, must wait for
people to approve it, or is refused. Every step is written to the Decision
Ledger (``hws_ledger``), where each record is hash-chained and Ed25519-signed,
so the whole history can be checked later by someone who does not trust the
operator.

    request   the agent asked for tool X with these arguments
    decision  the policy said allow, hold or refuse (and why)
    approval  a named approver signed yes or no for a held call
    result    the tool ran and returned this (or raised this error)

Approvals are Ed25519 signatures by keys you register up front, over a digest
that binds the request id, the tool name and the exact arguments. An approval
for one call cannot be replayed on another, and changing the arguments after
approval breaks it.

If you pass a WhiteSwan ``Governor`` (or any object with a ``sas_active``
attribute), the gateway refuses every call while Safe Arrest State is active,
including held calls whose approvals arrive during the arrest.

Adapters turn the tool-call shapes of the main agent stacks into ``ToolCall``
objects and turn results back:

    OpenAI      Chat Completions ``tool_calls`` and Responses ``function_call`` items
    Anthropic   Messages API ``tool_use`` content blocks
    MCP         JSON-RPC ``tools/call`` requests

Quick start::

    from hws_gateway import AgentGateway, Policy, from_anthropic, to_anthropic

    policy = Policy.from_dict({
        "default": "hold",
        "rules": [
            {"tool": "search_*", "verdict": "allow"},
            {"tool": "send_payment", "verdict": "hold", "approvals": 2},
            {"tool": "delete_*", "verdict": "refuse", "reason": "never from an agent"},
        ],
    })
    gw = AgentGateway(tools={"search_docs": search_docs}, policy=policy)
    results = [gw.submit(call) for call in from_anthropic(response.content)]
    tool_results = [to_anthropic(r) for r in results]
"""

from __future__ import annotations

import datetime
import fnmatch
import json
import threading
import uuid
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from hws_ledger import KeyCustody, Ledger, canonical_json, sha256_hex

FORMAT = "hws-gateway/1"
APPROVAL_DOMAIN = b"hws-gateway/1|approval|"


def _now_z() -> str:
    return (
        datetime.datetime.now(datetime.timezone.utc)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )


# ── policy ───────────────────────────────────────────────────────────────────


class Verdict(str, Enum):
    ALLOW = "allow"  # run now
    HOLD = "hold"  # wait for signed approvals
    REFUSE = "refuse"  # never run


@dataclass(frozen=True)
class Rule:
    """One policy line. ``tool`` is an exact tool name or a glob such as ``read_*``."""

    tool: str
    verdict: Verdict
    approvals: int = 1
    reason: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.verdict, Verdict):
            object.__setattr__(self, "verdict", Verdict(self.verdict))
        if self.approvals < 1:
            raise ValueError("approvals must be at least 1")

    def matches(self, tool_name: str) -> bool:
        return fnmatch.fnmatchcase(tool_name, self.tool)

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": self.tool,
            "verdict": self.verdict.value,
            "approvals": self.approvals,
            "reason": self.reason,
        }


@dataclass
class Policy:
    """Ordered rules; the first rule whose pattern matches the tool name wins.

    A tool that no rule names gets ``default``, which is ``hold`` unless you
    say otherwise, so a new tool never runs unattended by accident.
    """

    rules: list[Rule] = field(default_factory=list)
    default: Verdict = Verdict.HOLD
    default_approvals: int = 1
    version: str = "1"

    def __post_init__(self) -> None:
        self.default = Verdict(self.default)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Policy:
        rules = [
            Rule(
                tool=r["tool"],
                verdict=Verdict(r["verdict"]),
                approvals=int(r.get("approvals", 1)),
                reason=str(r.get("reason", "")),
            )
            for r in data.get("rules", [])
        ]
        return cls(
            rules=rules,
            default=Verdict(data.get("default", "hold")),
            default_approvals=int(data.get("default_approvals", 1)),
            version=str(data.get("version", "1")),
        )

    @classmethod
    def from_json(cls, path: str) -> Policy:
        with open(path, encoding="utf-8") as f:
            return cls.from_dict(json.load(f))

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "default": self.default.value,
            "default_approvals": self.default_approvals,
            "rules": [r.to_dict() for r in self.rules],
        }

    @property
    def digest(self) -> str:
        """SHA-256 of the policy, recorded with every decision."""
        return sha256_hex(canonical_json(self.to_dict()))

    def decide(self, tool_name: str) -> Rule:
        for rule in self.rules:
            if rule.matches(tool_name):
                return rule
        return Rule(
            tool="*",
            verdict=self.default,
            approvals=self.default_approvals,
            reason="no rule names this tool; default applies",
        )


@dataclass(frozen=True)
class ArgumentCheck:
    """A named, versioned check on a tool call's arguments.

    The policy decides by tool name. A check looks inside the call: ``fn``
    gets the arguments and returns ``None`` to pass or a short reason to
    refuse. ``params`` is whatever the check compares against (for example a
    hash of approved text); it is hashed into ``digest`` so the ledger shows
    exactly which version of the check, with which settings, ran on a call.
    A check that raises refuses the call (fail closed).
    """

    tool: str
    name: str
    version: str
    fn: Callable[[Mapping[str, Any]], str | None]
    params: Mapping[str, Any] = field(default_factory=dict)

    def matches(self, tool_name: str) -> bool:
        return fnmatch.fnmatchcase(tool_name, self.tool)

    @property
    def digest(self) -> str:
        return sha256_hex(
            canonical_json(
                {"name": self.name, "version": self.version, "params": dict(self.params)}
            )
        )

    def run(self, arguments: Mapping[str, Any]) -> dict[str, Any]:
        try:
            reason = self.fn(dict(arguments))
        except Exception as exc:  # fail closed
            reason = f"check failed to run ({type(exc).__name__})"
        return {
            "name": self.name,
            "version": self.version,
            "digest": self.digest,
            "passed": reason is None,
            "reason": reason or "",
        }


# ── calls and results ────────────────────────────────────────────────────────


@dataclass
class ToolCall:
    """One tool call from an agent, in a stack-neutral shape."""

    name: str
    arguments: dict[str, Any]
    call_id: str = ""
    source: str = "generic"  # openai | anthropic | mcp | generic

    def __post_init__(self) -> None:
        if not self.call_id:
            self.call_id = uuid.uuid4().hex
        if self.arguments is None:
            self.arguments = {}
        if not isinstance(self.arguments, dict):
            raise TypeError("tool arguments must be a JSON object")


class Status(str, Enum):
    EXECUTED = "executed"  # the tool ran and returned
    ERROR = "error"  # the tool ran and raised
    HELD = "held"  # waiting for approvals; the tool has not run
    REFUSED = "refused"  # the tool did not run and will not


@dataclass
class GatewayResult:
    request_id: str
    call_id: str
    tool: str
    status: Status
    output: Any = None
    reason: str = ""
    approvals_needed: int = 0
    approvals_received: int = 0
    ledger_refs: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return self.status == Status.EXECUTED

    def message(self) -> str:
        """Text to hand back to the model as the tool's result."""
        if self.status == Status.EXECUTED:
            return _as_text(self.output)
        if self.status == Status.ERROR:
            return f"Tool error: {self.reason}"
        if self.status == Status.HELD:
            return (
                f"Held for human approval (request {self.request_id}, "
                f"{self.approvals_received} of {self.approvals_needed} approvals). "
                "The tool has not run."
            )
        return f"Refused by governance policy: {self.reason}. The tool did not run."


def _as_text(value: Any) -> str:
    if isinstance(value, str):
        return value
    try:
        return json.dumps(value, sort_keys=True, default=str)
    except (TypeError, ValueError):
        return str(value)


def request_digest(request_id: str, tool: str, arguments: Mapping[str, Any]) -> str:
    """What an approver signs: binds request id, tool name and exact arguments."""
    return sha256_hex(
        canonical_json(
            {
                "format": FORMAT,
                "request_id": request_id,
                "tool": tool,
                "arguments_sha256": sha256_hex(canonical_json(dict(arguments))),
            }
        )
    )


def approval_message(digest: str, approve: bool) -> bytes:
    return APPROVAL_DOMAIN + (b"approve|" if approve else b"deny|") + digest.encode("ascii")


def sign_approval(custody: KeyCustody, digest: str, approve: bool = True) -> str:
    """Approver side: sign a yes (or no) for the held request with this digest."""
    return custody.sign(approval_message(digest, approve))


@dataclass
class _Pending:
    request_id: str
    call: ToolCall
    rule: Rule
    digest: str
    approvers: dict[str, str] = field(default_factory=dict)  # name -> signature


# ── the gateway ──────────────────────────────────────────────────────────────


class ApprovalError(ValueError):
    """An approval was rejected (unknown approver, bad signature, no such request)."""


class AgentGateway:
    """Gate an agent's tool calls with a policy, signed approvals and a signed ledger.

    ``tools`` maps tool names to Python callables that take the call's
    arguments as keyword arguments. ``approvers`` maps approver names to their
    Ed25519 public keys (hex). ``governor`` is optional: any object with a
    ``sas_active`` attribute, such as the WhiteSwan kernel ``Governor``.
    ``record_arguments=False`` stores only a SHA-256 of each call's arguments
    in the ledger, for calls that carry personal or secret data.
    ``checks`` are ``ArgumentCheck``s run on every call the policy would let
    run or hold; a failed check refuses the call, and every check that ran is
    named, with its version and digest, in the signed decision record.
    """

    def __init__(
        self,
        tools: Mapping[str, Callable[..., Any]] | None = None,
        policy: Policy | None = None,
        ledger: Ledger | None = None,
        approvers: Mapping[str, str] | None = None,
        governor: Any = None,
        agent_id: str = "agent",
        record_arguments: bool = True,
        output_preview_chars: int = 2000,
        checks: Iterable[ArgumentCheck] | None = None,
    ) -> None:
        self.tools: dict[str, Callable[..., Any]] = dict(tools or {})
        self.policy = policy if policy is not None else Policy()
        # An empty Ledger is falsy (it has __len__), so test for None explicitly.
        self.ledger = ledger if ledger is not None else Ledger(domain="hws-agent-gateway")
        self.approvers: dict[str, str] = dict(approvers or {})
        self.governor = governor
        self.agent_id = agent_id
        self.record_arguments = record_arguments
        self.output_preview_chars = output_preview_chars
        self.checks: list[ArgumentCheck] = list(checks or [])
        self._pending: dict[str, _Pending] = {}
        self._lock = threading.RLock()

    # -- set-up -------------------------------------------------------------

    def register_tool(self, name: str, fn: Callable[..., Any]) -> None:
        self.tools[name] = fn

    def tool(self, name: str | None = None) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
        """Decorator form of ``register_tool``."""

        def wrap(fn: Callable[..., Any]) -> Callable[..., Any]:
            self.register_tool(name or fn.__name__, fn)
            return fn

        return wrap

    def register_approver(self, name: str, pubkey_hex: str) -> None:
        bytes.fromhex(pubkey_hex)  # fail early on a malformed key
        self.approvers[name] = pubkey_hex

    # -- the gate -----------------------------------------------------------

    def _safe_arrest(self) -> bool:
        return bool(self.governor is not None and getattr(self.governor, "sas_active", False))

    def _record(self, kind: str, request_id: str, ref: str, **body: Any):
        payload = {
            "format": FORMAT,
            "kind": kind,
            "request_id": request_id,
            "agent_id": self.agent_id,
            "at": _now_z(),
            **body,
        }
        return self.ledger.append(payload, ref=f"{request_id}:{ref}")

    def submit(self, call: ToolCall) -> GatewayResult:
        """Gate one tool call. Runs it, holds it, or refuses it, and records each step."""
        request_id = uuid.uuid4().hex
        rule = self.policy.decide(call.name)
        digest = request_digest(request_id, call.name, call.arguments)
        refs: list[str] = []

        with self._lock:
            req = {
                "tool": call.name,
                "call_id": call.call_id,
                "source": call.source,
                "arguments_sha256": sha256_hex(canonical_json(call.arguments)),
                "request_digest": digest,
            }
            if self.record_arguments:
                req["arguments"] = call.arguments
            refs.append(self._record("request", request_id, "request", **req).ref)

            checks_run: list[dict[str, Any]] = []
            if self._safe_arrest():
                verdict, reason = Verdict.REFUSE, "Safe Arrest State is active"
            elif call.name not in self.tools:
                verdict, reason = Verdict.REFUSE, "unknown tool"
            else:
                verdict, reason = rule.verdict, rule.reason
                if verdict != Verdict.REFUSE:
                    for check in self.checks:
                        if check.matches(call.name):
                            outcome = check.run(call.arguments)
                            checks_run.append(outcome)
                            if not outcome["passed"]:
                                verdict = Verdict.REFUSE
                                reason = f"{check.name} {check.version}: {outcome['reason']}"
                                break

            extra: dict[str, Any] = {"checks": checks_run} if checks_run else {}
            refs.append(
                self._record(
                    "decision",
                    request_id,
                    "decision",
                    tool=call.name,
                    verdict=verdict.value,
                    reason=reason,
                    rule=rule.to_dict(),
                    policy_digest=self.policy.digest,
                    approvals_needed=rule.approvals if verdict == Verdict.HOLD else 0,
                    **extra,
                ).ref
            )

            result = GatewayResult(
                request_id=request_id,
                call_id=call.call_id,
                tool=call.name,
                status=Status.REFUSED,
                reason=reason,
                ledger_refs=refs,
            )
            if verdict == Verdict.REFUSE:
                result.reason = reason or "refused by policy"
                return result
            if verdict == Verdict.HOLD:
                self._pending[request_id] = _Pending(request_id, call, rule, digest)
                result.status = Status.HELD
                result.approvals_needed = rule.approvals
                return result

        return self._execute(request_id, call, result)

    def run(self, calls: Iterable[ToolCall]) -> list[GatewayResult]:
        return [self.submit(c) for c in calls]

    # -- approvals ----------------------------------------------------------

    def pending(self) -> list[dict[str, Any]]:
        """Held calls waiting for approvals, with the digest each approver signs."""
        with self._lock:
            return [
                {
                    "request_id": p.request_id,
                    "tool": p.call.name,
                    "arguments": p.call.arguments,
                    "call_id": p.call.call_id,
                    "request_digest": p.digest,
                    "approvals_needed": p.rule.approvals,
                    "approved_by": sorted(p.approvers),
                }
                for p in self._pending.values()
            ]

    def approve(self, request_id: str, approver: str, signature_hex: str) -> GatewayResult:
        """Add one signed approval. Runs the tool once enough distinct approvers agree."""
        return self._answer(request_id, approver, signature_hex, approve=True)

    def deny(self, request_id: str, approver: str, signature_hex: str) -> GatewayResult:
        """A signed no from any registered approver refuses the held call."""
        return self._answer(request_id, approver, signature_hex, approve=False)

    def _answer(
        self, request_id: str, approver: str, signature_hex: str, approve: bool
    ) -> GatewayResult:
        with self._lock:
            p = self._pending.get(request_id)
            if p is None:
                raise ApprovalError(f"no held request {request_id!r}")
            pubkey = self.approvers.get(approver)
            if pubkey is None:
                raise ApprovalError(f"{approver!r} is not a registered approver")
            if not KeyCustody.verify_external(
                pubkey, approval_message(p.digest, approve), signature_hex
            ):
                raise ApprovalError("approval signature does not verify for this request")

            if approver in p.approvers:
                raise ApprovalError(f"{approver!r} has already approved this request")
            refs = [
                self._record(
                    "approval",
                    request_id,
                    f"{'approval' if approve else 'denial'}:{approver}",
                    tool=p.call.name,
                    approver=approver,
                    approver_pubkey=pubkey,
                    approve=approve,
                    request_digest=p.digest,
                    signature=signature_hex,
                ).ref
            ]
            result = GatewayResult(
                request_id=request_id,
                call_id=p.call.call_id,
                tool=p.call.name,
                status=Status.HELD,
                approvals_needed=p.rule.approvals,
                ledger_refs=refs,
            )

            if not approve:
                del self._pending[request_id]
                result.status = Status.REFUSED
                result.reason = f"denied by {approver}"
                result.approvals_received = len(p.approvers)
                return result

            p.approvers[approver] = signature_hex
            result.approvals_received = len(p.approvers)
            if len(p.approvers) < p.rule.approvals:
                return result

            del self._pending[request_id]
            if self._safe_arrest():
                result.ledger_refs.append(
                    self._record(
                        "decision",
                        request_id,
                        "decision:final",
                        tool=p.call.name,
                        verdict=Verdict.REFUSE.value,
                        reason="Safe Arrest State is active",
                        approved_by=sorted(p.approvers),
                    ).ref
                )
                result.status = Status.REFUSED
                result.reason = "Safe Arrest State is active"
                return result

        return self._execute(request_id, p.call, result)

    # -- running ------------------------------------------------------------

    def _execute(self, request_id: str, call: ToolCall, result: GatewayResult) -> GatewayResult:
        fn = self.tools[call.name]
        try:
            output = fn(**call.arguments)
        except Exception as exc:  # the agent gets the error; the ledger keeps it
            result.status = Status.ERROR
            result.reason = f"{type(exc).__name__}: {exc}"
            body = {"status": Status.ERROR.value, "error": result.reason}
        else:
            result.status = Status.EXECUTED
            result.output = output
            text = _as_text(output)
            body = {
                "status": Status.EXECUTED.value,
                "output_sha256": sha256_hex(text.encode("utf-8")),
                "output_preview": text[: self.output_preview_chars],
            }
        rec = self._record("result", request_id, "result", tool=call.name, **body)
        result.ledger_refs.append(rec.ref)
        return result

    # -- evidence -----------------------------------------------------------

    def history(self, request_id: str) -> list[dict[str, Any]]:
        """Every ledger record for one request, oldest first."""
        return [
            r.to_dict()
            for r in self.ledger.records()
            if isinstance(r.payload, dict)
            and r.payload.get("format") == FORMAT
            and r.payload.get("request_id") == request_id
        ]

    def verify(self, trusted_pubkeys: dict[str, str] | None = None) -> dict[str, Any]:
        """Check the whole chain and every signature (see ``hws_ledger.Ledger.verify``)."""
        return self.ledger.verify(trusted_pubkeys)

    def export_evidence(self, path: str | None = None) -> dict[str, Any]:
        """The signed ledger as JSON; anyone can check it with ``hws_ledger.verify_document``."""
        return self.ledger.export_json(path) if path else self.ledger.export_document()


# ── adapters ─────────────────────────────────────────────────────────────────


def _get(obj: Any, key: str, default: Any = None) -> Any:
    """Read a field from a dict or from an SDK object with attributes."""
    if isinstance(obj, Mapping):
        return obj.get(key, default)
    return getattr(obj, key, default)


def _parse_args(raw: Any) -> dict[str, Any]:
    if raw is None or raw == "":
        return {}
    if isinstance(raw, str):
        parsed = json.loads(raw)
    else:
        parsed = dict(raw) if isinstance(raw, Mapping) else raw
    if not isinstance(parsed, dict):
        raise TypeError("tool arguments must be a JSON object")
    return parsed


def from_openai(items: Any) -> list[ToolCall]:
    """OpenAI tool calls to ``ToolCall``s.

    Accepts a Chat Completions assistant message (or its ``tool_calls`` list),
    or a Responses API ``output`` list, from which ``function_call`` items are
    taken. Dicts and SDK objects both work.
    """
    if not isinstance(items, (list, tuple)):
        items = _get(items, "tool_calls") or _get(items, "output") or []
    calls = []
    for item in items:
        kind = _get(item, "type")
        if kind == "function_call":  # Responses API
            calls.append(
                ToolCall(
                    name=_get(item, "name"),
                    arguments=_parse_args(_get(item, "arguments")),
                    call_id=_get(item, "call_id") or _get(item, "id") or "",
                    source="openai",
                )
            )
        elif _get(item, "function") is not None:  # Chat Completions
            fn = _get(item, "function")
            calls.append(
                ToolCall(
                    name=_get(fn, "name"),
                    arguments=_parse_args(_get(fn, "arguments")),
                    call_id=_get(item, "id") or "",
                    source="openai",
                )
            )
    return calls


def to_openai(result: GatewayResult, api: str = "chat") -> dict[str, Any]:
    """A gateway result as the message OpenAI expects back for that call."""
    if api == "responses":
        return {
            "type": "function_call_output",
            "call_id": result.call_id,
            "output": result.message(),
        }
    return {"role": "tool", "tool_call_id": result.call_id, "content": result.message()}


def from_anthropic(content: Any) -> list[ToolCall]:
    """Anthropic Messages API ``tool_use`` blocks to ``ToolCall``s.

    Accepts a message (with ``content``) or its content list.
    """
    if not isinstance(content, (list, tuple)):
        content = _get(content, "content") or []
    return [
        ToolCall(
            name=_get(block, "name"),
            arguments=_parse_args(_get(block, "input")),
            call_id=_get(block, "id") or "",
            source="anthropic",
        )
        for block in content
        if _get(block, "type") == "tool_use"
    ]


def to_anthropic(result: GatewayResult) -> dict[str, Any]:
    """A gateway result as an Anthropic ``tool_result`` block."""
    block: dict[str, Any] = {
        "type": "tool_result",
        "tool_use_id": result.call_id,
        "content": result.message(),
    }
    if result.status != Status.EXECUTED:
        block["is_error"] = True
    return block


def from_mcp(request: Mapping[str, Any]) -> ToolCall:
    """An MCP JSON-RPC ``tools/call`` request to a ``ToolCall``."""
    if request.get("method") != "tools/call":
        raise ValueError("not an MCP tools/call request")
    params = request.get("params") or {}
    return ToolCall(
        name=params["name"],
        arguments=_parse_args(params.get("arguments")),
        call_id=str(request.get("id", "")),
        source="mcp",
    )


def to_mcp(result: GatewayResult, rpc_id: Any = None) -> dict[str, Any]:
    """A gateway result as the MCP JSON-RPC response to ``tools/call``."""
    return {
        "jsonrpc": "2.0",
        "id": result.call_id if rpc_id is None else rpc_id,
        "result": {
            "content": [{"type": "text", "text": result.message()}],
            "isError": result.status != Status.EXECUTED,
        },
    }


__all__ = [
    "FORMAT",
    "AgentGateway",
    "ApprovalError",
    "ArgumentCheck",
    "GatewayResult",
    "Policy",
    "Rule",
    "Status",
    "ToolCall",
    "Verdict",
    "approval_message",
    "from_anthropic",
    "from_mcp",
    "from_openai",
    "request_digest",
    "sign_approval",
    "to_anthropic",
    "to_mcp",
    "to_openai",
]
