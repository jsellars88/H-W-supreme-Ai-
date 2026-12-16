"""Run an AI agent's tool calls through the WhiteSwan Agent Gateway. No API key needed.

    python examples/agent_gateway_demo.py

The "model response" below has the same shape as an Anthropic Messages API
reply with three tool_use blocks. In a real agent you would pass
``response.content`` from the SDK instead. The demo shows one call that runs,
one that is refused, and one that waits for two people to sign off, then
checks the signed ledger and writes it to agent_evidence.json.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from hws_gateway import (  # noqa: E402
    AgentGateway,
    Policy,
    from_anthropic,
    sign_approval,
    to_anthropic,
)
from hws_ledger import KeyCustody, verify_file  # noqa: E402

policy = Policy.from_dict(
    {
        "default": "hold",
        "rules": [
            {"tool": "lookup_*", "verdict": "allow"},
            {"tool": "refund_customer", "verdict": "hold", "approvals": 2},
            {"tool": "close_account", "verdict": "refuse", "reason": "humans only"},
        ],
    }
)

# Two approvers, each with their own Ed25519 key.
ops_lead, finance_lead = KeyCustody(), KeyCustody()

gw = AgentGateway(
    policy=policy,
    approvers={"ops_lead": ops_lead.pubkey_hex, "finance_lead": finance_lead.pubkey_hex},
    agent_id="support-agent-1",
)


@gw.tool()
def lookup_order(order_id):
    return {"order_id": order_id, "status": "delivered", "total": 120.0}


@gw.tool()
def refund_customer(order_id, amount):
    return f"refunded {amount} on {order_id}"


@gw.tool()
def close_account(customer_id):
    return f"closed {customer_id}"


model_reply = [
    {"type": "text", "text": "I'll check the order, refund it and close the account."},
    {"type": "tool_use", "id": "toolu_01", "name": "lookup_order", "input": {"order_id": "A17"}},
    {
        "type": "tool_use",
        "id": "toolu_02",
        "name": "refund_customer",
        "input": {"order_id": "A17", "amount": 120.0},
    },
    {"type": "tool_use", "id": "toolu_03", "name": "close_account", "input": {"customer_id": "C9"}},
]

print("Agent asked for 3 tool calls:\n")
for result in gw.run(from_anthropic(model_reply)):
    print(f"  {result.tool:16} -> {result.status.value:8} {to_anthropic(result)['content']}")

print("\nWaiting for sign-off:")
for held in gw.pending():
    print(f"  {held['tool']} {held['arguments']} needs {held['approvals_needed']} approvals")
    rid, digest = held["request_id"], held["request_digest"]
    gw.approve(rid, "ops_lead", sign_approval(ops_lead, digest))
    done = gw.approve(rid, "finance_lead", sign_approval(finance_lead, digest))
    print(f"  after 2 signatures -> {done.status.value}: {done.output}")

check = gw.verify()
print(f"\nLedger: {check['entry_count']} signed records, valid={check['valid']}")
out = Path("agent_evidence.json")
gw.export_evidence(str(out))
ok, msg = verify_file(str(out))
print(f"Evidence file {out} checks out independently: {ok} ({msg})")
