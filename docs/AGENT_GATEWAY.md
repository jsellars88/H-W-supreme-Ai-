# WhiteSwan Agent Gateway

`hws_gateway.py` puts an AI agent's tool calls through a written policy and
records every step in the Decision Ledger (`hws_ledger.py`), where each record
is hash-chained and Ed25519-signed.

It answers the question an insurer, auditor or customer asks about an AI
agent: *what did it try to do, who allowed it, and can you prove the record
was not edited afterwards?*

## What it does

For every tool call an agent makes:

1. **Request** is recorded: the tool, the arguments (or only their SHA-256),
   the agent id and the model's call id.
2. **Decision** is made from the policy and recorded with the rule that
   matched and a digest of the whole policy:
   - `allow`: the tool runs now.
   - `hold`: the tool waits until N registered approvers sign off.
   - `refuse`: the tool never runs.
3. **Approvals** for held calls are Ed25519 signatures from keys you register.
   Each signature covers a digest of the request id, the tool name and the
   exact arguments, so it cannot be reused on another call or survive a change
   to the arguments. Each approver counts once. One signed "deny" refuses the
   call.
4. **Result** is recorded: a SHA-256 of the output and a short preview, or the
   error the tool raised.

A tool that no rule names gets the policy's default, which is `hold`, so a new
tool never runs unattended by accident. A tool the gateway does not know is
refused.

If you pass the WhiteSwan kernel `Governor` (or any object with a
`sas_active` attribute), every call is refused while Safe Arrest State is
active, including held calls whose approvals arrive during the arrest.

## Try it

```bash
python examples/agent_gateway_demo.py
```

No API key is needed. The demo feeds in a model reply shaped like an
Anthropic Messages API response with three tool calls: one runs, one is
refused, and one waits for two signatures. It then checks the ledger and
writes `agent_evidence.json`, which anyone can check on their own with:

```bash
python hws_ledger.py agent_evidence.json
```

## Try it in a browser

The website has a phone-friendly demo at `/demo` (`app/demo.py`,
`app/templates/demo.html`). A visitor picks an action a sample support agent
wants to take (look up an order, refund $120, close an account, email every
customer), sees the policy's answer, signs off as two sample approvers, flips
Safe Arrest, checks the ledger, watches an edited copy fail the check, and
downloads the record to check with `python hws_ledger.py`.

The tools are stand-ins and the keys are made per visit and thrown away. Each
visitor gets their own gateway in memory, found by an HttpOnly cookie, with a
cap of 60 actions per visit, 200 visits at once and 30 minutes idle. State
lives in one process, so the site must run with one gunicorn worker (the
default, and what Render uses today); a restart starts everyone over.

Run it locally:

```bash
pip install -r requirements.txt
gunicorn app.main:app --bind 127.0.0.1:8080   # then open http://127.0.0.1:8080/demo
```

## Use it with an agent

```python
from hws_gateway import AgentGateway, Policy, from_anthropic, to_anthropic
from hws_ledger import Ledger, SQLiteStore

gw = AgentGateway(
    policy=Policy.from_json("agent_policy.json"),
    ledger=Ledger(store=SQLiteStore("agent_ledger.db"), key_path="gateway.key",
                  domain="hws-agent-gateway"),
    approvers={"ops_lead": OPS_LEAD_PUBKEY_HEX},
    governor=governor,  # optional WhiteSwan Governor
)

@gw.tool()
def lookup_order(order_id): ...

# Anthropic Messages API
results = gw.run(from_anthropic(response.content))
messages.append({"role": "user", "content": [to_anthropic(r) for r in results]})
```

| Agent stack | Calls in | Results out |
|-------------|----------|-------------|
| OpenAI Chat Completions | `from_openai(message)` | `to_openai(result)` |
| OpenAI Responses API | `from_openai(response.output)` | `to_openai(result, api="responses")` |
| Anthropic Messages API | `from_anthropic(response.content)` | `to_anthropic(result)` |
| MCP server (`tools/call`) | `from_mcp(request)` | `to_mcp(result, rpc_id)` |

Held and refused calls go back to the model as error results that say the
tool has not run, so the agent does not assume it did.

### Approving a held call

```python
from hws_gateway import sign_approval

for held in gw.pending():
    sig = sign_approval(ops_lead_key, held["request_digest"])  # on the approver's side
    gw.approve(held["request_id"], "ops_lead", sig)
```

### Policy file

```json
{
  "version": "2026-12-16",
  "default": "hold",
  "rules": [
    {"tool": "lookup_*", "verdict": "allow"},
    {"tool": "refund_customer", "verdict": "hold", "approvals": 2},
    {"tool": "close_account", "verdict": "refuse", "reason": "humans only"}
  ]
}
```

Rules are checked in order and the first match wins. `tool` takes glob
patterns such as `read_*`.

## Evidence

`gw.verify()` walks the chain and checks every signature. `gw.export_evidence(path)`
writes the signed ledger as JSON for someone else to check with
`hws_ledger.verify_file`, without trusting you. `gw.history(request_id)`
returns every record for one call.

Set `record_arguments=False` to keep only a SHA-256 of each call's arguments
in the ledger, for calls that carry personal or secret data.

## Limits today

- Held calls wait in memory. If the process restarts, the request and decision
  are still in the ledger, but the call has to be made again.
- Approvers sign with keys you hand them; there is no approval web page or
  phone flow yet.
- The gateway runs tools in the same Python process. A network proxy in front
  of a remote MCP server is a later step.

This is separate from `hws-governed-core/`, which is a small HTTP gateway
over a stub kernel and does not handle agent tool calls.
