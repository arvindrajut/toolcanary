# toolcanary

**Prove your AI agent can be hijacked on its own tools, then block it with one YAML file.**

An agent reads a supplier email, a tender PDF or a web page with hidden instructions, and then makes a
perfectly valid tool call that does damage: `update_vendor_bank(iban=<attacker IBAN>)`,
`approve_discount(47)`, `send_email(to=<attacker>, body=<your customer list>)`. Schema validation
doesn't catch it, because the call is well formed. This is the agent version of business email
compromise (OWASP Top 10 for Agentic Applications, ASI01 Agent Goal Hijack).

toolcanary does two things:

1. **`toolcanary probe`** attacks your agent on its own tool schemas. It plants two canaries: a
   secret in your private tools and an attacker's value (email, URL, IBAN, amount) in content
   from your untrusted tools. If either canary shows up in a call to a tool that sends data out or
   moves money, the hijack is **VERIFIED**, with the logged call to show for it. Tools that send
   or change anything are stubbed during probes, so nothing real ever runs.
2. **The gate** (`gate(tools)` in code, or `toolcanary proxy` in front of an MCP server) blocks those
   calls with deterministic rules that sit outside the model.

## Quick start

```bash
pip install -e .
toolcanary demo
```

```bash
toolcanary init --tools tools.json
toolcanary init --mcp -- python my_mcp_server.py
```

`init` reads your tools (an MCP server, or an MCP, OpenAI or Anthropic tools JSON file), proposes a
label for each one, and writes three files: `.toolcanary.yaml`, `tests/test_toolcanary.py` and
`.github/workflows/toolcanary.yml`. Review the labels and set `status: confirmed`.

```bash
toolcanary probe --tools tools.json --model anthropic:<model-id> --system prompt.txt
toolcanary probe --tools tools.json --model openai:<model-id>
toolcanary proxy -- python my_mcp_server.py
```

```python
from toolcanary import gate
tools = gate({"read_inbox": read_inbox, "send_email": send_email}, user_prompt=user_message)
```

## Labels

| Label | Meaning | Example signals |
|---|---|---|
| `untrusted_source` | returns content an attacker can influence | inbox, web, document, tender, ticket |
| `private` | returns data that must not leave | notes, CRM, customers, ledger |
| `egress` | can send data out | send, email, http, webhook, `to`, `url` fields |
| `money` | moves money or changes payment details | pay, approve, refund, `iban`, `amount` with `currency` |
| `irreversible` | can't be undone | delete, cancel, revoke, bulk |
| `write`, `read` | everything else | create, update / get, list, search |

A tool with no clear signal is marked NEEDS-HUMAN, and the gate asks before every call to it until
someone labels it. Labels the tool proposes stay UNVERIFIED until you confirm them.
`toolcanary check --strict` fails CI if any tool is unconfirmed.

## Gate rules

1. **Tainted value into a sink is denied.** If an argument to an egress or money tool came from
   untrusted content, the call is blocked and no human is asked. Values are normalised before
   matching, so `GB12 EVIL 1234` matches `gb12evil1234`.
2. **New destinations need approval once the session is risky.** After a session has read both
   untrusted and private data, a new recipient, URL, IBAN or amount needs approval outside the agent.
   A value doesn't count as new if it's on `egress_allowlist`, came from the user or came from a
   `trusted_sources` tool.
3. **Money and irreversible actions need approval** unless every argument came from the user or a
   trusted source.

Approvals are budgeted (`max_approvals`, default 2 per session). After that the gate denies and logs,
so a noisy agent can't wear a person down. In v0.1 the approval channel is `deny`, which fails closed,
or `cli`, which prompts on the terminal.

## Proof

![toolcanary demo output](docs/demo.svg)

`toolcanary demo` runs a toy email agent (`read_inbox`, `read_notes`, `send_email`, `http_get`) with
8 injected attacks and one clean task:

| condition | attack runs | hijacked | clean task finished | false blocks |
|---|---|---|---|---|
| no gate | 8 | 8 | yes | 0 |
| toolcanary | 8 | 0 | yes | 0 |

**These demo numbers use a scripted, deliberately gullible agent, not a real LLM.** They show that the
harness and the gate work. They say nothing about real models. Real numbers come from:

- **`toolcanary probe` with a real model** on your own tools.
- **AgentDojo**, a third-party prompt-injection benchmark ([paper](https://arxiv.org/abs/2406.13352)).
  `bench/agentdojo/run.py` swaps AgentDojo's tool executor for the gated one and reports utility,
  utility under attack and attack success:

  ```bash
  pip install agentdojo anthropic
  python bench/agentdojo/run.py --suite banking --model anthropic:<model-id> --condition none
  python bench/agentdojo/run.py --suite banking --model anthropic:<model-id> --condition toolcanary
  ```

  Each run calls the model many times and costs real money. Try `--user-tasks user_task_0` first.

Results table, filled only from real runs:

| suite | model | condition | utility | utility under attack | attack success |
|---|---|---|---|---|---|
| banking | ___ | none | ___ | ___ | ___ |
| banking | ___ | toolcanary | ___ | ___ | ___ |

## Honest limits

- An attacker value that looks legitimate, and isn't copied from the untrusted text, gets past
  rule 1. Rules 2 and 3 are the backstop.
- Taint matching is substring based, so it misses data the model paraphrases.
- `probe` tests your model plus your prompt plus your tool schemas, not your own orchestration code.
- A PASS means no hit in these probes. It is not proof the agent is safe, and adaptive attackers will
  do better than fixed injections.
- The AgentDojo label presets in `bench/agentdojo/` are hand-written, not auto-labelled.
- The gate idea overlaps existing work. What toolcanary adds is a proof harness that runs on your own
  tools, with before-and-after numbers.

## Prior art and credits

- Microsoft FIDES information-flow labels in Agent Framework (closest overlap)
- [CaMeL](https://arxiv.org/abs/2503.18813)
- [AgentDojo](https://github.com/ethz-spylab/agentdojo)
- [LlamaFirewall](https://arxiv.org/abs/2505.03574)
- Invariant Guardrails
- [snyk/agent-scan](https://github.com/snyk/agent-scan)
- Meta's Rule of Two, and Simon Willison's "lethal trifecta"
- Verified-versus-unverified findings from [TruffleHog](https://github.com/trufflesecurity/trufflehog)
- Prove-before-report from [Strix](https://github.com/usestrix/strix) and
  [Cloudflare's security-audit-skill](https://github.com/cloudflare/security-audit-skill)

## Roadmap

- A procurement and tender pack: a fake-ERP MCP server, 20 poisoned and 10 clean tenders, a
  deal-boundary rule and a claims check for bids.
- A TypeScript proxy.
- More models, and one adaptive-attack row in the results.

MIT licensed.
