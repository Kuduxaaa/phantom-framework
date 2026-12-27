# Scan research

Signatures find what someone already described. Research looks at the
application in front of it, writes down what could be wrong and why, and
tests each idea. It is part of a **Full** [scan](./scans.md): after the
crawler and the signatures, before the access check. Standard and Quick
leave it out.

It needs a [model](../agents/model-providers.md). With none connected the
scan does everything else and says that this stage was left out.

## What you see

Start a Full scan. The first time, one line under the form says which
provider will see what the scan reads, and **Agree and start** is your
agreement. After that nothing is asked. While a model is connected, a scan
that researches needs one: it is chosen right in the form, and research is
never skipped quietly. The API answers `409` with
`research_model_required` when none is chosen.

The scan's page has a **Research** tab:

- What it is doing now, and why.
- Its hypotheses, each under the one that led to it, with a state:
  waiting, testing, checking the proof, confirmed, ruled out, not settled
  or left out. What was still waiting when the scan ended is shown as not
  tested.
- Inside a hypothesis: the reason, what would prove it and what would
  disprove it, every request made for it with its purpose, and the
  evidence.
- How many requests and tokens it has used.

These are short reasons the model states for the record, not a transcript
of its thinking.

## How it works

1. **Look.** It reads what the crawler and the signatures found and asks
   for a few pages of its own, then writes down hypotheses.
2. **Test.** The most promising one goes first. A result can lead to a new
   hypothesis: one that follows from it, a narrower one, or another
   explanation for the same thing. A hypothesis that follows from another
   is given the requests the earlier one rested on, so it can build on what
   was already shown rather than start over.
3. **Prove.** To call something confirmed, the model must hand over a
   request, what its answer must contain, and a control request whose
   answer must not contain it. Phantom sends the proof twice and the
   control once and compares the answers itself. Then the model is asked
   again, in a separate conversation that sees the evidence and not the
   earlier reasoning, to find another explanation.
4. **Record.** Only what passes all of that becomes a
   [finding](./findings.md), with status New and its three requests
   attached. Everything else stays in the Research tab.

## Your say in it

While the scan runs you can put a hypothesis first (**Test next**), leave
one out, or write to it. It can also ask you: for a second test account,
say. A question or a request for approval waits ten minutes while other
hypotheses go on, and what stays unanswered ends as not settled.

The agent in the chat can do it for you: say "focus on auth" while a scan
runs. It reads the research with `scan_research` and steers it with
`scan_steer`, which needs the `testing.execute` grant and asks first unless
approvals are bypassed. What it said shows in the Research tab as the
agent's. Questions and approvals stay yours.

| Request | What happens |
|---|---|
| `GET`, `HEAD`, `OPTIONS` | Sent without asking |
| Any other method | Waits for your yes, each time |

To start a scan and walk away, turn on **Run unattended** under **More
options** (or `config.research.unattended`). The research then approves its
own data-changing test requests instead of waiting for you. Everything
under [What it cannot do](#what-it-cannot-do) still holds: every request is
checked against the scope, the engagement rules and the emergency stop, and
credentials are never sent. Each auto-approval is recorded in the
hypothesis's steps.

### Point it at something

Give the research an **objective** — an access boundary, a class of bug, an
area of the site — under **More options** (or `config.research.objective`),
and it hunts toward that: the objective steers which hypotheses it writes
down and which leads it follows, while a clearly serious issue outside it
is still worth a note. Leave it empty for an open-ended scan. A directed
scan also keeps looking for new leads over more rounds than an open-ended
one, which stops sooner to avoid wandering; both stay inside the same
request, time and token limits. The objective never reaches the
independent proof check, so what confirms a claim stays its own question.
The scan's summary records it under `result_summary.research.objective`.

## What it cannot do

- Leave the site being scanned. Every request passes the same gate as the
  rest of the scan: [scope](./workspace.md#scope-rules) when it is on, the
  engagement rules and the emergency stop.
- Reach the workstation itself.
- See credentials. It works with masked values, which Phantom fills in
  when a request is sent.
- Take orders from the target. What a page says is passed on as data, and
  none of the limits above depend on the model behaving.

Pausing the scan pauses the research before its next request; cancelling
ends it.

## Limits

Research ends when it has nothing left to test or reaches a limit.

| Started from | Requests | Minutes | Tokens |
|---|---|---|---|
| Full | 600 | 120 | 3,000,000 |
| Standard, with the stage turned on | 200 | 45 | 1,000,000 |
| Quick, with the stage turned on | 60 | 15 | 300,000 |

Change them under **More options**. In the API, name `research` in
`config.engines` and set its limits in `config.research`:

| Option | Default | Range |
|---|---|---|
| `max_requests` | `200` | 20 to 5000 |
| `max_minutes` | `45` | 1 to 1440 |
| `max_tokens` | `1000000` | 10,000 to 50,000,000 |
| `objective` | _(none)_ | up to 2000 characters |

A scan started by an agent, or run on an execution environment, has no
research.

## REST

| Route | Does |
|---|---|
| `GET`, `PUT /api/v1/scan-research-model` | The model scans use. `PUT` takes `provider_id`, `model` and `confirm_sharing`; `provider_id: null` turns research off |
| `GET /api/v1/scans/{scan_id}/research` | Hypotheses, steps, use and waiting approvals |
| `POST .../research/messages` | Tell it something: `{ "text": "…" }` |
| `PATCH .../research/hypotheses/{id}` | `{ "action": "next" }` or `"drop"` |
| `POST .../research/hypotheses/{id}/answer` | Answer its question: `{ "text": "…" }` |

These are for you only and have no MCP tools. `scan.research` announces
that something changed. The scan's summary keeps the totals under
`result_summary.research`.
