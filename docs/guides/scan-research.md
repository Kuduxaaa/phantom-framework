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

## What the model can do

Beyond sending requests and reading answers, the research model has:

- **Structured bodies.** `body_json` sends a JSON body with
  `Content-Type: application/json`; `body_form` sends a URL-encoded form.
  The model does not have to hand-roll JSON or form bodies.
- **Redirect following.** `follow_redirects` follows up to 5 redirects,
  each hop scope-checked, so the model can validate where an open redirect
  lands and reach content behind a redirect chain.
- **Request chaining.** A request can carry `extractors` (regex, header,
  json) that capture a value from one answer into a named variable. The
  next request in the same turn uses `{{name}}` in its URL, headers or
  body. This lets the model test CSRF-protected endpoints, multi-step
  flows, and stateful vulnerabilities.
- **Cookie jar.** Cookies the target sets are kept for the account the
  model sends as, and the next request carries them. The model does not
  need to read `Set-Cookie` and add a `Cookie` header itself — the
  cookie jar carries the session. When the server deletes a cookie
  (`Max-Age=0` or an `Expires` in the past, as on a logout), the jar
  drops it, so the model does not keep sending a session the server
  revoked.
- **Multi-step proofs.** A proof can carry `steps`: a chain of requests
  that establishes the state the proof needs (log in, get a token)
  before the final request that shows the problem. The chain runs before
  each repeat and before each control; the last step's answer is what the
  expect checks run on. A token a step captures is used as it came; the
  model is told only that there is one, and a masked one goes to no other
  host than the one it came from. This lets the model prove stateful
  vulnerabilities it can now find behind authentication.
- **Encoding helpers.** The `encode` function transforms a value: base64,
  URL-encode, hex, a hash (md5, sha1, sha256), or a random canary. The
  model does not have to hand-roll serialization.
- **Platform tools.** `signature_list` and `signature_get` browse the
  detection library; `recon_list` and `recon_get` read what recon learned;
  `access_check_list` and `access_check_get` read a broken-access matrix.
  They read what the scan found without sending anything.
- **Scan artifacts.** The model sees the crawler's forms (with their
  inferred default values), parameter values, the path segments that look
  injectable, the pages the crawler visited, the files it noted, the
  reflection map, the normal response times per endpoint, the signature
  coverage, the cookies, and the JSON/XML/API request surfaces the
  signatures did not test. A test sees what belongs to its address, the
  nearest first, and every list says what it leaves out.
- **The scan's findings, each with how far it is shown**: `proven` by
  research, `validated` by somebody, `detected` by a check nobody verified,
  a `lead`, or `dismissed`.
- **What earlier scans settled.** The first look at a target is told what
  research of its earlier scans confirmed, ruled out or left open, with the
  date, and what you made of the findings. It is a lead: the application may
  have changed.

## How it works

1. **Look.** It reads what the crawler and the signatures found and asks
   for a few pages of its own, then writes down hypotheses. The findings
   already confirmed are shown (via the scan artifacts), and the prompt tells
   the model it can call `finding_get` to read the proof that worked. For each
   confirmed finding, it considers whether the same vulnerability applies to
   a related endpoint, parameter, or encoding — and adds it as a hypothesis
   that follows from the confirmed one. A confirmed finding's variants are
   sharp, not vague.
2. **Test.** The most promising one goes first. The model sees the other
   hypotheses and their outcomes — each with its endpoint URL, and a confirmed
   one names its finding id — the findings already confirmed, the crawler's
   forms and parameter values for the endpoint under test, the reflection map,
   the normal response times, the JSON, XML and API request surfaces the
   signatures did not test, the path segments that look injectable, the form
   defaults the crawler inferred, the cookies the session carries, and the
   signature coverage (what already ran and what matched) — all filtered to
   the endpoint under test — and the hypothesis's severity and priority, so it
   can calibrate proof rigor — and can browse the scan's findings,
   observations, signatures, recon and access checks on demand — so it can
   apply a confirmed pattern to a related endpoint and avoid re-testing a
   refuted one. The prompt tells it to: call `finding_get` on a confirmed
   hypothesis to read the proof that worked, and use the findings list to
   avoid re-proving what is already on the record. Settled hypotheses
   (confirmed, refuted, inconclusive) are shown first — they carry outcomes
   the model can learn from — followed by the ones still in progress. A
   result can lead to a new hypothesis: one that follows from it, a narrower
   one, or another explanation for the same thing. A hypothesis that follows
   from another is given the requests the earlier one rested on, so it can
   build on what was already shown rather than start over.
3. **Prove.** To call something confirmed, the model must hand over a
   request, the checks its answer must pass, and a control request whose
   answer must not pass them. The model is given the crawler's endpoints,
   the forms it found with their inputs and inferred default values, the
   parameter values seen in traffic, the path segments that look injectable,
   the pages the crawler visited, the files it noted, the JSON/XML/API
   request surfaces the signatures did not test, the reflection map (which
   parameters reflected input and how), the normal response times per
   endpoint, the signature coverage (what ran and what matched), the cookies
   the session carries, and what the signatures already found. It can also
   browse the platform's read-only tools: `signature_list` and
   `signature_get` to read the detection library, `recon_list` and
   `recon_get` to see what recon learned, and `access_check_list` and
   `access_check_get` to read a broken-access matrix. The checks are `word`, `status`, `regex`, `size`, `dsl` and
   `callback`. Use `dsl` for a timing check (`duration > 5`) to prove a
   blind injection that only answers slowly — time-based SQLi, blind
   command injection — `regex` for an error pattern, `size` for a length
   difference, `callback` for a blind vulnerability that calls back (SSRF,
   XXE, command injection). Mint a callback URL with `callback_create`, put
   it in a request; if the target reaches it, the `callback` check holds.
   A `regex` is bounded and checked for catastrophic backtracking before
   it runs, so a target's page cannot slow the workstation down. Phantom
   sends the request, the control twice and the request again, compares the
   answers itself, and stops at the first one that settles it. What a proof
   must get past is under [What counts as proof](#what-counts-as-proof). The model has 3 tries to get a proof right; each failure tells
   it which check did not hold, the flow_ids to examine, and how many tries
   it has left. After 3 failures the model must decide refuted or
   inconclusive. Then the model is asked again, in a separate conversation that
   sees the evidence and not the earlier reasoning, to find another
   explanation. When the proof has steps, the second look sees each step's
   response (the setup requests) before the final answer, so it can verify
   the setup worked — not just the final answer. The second look sees the
   request alongside each response — what was sent vs. what came back — so
   it can judge the proof's logic, including the control's request, which is
   the one that must not pass the same checks. The second look also sees the
   crawler's artifacts for the claim's endpoint — forms, parameter values,
   reflection map, timing baselines, signature coverage, cookies — so it can
   craft a well-formed request of its own to disprove the claim. It sees a
   per-check verification matrix: for each check, whether it held for the
   request, the repeat, and the control — including callback checks the
   check cannot evaluate itself (it has no OOB access). Each request
   of the proof counts only the callbacks that arrived for it. It also sees
   what the proof leaves open, and is asked to settle that first. It sees how
   many requests the scan has left, so it knows whether it has budget to send
   one. The second look retries on a transient failure (a timeout, a rate
   limit) so a single hiccup does not discard a confirmed finding. The proof
   that backs a confirmed finding is shown in the Research tab: the steps that
   establish the state (when the proof has them), the request, the expect
   checks, and the control. Each step in the research log shows the request
   URL with its HTTP status code and response duration, the request and
   response body excerpts inline, and links to the full request/response in
   the proxy history, so you can see what was sent and received without
   leaving the hypothesis. When a proof has steps, each step's extractors
   are shown too — the values it captures into named variables, used as
   `{{name}}` in the next step — so the chaining logic is visible and the
   proof is reproducible from the finding alone.
   What the second look confirms is looked at once more, by a conversation
   that knows nothing of the first. If the two disagree, the finding is kept
   as tentative and says why the other did not agree.
4. **Record.** Only what passes all of that becomes a
   [finding](./findings.md), with status New and its four
   requests attached. When a check already found the same weakness in the
   same parameter, the proof joins that finding instead. The second look may
   lower the severity and never raises it. How many requests the second look
   sent itself is counted and shown, since its reason may claim more than it
   did; who sent each request of the proof is shown too. Its confidence is **firm**, or **tentative** when the
   proof leaves something open, and the Research tab says what. The proof's request, control and steps are stored with their
   bodies — structured bodies (JSON, form) are serialized so you see what
   the model sent, not an empty body. The extractors on each step are
   stored too — the values it captures into named variables, used as
   `{{name}}` in the next step — so the proof's chaining logic is in the
   record, not just the requests. The proof's request, control and steps
   carry their response status codes, so the user sees the outcome alongside
   the setup — including what each setup step returned. When the proof has
   steps, the setup
   requests (login, token fetch) are linked to the finding as setup steps,
   so you can click through to the full request/response in the proxy
   history — not just the request and control. Everything else stays in
   the Research tab. A hypothesis the model cannot settle (it ran out of
   rounds without deciding) is marked inconclusive and the research moves
   on — a hard hypothesis does not stop the scan from testing the easier
   ones that follow.

## What counts as proof

A proof is an experiment, and Phantom reads it as one, without a model.

It does **not hold** when:

- the request fails its checks, at first or when it is repeated;
- a control passes them. The controls stand between the two requests, so a
  limit that is reached, a cache that warms up or two servers taking turns
  show in them;
- a control is turned away (`429`, `502`, `503`, `504`) or gets no answer;
- a delay is less than 0.25 s, or less than the controls vary by, away from
  the controls;
- every check only looks for something that is missing, or a `dsl` check
  cannot be read;
- the scan has too few requests left to finish it;
- what came back plainly has no effect: markup inside a text field or in an
  answer no browser renders, a payload that was only repeated, a value shown
  as asterisks;
- one of Phantom's own requests shows a more ordinary explanation.

Those requests, up to three, follow a proof that holds. Each asks one thing:

| When the proof | Phantom asks |
|---|---|
| is a delay | whether the same payload is as slow when it asks for none, or plain text of the same length |
| is a callback from inside a payload | whether the address alone is visited as well |
| is a sum in template syntax | whether the sum is worked out without the syntax |
| climbs out of a folder | whether the file name alone gives the same |
| is a condition that is always true | whether another true condition gives the same |
| names a record or an address | whether one that cannot exist gives the same |
| rests on the value of a header | whether the header is needed at all |
| is an answer for an account | whether somebody not signed in gets it too |

They go to the same address with the same method, through the same scope and
stop checks, and are never sent for `PUT`, `PATCH` or `DELETE`, when a setup step
changes data, or for a `POST` with setup steps. For any other `POST`, the approval you are asked for lists them. The
Research tab shows each with its answer, and the second look reads them.

It holds but **leaves something open** when:

- the text the checks look for was sent by the proof itself, and is not
  markup in a page;
- a redirect stays on the site, or an origin is allowed without credentials;
- the control of a delay leaves the payload out instead of asking for none;
- the control of a callback does not carry the callback address;
- the control is only the same request as nobody;
- the control differs in more than one thing, or ends in an error other than
  `401` and `403`.

The model is told what is open and may hand in a better proof once; if it
has none, the one that held goes on. A finding with something left open, or
one that two independent looks disagree about, is tentative, and an
[Autopilot](./autopilot.md) report lists it under Limitations and not among
the proven ones.

What an answer *means* is beyond these rules: whose record it is, or whether
it was shared on purpose. That is left to the second look and to you. How
often the rules are right is measured by the
[proof benchmark](./benchmark.md#the-proof-benchmark).

A hypothesis is ruled out only on a request the application dealt with. A
timeout, a rate limit or a gateway error rules out nothing, and neither does
a `401` to an account that should be signed in: its session may be over.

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

Research ends when it has nothing left to test or reaches a limit. The
summary says which under `result_summary.research.ended`: `done`, `time`,
`tokens`, `requests`, or `model` when the model failed while looking for
more.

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
