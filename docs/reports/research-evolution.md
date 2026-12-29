# Research evolution: journal

Work on `feat/research-evolution`, 30 December 2026. The subject is one
decision: when may [scan research](../guides/scan-research.md) call a claim
confirmed? Round one changed how a proof is weighed. Round two changed what the
model is told and measured the second look.

## Round one: weaknesses found

| # | Weakness | Effect |
|---|---|---|
| 1 | A proof was sent as request, request, control | A rate limit, an offer that runs out or a cold cache passed as proof |
| 2 | Waiting for a callback returned at once if one had ever arrived | The repeat of a slow blind SSRF was judged too early, and a control was never waited for |
| 3 | Steps extracted values from the masked, shortened answer | A proof that signs in for a bearer token could not hold |
| 4 | A proof could look only for missing text | Any error page passed |
| 5 | Every finding was `firm` | Confidence carried no information |
| 6 | A claim could be refuted with a timeout or a `429` | Real issues could be ruled out on no evidence |
| 7 | The same statement about another endpoint was refused as a duplicate | Variants of a confirmed issue were lost |
| 8 | Requests of setup steps were neither shown nor counted | The record was incomplete |
| 9 | Sizes were shown in bytes and compared in characters | Size checks failed on non-ASCII pages |

Weaknesses 1 to 5 and 9 were reproduced by the benchmark; 6, 7 and 8 were read
from the code and have tests.

## Round one: what changed

- **Order.** Request, control, control, request, ending at the first answer
  that settles it.
- **Weighing** (`app/core/research/weighing.py`). Some alternative
  explanations end a proof. Others become caveats: the model may answer them
  once with a better proof, the second look has to settle them, and a finding
  that keeps one is `tentative`. The rules are listed under
  [What counts as proof](../guides/scan-research.md#what-counts-as-proof).
- **Extraction** reads the answer as it came. The model learns only that a
  masked value was captured, and it is sent only to the host it came from.
- **Refutation** needs an answer the application gave.
- **Duplicates** are compared by wording and path.
- **Record.** Setup requests and caveats are steps in the Research tab.
- **Failure messages** give the measured duration, status or length.

Scope checks, approvals and request limits are unchanged. Approval texts name
the additional control.

## Round one: method

`python -m scripts.bench_proofs` puts claims with a known answer through the
real gate, with loopback applications and no model.

- **Development set**, 22 cases, written together with the rules.
- **First independent set**, 20 cases, and **second independent set**, 24.
  Each was written separately, by an author told not to read the gate's code
  or run it. The gate was fixed before each was measured.

The first independent set then informed new rules, so its later numbers are no
longer blind. The second was measured once, at `88e94c8e`; no rule was changed
after it.

## Round one: results

False claims confirmed **without a caveat**, and true claims accepted at all:

| Set | False, before | False, after | True, before | True, after |
|---|---|---|---|---|
| Development | 9 of 11 | 0 of 11 | 7 of 11 | 11 of 11 |
| First independent, blind | 9 of 10 | 9 of 10 | 8 of 10 | 10 of 10 |
| First independent, after new rules | 9 of 10 | 3 of 10 | 8 of 10 | 10 of 10 |
| **Second independent, blind** | **8 of 12** | **5 of 12** | **11 of 12** | **12 of 12** |

The second set in full:

| | Before | After |
|---|---|---|
| Precision, no caveat | 0.579 | 0.615 |
| Precision, caveats included | 0.579 | 0.545 |
| False-positive rate, no caveat | 0.667 | 0.417 |
| False-positive rate, caveats included | 0.667 | 0.833 |
| False-negative rate | 0.083 | 0 |
| True claims with a caveat | 0 | 4 of 12 |
| Requests | 95 | 124 |

### Reading them

- The development set flattered the gate. On the first blind set the new order
  and echo rule stopped no more false claims than before.
- On the second blind set fewer false claims pass unremarked, but **more pass
  in total** (10 against 8). Several used to be turned away only because of
  weakness 2, which turned true claims away as well.
- A caveat is a weak signal: it fell on 5 of the 10 false claims that passed
  and on 4 of the 12 true ones.
- With 12 claims of each kind, a difference of three is an indication, not a
  measurement.

## Round two: weaknesses found

Round one settled what repeats. Round two looked at what the model is told and
at who decides what an answer means.

| # | Weakness | Effect | Shown by |
|---|---|---|---|
| 10 | A test's brief was cut from the front of each list, whatever the address | Finds about the address were missing while unrelated ones were shown | `bench_briefs` |
| 11 | A list that was cut to nothing said "none" | The model was told something false | `bench_briefs` |
| 12 | Many records of one route filled a list | On a crowded site the first look named 1 of 31 routes | `bench_briefs` |
| 13 | Every finding was "already confirmed", also an unverified lead or a dismissed one | Guesses were passed on as facts | reading, tests |
| 14 | Nothing was remembered from earlier scans | Refuted ideas were tested again | reading, tests |
| 15 | A `401` after the session ended could refute a claim | A real access issue could be ruled out on no evidence | reading, tests |
| 16 | Evidence did not say which account sent a request | An access claim could not be judged from its record | reading, tests |
| 17 | The second look had never been measured | Nobody knew what it was worth | - |

## Round two: what changed

- **Briefs** (`app/core/research/surface.py`). A list holds what belongs to the
  address, the nearest first, and says what it leaves out.
- **Standing** (`app/core/research/standing.py`). Each finding is told as
  proven, validated, detected, a lead, dismissed or marked fixed.
- **Memory.** The first look is told what earlier scans of the target settled,
  dated, as a lead and never as a result. The second look is not told.
- **Severity.** The second look may lower it. No model raises it.
- **Joining.** A proof joins an existing finding only when both name the same
  weakness and parameter and that finding has no proof yet.
- **Ended sessions.** A `401` to an account that should be signed in refutes
  nothing.
- **Record.** The proof says who sent each request, and Phantom counts the
  requests the second look really sent.

The gate's rules did not change in this round. Scope, approvals and limits did
not change either.

## Round two: method

- **Briefs**, `python -m scripts.bench_briefs`: two made-up applications, no
  model. The cases and the fix have the same author, so this is a development
  set: it shows the defect is gone, not that no other exists.
- **Third independent set** for the gate, 24 cases, by an author who had not
  read the gate. Measured once, on an unchanged gate.
- **Second look**, `python -m scripts.bench_second_look`: the third set served
  to a reviewer with the real brief and functions, without the truth or the
  case names. Two model reviewers of a middle tier took 12 claims each, once
  per arm. The harness counted their requests.

## Round two: results

Briefs:

| | Before | After |
|---|---|---|
| Finds about the address that were told | 25 of 40 | 40 of 40 |
| Unrelated finds told | 59 | 0 |
| Lists that wrongly said "none" | 15 | 0 |
| Routes named on a crowded site | 1 of 31 | 31 of 31 |
| Characters | 8859 | 6741 |

The gate alone, third set, blind:

| | No caveat | Caveats included |
|---|---|---|
| True claims accepted | 11 of 12 | 12 of 12 |
| False claims accepted | 8 of 12 | 12 of 12 |
| Precision | 0.579 | 0.5 |

The second look on the same 24 claims:

| | As it is | With a new instruction and rule (rejected) |
|---|---|---|
| True claims confirmed | 12 of 12 | 12 of 12 |
| False claims confirmed | 2 of 12 | 2 of 12 |
| False claims refuted / left open | 9 / 1 | 10 / 0 |
| Precision | 0.857 | 0.857 |
| Requests | 28 | 55 |
| Firm: true / false | 11 / 2 | 4 / 2 |

### Reading them

- **The gate shows that an effect repeats, not what it means.** On this set it
  turned no false claim away. Alone, it is not evidence of a vulnerability.
- **The second look does most of the judging**: false claims accepted fell from
  12 to 2 and no true claim was lost.
- **The rejected change.** The instruction was to name the dullest explanation
  and test it; the rule made a finding tentative when the second look had sent
  no request of its own. The same two false claims were confirmed in both
  arms, at twice the requests. The rule took "firm" from seven true claims and
  from neither false one. Both were removed.
- **The two that pass** are a long wait from a long text, taken for a costly
  pattern, and a search that does sums, taken for template injection. In the
  second arm the reviewer sent 9 and 2 requests about them and collected more
  of the same effect. Neither asked what else would cause it.
- **A reviewer's account of itself is not evidence.** One reported at least one
  request for every claim; the harness counted none for 6 of its 12. This is
  why Phantom shows its own count.

## Evidence and reasoning quality

| Question | Measured | Answer |
|---|---|---|
| Does an accepted proof repeat? | Yes, three independent sets | Yes, with the order's known gap |
| Does an accepted proof mean what it says? | Yes, one set, one run per arm | Mostly, after the second look |
| Does "tentative" separate false from true? | Yes | Weakly: 4 of 12 false and 1 of 12 true on the third set |
| Is the model told what is known? | Development set only | Yes |
| Do better briefs lead to more true findings? | **No** | Unknown |
| Does the memory of earlier scans help? | **No** | Unknown |

## What it does not show

- No whole research run with a model was measured, so nothing here says how
  many vulnerabilities a scan finds.
- With 12 claims of each kind and one run per arm, a difference of one or two
  claims means nothing. The second look's 2 of 12 could well be 0 or 5.
- One kind of reviewer took part, each with several claims in one conversation;
  a scan uses a conversation per claim. The reviewers were asked to use the
  harness's functions, and it cannot rule out that one reached an application
  directly.
- The author of the rejected instruction had seen the names of the third set's
  cases, so that arm was not blind. It still did not help.
- The false claims are chosen to be hard. Their rate is not that of a scan.
- The authors of the independent sets had seen the format, and are not a sample
  of real applications.

## Remaining limitations

- A sound experiment with the wrong meaning still passes when the reviewer
  shares the mistake.
- The order defeats two servers taking turns, not three.
- A callback proof takes about 14 seconds, since each control is waited for in
  full. A proof that holds takes four requests, and one more data-changing
  request where it changes data.
- "Near an address" is judged by path. Finds about the same object under
  another route count as elsewhere: they are counted in the brief, not listed.
- Earlier scans are matched by target and wording, so a reworded idea may be
  tested again.
- Autopilot lists tentative findings under Limitations, so a true finding with
  an unsettled caveat is not among the proven ones.
- All three independent sets are spent.

## Roadmap

1. Record whole research runs against applications with known weaknesses, before
   and after the new briefs. This is the largest open question.
2. Repeat the second look several times and with other models, one conversation
   per claim, to learn how much the numbers move.
3. Write a fresh independent set. Then try asking the second look for a request
   whose answer would differ under the competing explanation, instead of for
   more requests.
4. On that set, try the open ideas for the gate: a random unknown address
   beside proofs that read a page, a note when an answer came after a redirect,
   a fifth request where several servers answer. The second look catches most of
   these today, so they come after 1 to 3.
