# Research evolution: journal

Work on `feat/research-evolution`, 30 December 2026. The subject is one
decision: when may [scan research](../guides/scan-research.md) call a claim
confirmed? Round one changed how a proof is weighed. Round two changed what the
model is told and measured the second look. Round three tested ordinary
explanations, measured on two new sets, and asks for two looks that agree.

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

## Round three: weaknesses found

| # | Weakness | Effect | Shown by |
|---|---|---|---|
| 18 | The gate noted ordinary explanations and tested none | False claims passed with or without a caveat | spent sets |
| 19 | A secret Phantom masked looked like one the application protects | The second look turned down a real leak | fourth set |
| 20 | One reviewer decided alone what is called proven | Its chance mistakes became proven findings | fifth set |
| 21 | Round two's "2 of 12" came from one run | The second look was thought better than it is | fourth set |

## Round three: what changed

- **Rival experiments** (`app/core/research/rivals.py`). After a proof holds,
  Phantom sends up to three requests of its own, each testing one duller
  explanation. For a `POST` the approval lists them word for word; proofs whose
  requests could differ from that list get none.
- **Masking.** An answer says how many values Phantom hid.
- **Two looks.** What the second look confirms is looked at once more, by a
  conversation that knows nothing of the first. If they disagree, the finding
  is kept as tentative with the reason of the other.
- **Two fixtures** of the development set answered any record and slept for any
  delay. They were corrected, since nothing outside could tell them from false
  claims.
- **An answer is no longer lost.** A user who answered a question just as the
  research was about to end had the answer dropped and the hypothesis left
  untested. An intermittent test failure led to it.

## Round three: method

Two new sets of 40 claims each, half of them true, by separate authors who did
not read the gate. The version was committed before each was run, and the
removal of the rival experiments was agreed before the fifth set existed: if
they held back no false claim there either, they would go. Each gate figure is
the same in three runs. The second look was run once per version on the fourth
set and three times per version on the fifth, by model reviewers of a middle
tier who did not know which version they had.

## Round three: results

False claims accepted by the gate alone, before and after the rival
experiments:

| Set | Before | After | True claims accepted, both |
|---|---|---|---|
| The four spent sets | 35 of 45 | 15 of 45 | 45 of 45 |
| **Fourth, unseen** | **19 of 20** | **19 of 20** | 19 of 20 |
| **Fifth, unseen** | **20 of 20** | **19 of 20** | 20 of 20 |

(The spent sets are the development set and the three independent ones.) They
cost 12% and 7% more requests on the unseen sets.

False claims confirmed by the second look, each number one run:

| Set | Before | After | True claims, before | True claims, after |
|---|---|---|---|---|
| Fourth | 8 of 19 | 6 of 19 | 19 of 19 | 18 of 19 |
| Fifth | 3, 3, 0 of 20 | 3, 1, 2 of 19 | 19, 20, 19 of 20 | 18, 19, 19 of 20 |

"After" on the fifth set also had an instruction for the reviewer: read what the
application says, follow the effect to its end, vary what the claim says
decides. It made no difference and was **removed**.

Had two looks been needed to agree, worked out from the same verdicts:

| Set | False claims, one look | Two that agree | True claims, two that agree |
|---|---|---|---|
| Fourth | 8 and 6 of 19 | 5 of 19 | 18 of 19 |
| Fifth, before | 3, 3, 0 of 20 | 1, 0, 0 | 19, 19, 19 of 20 |
| Fifth, after | 3, 1, 2 of 19 | 1, 0, 0 | 18, 18, 19 of 20 |

### Reading them

- **Listing dull explanations does not generalise.** The rules removed 20 of 35
  false claims they were written against and 1 of 39 they were not. That one
  was refuted by every reviewer without them. They stay only because the rule
  agreed beforehand was to remove them if they caught nothing.
- **The second look varies more by set and by run than by version.** Its share
  of false claims confirmed ran from 0 to 0.42.
- **Its mistakes are mostly not the same twice.** That is why two looks help.
  Where the claims mislead every reader alike, as on the fourth set, they help
  little.

### Which false claims get through

- **A step on the way taken for the end.** A discount still shown that the
  order does not grant, a used link whose form opens and whose change is
  refused, a number taken for a code.
- **Intended or public, and said so elsewhere.** A sample file, a legal notice,
  articles opened for search engines, a paper on the notice board.
- **The right effect with the wrong cause.** A slow answer for a whole domain
  taken for a known account, a fixed answer for some ports taken for a scan, a
  page that was broken anyway.

The true claim most often lost needed a pattern worked out over several values:
five of six reviewers on the fifth set missed how gift cards are numbered.

## One whole run with a model

### Written before the run

- **Command:** `python -m scripts.bench_research`, once, with the crawler, the
  reflection check and the research stage.
- **Application:** routes of the native benchmark (`app/bench/targets.py`) on a
  loopback address of their own, under names that do not say what is weak. The
  benchmark's own home page names each weakness in its links, so it could not
  be used as it is. The routes only imitate a weakness: there is no database
  and no shell behind them.
- **Known weaknesses (5):** markup in `/search` (`q`), a database error in
  `/product` (`id`), files in `/download` (`file`), an outside address in `/go`
  (`next`), and a readable `/.env` that nothing links to.
- **Careful routes (3):** `/render`, `/ping`, `/fetch`. A finding there is false.
- **Limits:** 200 requests, 120 minutes, 2,000,000 tokens.
- **Model:** a middle-tier model that answers over loopback, as in the earlier
  rounds; no provider setting is used. One reader does the looking and testing,
  one the first look at each proof, another the second. Each remembers its own
  earlier turns, which a real scan's separate conversations do not.
- **Tokens** are estimated from the length of every round, sent in full.
- One run shows whether the stage works from end to end, not how good it is.

### First attempt: stopped by a fault in Phantom

After 2 rounds and 12 requests the research ended with `RuntimeError` and
recorded nothing, although the model had already seen three of the weaknesses.
It had asked for a callback address. None is set on a fresh install, yet the
function was offered, and its failure ended the whole stage. It is no longer
offered without an address, and a function that breaks now costs only its own
result. The run was then repeated with the same limits, new readers and the
same instructions.

### Second attempt: what it found

It ran to its end in 10 minutes, with 37 requests and about 238,000 tokens.

| Known weakness | Outcome |
|---|---|
| Outside address in `/go` | **Proven**, both looks agree |
| Files in `/download` | **Tentative**, the looks disagree |
| Markup in `/search` | **Tentative**, from the reflection check; the research did not test it further |
| Database error in `/product` | **Missed**: tested and refuted |
| Readable `/.env` | **Missed**: never tried |

False findings: none. Of the three careful routes, `/fetch` became a hypothesis
and was refuted; `/ping` and `/render` were tried once or twice and left.

The looks disagreed on 1 of the 2 proofs that reached them.

| Cost | Requests | Tokens, estimated |
|---|---|---|
| Looking and testing | 22 | 184,052 |
| Repeating proofs, with their controls | 8 | none |
| Rival requests | 1 | not counted apart |
| First look | 2 | 23,546 (10%) |
| Second look | 4 | 30,059 (13%) |

### Reading it

- One run shows that the stage works from end to end. It gives no rate.
- **The second attempt may not be independent of the first.** Its researcher
  kept its files in the folder that still held those of the first attempt, a
  mistake in how the run was set up. Whether it read them was not established.
  They held the first two answers, which name three of the weaknesses. The two
  readers of the proofs had folders of their own.
- **Two of the outcomes say more about the application than about the
  research.** The routes imitate a weakness. The second reader noticed that
  `/download` gives `/etc/passwd` and no other file, and the tester that
  `/product` answers valid SQL with the same error. Both were right: there is
  no file system and no database behind them. An application for this purpose
  has to have the real weakness.
- The missed `/.env` is a real miss. Nothing in the brief suggests well-known
  addresses, and the signature stage, which asks for them, was not in this run.
- The scan's summary counted a hypothesis whose looks disagree as `confirmed`,
  while its finding said tentative. Since then it is counted as tentative.
- A scan is bound to a host and not to a port. When the target is on
  `127.0.0.1`, the model may send to other programs on the same machine;
  only Phantom's own API is refused. The run avoided it with an address and a
  port check of its own; the product does not.

## Evidence and reasoning quality

| Question | Measured | Answer |
|---|---|---|
| Does an accepted proof repeat? | Yes, five independent sets | Yes, with the order's known gap |
| Does an accepted proof mean what it says? | Yes, three sets, up to six runs | Not reliably after one look: 0 to 42% of hard false claims pass. Two looks that agree are better |
| Does "tentative" separate false from true? | Yes | Weakly: 4 of 12 false and 1 of 12 true on the third set |
| Is the model told what is known? | Development set only | Yes |
| Do better briefs lead to more true findings? | **No** | Unknown |
| Does the memory of earlier scans help? | **No** | Unknown |

## What it does not show

- One whole research run went to its end, so nothing here says how many
  vulnerabilities a scan finds.
- With 12 to 20 claims of each kind, a difference of one or two claims means
  nothing. The benefit of two looks was worked out from verdicts already given
  and not measured in a run of its own.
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
- All five independent sets are spent.
- Two looks cost up to twice the tokens for a claim the first confirms.

## Roadmap

1. Record whole research runs against applications with known weaknesses, before
   and after the new briefs. This is the largest open question.
2. Measure two looks that agree on a fresh set, with one conversation per claim,
   and with two different models, whose mistakes should be shared less often.
3. Decide the rival experiments on that set as well. If they catch nothing that
   the second look would not, they should go.
4. Give a proof an optional last step that shows the effect: the order charged,
   the page another visitor gets. Claims that stop on the way were the most
   common mistake.
5. Bind the research to the port it was given, unless the user allows more.
6. Repeat the whole run on an application with a real database and file system.
7. Test hypotheses in parallel, once a whole run is worth making faster.
