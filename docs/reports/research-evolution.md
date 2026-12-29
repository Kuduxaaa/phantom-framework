# Research evolution: journal

Work on `feat/research-evolution`, 30 December 2026. The subject is one
decision: when may [scan research](../guides/scan-research.md) call a claim
confirmed?

## Weaknesses found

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

## What changed

- **Order.** Request, control, control, request, ending at the first answer
  that settles it.
- **Weighing** (`app/core/research/weighing.py`). Some alternative
  explanations end a proof. Others become caveats: the model may answer them
  once with a better proof, the second look has to settle them, and a finding
  that keeps one is `tentative`. The rules are listed under
  [What counts as proof](../guides/scan-research.md#what-counts-as-proof).
- **Extraction** reads the answer as it came. The model learns only that a
  masked value was captured.
- **Refutation** needs an answer the application gave.
- **Duplicates** are compared by wording and path.
- **Record.** Setup requests and caveats are steps in the Research tab.
- **Failure messages** give the measured duration, status or length.

Scope checks, approvals and request limits are unchanged. Approval texts name
the additional control.

## Method

`python -m scripts.bench_proofs` puts claims with a known answer through the
real gate, with loopback applications and no model.

- **Development set**, 22 cases, written together with the rules.
- **First independent set**, 20 cases, and **second independent set**, 24.
  Each was written separately, by an author told not to read the gate's code
  or run it. The gate was fixed before each was measured.

The first independent set then informed new rules, so its later numbers are no
longer blind. The second was measured once, at `88e94c8e`; no rule was changed
after it.

## Results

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

## What it does not show

- No model took part. How often a model hands in such proofs, whether it
  improves them when told, and how well the second look settles caveats are
  all unmeasured. The new instructions are therefore unproven.
- The false claims are chosen to be hard. Their rate is not that of a scan.
- The authors of the independent sets had seen the format and the development
  cases, and are not a sample of real applications.

## Remaining limitations

- Eight of the 33 false claims still pass unremarked. In seven the experiment
  is sound and the meaning is wrong: a document shared on purpose, a front page
  served for every unknown address, an error from a search language.
- The eighth is one broken server of three. The order defeats two servers
  taking turns, not three.
- A callback proof takes about 14 seconds, since each control is waited for in
  full.
- A proof that holds takes four requests instead of three, and one more
  data-changing request where it changes data.
- A captured token may be sent to any host in the scan's bounds, not only the
  one it came from.
- Autopilot lists tentative findings under Limitations, so a true finding with
  an unsettled caveat is not among the proven ones.

## Roadmap

1. Record real research runs, and measure the second look on these cases with a
   model. This decides whether caveats are worth their cost.
2. Send a random unknown address beside proofs that read a file or page, to
   recognise a front page served for everything.
3. Say when an answer came from another address after a redirect.
4. Add a fifth request where several servers answer.
5. Bind captured tokens to the host they came from.
6. Write a new blind set before the next change to the rules.
