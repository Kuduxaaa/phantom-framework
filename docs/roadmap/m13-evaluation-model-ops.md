# M13 — Evaluation, methodology and model operations

The bar an autonomous offensive framework is judged by is a published,
reproducible number on the *whole* operator — not on its detectors in
isolation — a methodology it retrieves rather than carries in one prompt, and a
model estate run like a product: cheap, fast and auditable. Phantom Bench today
scores the native detectors model-free against targets written to the detectors'
own criteria ([Detection benchmark](../guides/benchmark.md)) — a reproducible
regression yardstick, but a closed loop that cannot say how the full autonomous
loop compares with another tool. This milestone measures the whole operator
against external sets and runs the model estate as a product.

### EVALUATION — External, reproducible, published [P1]

- [ ] Benchmark the full autopilot / research loop — crawl, hypothesize, chain, prove, report — not only the native detectors, against recognized external sets: a web-exploitation set, a real-CVE set, and a network / Active Directory range.
- [ ] Publish per-challenge evidence and a reproducible trace of every action the operator took, so any result can be re-traced command by command rather than taken on trust.
- [ ] A comparison page against other autonomous agents, stating the measurement mode honestly — black-box versus hinted, with or without source — so a score is never read out of context.
- [ ] Track the full-loop score across changes with a saved baseline and fail CI on a regression, the way Phantom Bench's `compare` already does for detectors; report cost (requests, tokens, wall-clock) alongside the score, so efficiency is part of the number.

### METHODOLOGY — Retrievable skills [P2]

- [ ] A scored skill-retrieval layer: the operator finds the right methodology for a situation and the retrieval is measured — recall@k on the skills that should be found, abstention when none applies, and no forbidden skill surfaced — rather than everything pasted into one prompt.
- [ ] Methodology skills as first-class, reusable knowledge: attack chaining, counter-evidence (a separate pass that tries to disprove the operator's own claim — the discipline Phantom's second-look verification already embodies, generalized), severity calibration, and fix verification.
- [x] A first form of reusable methodology ships now: operation-plan playbooks (`plan_playbooks` / `plan_from_playbook`, [Operation plans](../guides/operation-plans.md)) encode expert engagement methodology as committable graphs — web-application, API and external-network, each with mapping-before-testing order, carried won state and ATT&CK tactics — so an operator starts from method, not a blank page, and replans as it learns. The scored retrieval layer that *chooses* among them is the open work above.

### MODEL-OPS — Run the estate like a product [P1/P2]

- [ ] Model routing across providers from a catalog, with model tiering: a cheap model triages and orders work, a strong model writes and checks proofs — the cost lever named in [M11](m11-autonomous-operations.md).
- [ ] Per-run, scoped, expiring model credentials that preserve each model's transport and never silently fall back to an environment key on a binding failure.
- [ ] Telemetry and cost accounting per run and per detector or agent, so request budget and spend are tracked metrics a regression shows against, not an afterthought — the owner's own success criterion (reproducible experiments, accuracy, reliability, efficient resource use).

### PURPLE — Offense meets defense [P3]

- [ ] A defensive counterpart that reacts to the operator's actions — detections raised, controls applied — for continuous offense-and-defense interaction rather than a one-shot assessment, measured by what each side forces the other to change.

**Exit gate:** Phantom publishes a reproducible full-loop score on at least one
external benchmark with per-run traces, routes and tiers models on real runs,
and discloses cost per run — a number that can be set beside another autonomous
agent's and defended.
