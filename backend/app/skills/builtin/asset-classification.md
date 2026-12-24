---
id: asset-classification
name: Asset classification
summary: Classify each host by ownership, environment and sensitivity before testing it, and record your confidence and the evidence behind it.
category: asset-classification
version: 1.0.0
applies_to:
  modules: [assets, targets, history, overview]
  objects:
    - kind: asset
    - kind: target
requires_context:
  - kind: asset
requires_grants:
  - engagement.read
  - workspace.read
  - http_evidence.read
compatible_with:
  - assets.read
  - targets.read
  - workspace.scope
  - history.read
  - annotations.set
  - notes.write
depends_on:
  - id: authorization-and-scope-validation
    version: ^1.0
provenance:
  author: Phantom
  origin: builtin
  license: MIT
checklist:
  - id: owner
    check: Is there evidence of who operates the asset, beyond its name?
  - id: confidence
    check: Is the ownership recorded with a confidence level (confirmed, likely, unknown, not ours) and the evidence for it?
  - id: hosting
    check: Is it clear whether the asset is the organisation's own, a third-party service, shared infrastructure or a CDN edge?
  - id: environment
    check: Is the environment known (production, staging, development, test), and how do you know?
  - id: sensitivity
    check: Is the sensitivity noted, such as personal data, payments or administrative functions?
  - id: scope-match
    check: Does the classification agree with the workspace scope, and is any disagreement raised rather than resolved on your own?
  - id: recorded
    check: Is the classification recorded on the asset, with the date and the flows or notes that support it?
---

# Asset classification

Discovery produces names; testing needs facts. Before a host is tested,
know who runs it, what kind of system it is and how much harm a mistake
there could do. Classification turns a list of hosts into a list you can
act on, and records why you believed each entry.

## How to classify an asset

1. **Gather what the workspace already knows.** Open the asset, its flows in
   History and any notes. Look at the response headers, certificates,
   redirects and content you have already captured.
2. **Judge ownership.** Decide whether the organisation that authorized
   you operates the asset, and how sure you are. Use the evidence kinds
   in the ownership section; a matching name alone is not evidence.
3. **Identify the hosting model.** Own infrastructure, a third-party
   service holding the organisation's account, shared infrastructure
   serving many customers, or a CDN edge in front of something else.
   Each changes who must authorize testing.
4. **Identify the environment.** Production, staging, development or
   test. Note the signal you relied on.
5. **Note sensitivity.** What the asset handles: personal data, payments,
   authentication, administration, internal tooling. This sets how
   carefully you test and how much a finding matters.
6. **Record the result.** Write the classification, the confidence level,
   the evidence and the date on the asset, and link the flows that
   support it.
7. **Check against scope.** If the classification and the workspace scope
   disagree, or ownership is anything less than confirmed, stop and apply
   [[skill:authorization-and-scope-validation]] before testing.

## Stop and reconsider when

- the only link to the organisation is the host name;
- the asset is a third-party service and the authorization does not name
  the provider;
- the address is shared with many unrelated sites;
- the asset handles real customer data and you planned to test it like a
  staging system;
- registration or certificate details changed recently.

## What this skill cannot do

Classification is a judgement from evidence, and it can be wrong. It does
not put an asset in scope; only the authorization does. When in doubt,
treat the asset as out of scope until someone with authority confirms
it in writing.

## Section: Ownership confidence

Use four levels and write the evidence next to each:

- **Confirmed.** The authorization names the asset, or the client has
  confirmed it in writing.
- **Likely.** Several independent signals agree: the certificate names
  the organisation, the content is its product, confirmed assets link
  to it, and the address range is one it uses.
- **Unknown.** One signal or none. Keep it out of testing and ask.
- **Not ours.** Evidence that someone else operates it: a former owner,
  a look-alike name, an unrelated customer of the same provider.

Only confirmed assets are tested without further questions. Likely
assets are raised with the program or client before testing.

## Section: Third parties, shared hosts and CDNs

- **Third-party services.** A help desk, status page or storage bucket
  run by a provider under the organisation's account. The provider's
  own infrastructure is not the organisation's to authorize; test only
  what the authorization covers, usually the organisation's
  configuration and data.
- **Shared infrastructure.** Hosts that serve many customers from the
  same address. Requests that affect the host, rather than the
  organisation's tenant, reach other customers.
- **CDN edges.** The edge answers for an origin behind it. Behaviour you
  see may belong to the edge, not the application; note which component
  answered before you draw conclusions.

## Section: Environment and sensitivity signals

Signals for the environment include names such as staging or dev,
debug output, test data, separate authentication and lower traffic.
None is conclusive alone; a host named staging can hold production
data. Sensitivity follows what the asset processes, not what it is
called. Record both with the signals you used, so the classification
can be revisited when new traffic arrives.
