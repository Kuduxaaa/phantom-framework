---
id: authorization-and-scope-validation
name: Authorization and scope validation
summary: Confirm you are allowed to test a host, an account and a technique before you touch it, and keep the proof in the workspace.
category: authorization-and-scope
version: 1.0.0
applies_to:
  modules: [overview, targets, assets, proxy, history, repeater, intruder, scans]
  objects:
    - kind: workspace
    - kind: target
    - kind: asset
requires_grants:
  - engagement.read
  - workspace.read
compatible_with:
  - workspace.scope
  - targets.read
  - assets.read
  - history.read
  - notes.write
provenance:
  author: Phantom
  origin: builtin
  license: MIT
checklist:
  - id: written-authorization
    check: Is there a written authorization (program policy, contract or statement of work) that covers this engagement and its dates?
  - id: scope-source
    check: Do the workspace's scope rules match that document, entry by entry, including the exclusions?
  - id: host-in-scope
    check: Is the exact host, port and path you are about to use inside the workspace scope, not only its parent domain?
  - id: ownership
    check: Is there evidence the asset belongs to the organisation that authorized you, not a look-alike or a former owner?
  - id: third-party
    check: If the asset is run by a third party (hosting, SaaS, CDN), does the authorization cover that provider too?
  - id: technique-allowed
    check: Are the techniques and the request rate you plan allowed by the rules of engagement?
  - id: accounts
    check: Are you using only accounts and data you were given or created for the test?
  - id: recorded
    check: Is the authorization and every scope decision recorded in a note linked from the workspace?
---

# Authorization and scope validation

Authorization decides what research is legitimate. A request to a host
nobody allowed you to test is a problem however careful the request was,
and a strong finding on an asset outside scope is usually worth nothing
to the program and can cost you the engagement. Confirm authorization
first and keep confirming it as the work moves.

## The order of work

1. **Read the authorization itself.** Open the program policy, contract or
   statement of work and note its dates, the named assets, the excluded
   assets, the allowed techniques and any rate or time limits. Store it,
   or a note that summarises it with a reference to where it lives, in the
   workspace.
2. **Compare it with the workspace scope.** Phantom enforces the workspace's scope
   rules for every request it sends. Those rules are only as good as their
   source: read them next to the document and make sure each allowed
   entry is in the document and each exclusion in the document is an
   exclusion in the workspace. A wildcard in the workspace that the document does
   not grant is a mistake to fix before testing.
3. **Check the exact target.** Scope is decided per host, and sometimes per
   port or path. A subdomain of an allowed domain is not automatically
   allowed; a path on an allowed host may be excluded.
4. **Check ownership.** Names prove little. Before treating a discovered
   asset as part of the engagement, collect evidence that the organisation
   that authorized you operates it (see the ownership section).
5. **Check the technique.** Some programs allow reading but not writing,
   forbid automated scanning, cap the request rate or exclude denial of
   service and social engineering. Plan within those limits.
6. **Record the decision.** A short note per decision ("api-staging is in
   scope per section 2.1 of the policy, verified 12 May") saves you from
   re-deciding later and is evidence if the decision is questioned.

## When the answer is not clear

Treat an unclear case as out of scope until it is clarified. Ask the
program or the client in writing, keep their answer in the workspace, and
update the scope rules only after you have it. Phantom never changes a
workspace's scope on its own; a person decides, from the written answer.

## What this skill cannot do

It cannot make a test legal or allowed. It helps you check what the
authorization says and keep the evidence; the authorization itself and
your own judgement decide.

## Section: Ownership and look-alike hosts

Discovery finds many hosts that look related. Each needs evidence of
ownership before it joins the engagement:

- **DNS and certificates.** The host resolves to address ranges the
  organisation is known to use, or its certificate names the
  organisation or shares a certificate with confirmed assets. A shared
  CDN address alone proves nothing.
- **Content.** The host serves the organisation's product, login or
  branding, and links to or from confirmed assets.
- **Registration.** Registration records point to the organisation, and
  the registration is current. Expired or recently transferred names may
  now belong to someone else.
- **Statements.** The program lists the asset, or the client confirms it
  in writing.

Record which kinds of evidence you found in the asset's notes. One weak
signal is a lead, not ownership. Hosts with the same name in another
top-level domain, typo variants and hosts that only share a hosting
provider are common false matches; keep them out of testing until
confirmed.

## Section: Rules of engagement

Write down, in the workspace, the limits that apply beyond the asset list:

- dates and hours testing is allowed;
- request rates and concurrency limits;
- techniques that are forbidden (for example load testing, physical
  access, social engineering, attacks on other customers' data);
- how to handle personal data you come across: stop, record the minimum
  needed, report it;
- who to contact for an incident or a question, and how quickly.

Configure Phantom to respect them where it can: the workspace scope, Intruder
rates and the proxy's capture settings. Limits Phantom cannot enforce are
your responsibility; keep them visible in a pinned note.

## Section: Agents and scope

An agent working with you is bound by the same authorization. Its token's
grants and the workspace scope decide what it can do, and Phantom asks for
your approval where you configured it to. When you hand an agent a task,
give it the scope as data (the workspace and its rules) rather than a
description in prose, and review what it proposes to test against the
checklist above. A skill can describe the rules; only the backend
enforces them.

## Section: Recording the decision

A useful scope note answers four questions in a few lines: which asset,
which part of the authorization covers it, what evidence of ownership
exists, and when it was checked. Reference the objects involved, for
example the target and the asset, so the note appears in their backlinks.
Revisit the note when the program updates its policy; programs change
scope during an engagement more often than people expect.
