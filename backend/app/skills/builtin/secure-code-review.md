---
id: secure-code-review
name: Secure code review
summary: Read source and configuration for security issues by following untrusted data from entry points to sinks, and record each suspicion as a note on the file.
category: secure-code-review
version: 1.0.0
applies_to:
  modules: [files, notes, findings]
  objects:
    - kind: file
    - kind: note
    - kind: finding
      status: [new, triaging]
requires_context:
  - kind: file
requires_grants:
  - files.read
  - notes.read
  - notes.create
compatible_with:
  - files.read
  - notes.read
  - notes.write
  - findings.read
  - findings.create
  - history.read
  - repeater.send
depends_on:
  - id: finding-validation
    version: ^1.0
provenance:
  author: Phantom
  origin: builtin
  license: MIT
checklist:
  - id: map
    check: Have you listed the entry points (routes, handlers, jobs, message consumers, file readers) before reading any of them in depth?
  - id: sinks
    check: Have you listed the sinks that matter for this code (queries, commands, templates, file paths, redirects, deserialisers, outbound requests)?
  - id: trace
    check: For each suspicion, can you name the path from the untrusted input to the sink, file by file?
  - id: authz
    check: Does every handler that reads or changes data check who is asking, at the handler or in a layer you have confirmed it passes through?
  - id: config
    check: Have you read the configuration that changes behaviour (debug flags, cookie and session settings, CORS, upload limits, error output)?
  - id: secrets
    check: Have you checked for credentials, keys or tokens committed in code or config, and recorded them without copying their values?
  - id: dependencies
    check: Are the dependencies and their versions noted, with any known-risky ones marked for follow-up rather than reported on version alone?
  - id: noted
    check: Is each suspicion a note linked to the file and line range, stating what you saw and what would confirm it?
  - id: confirmed
    check: Where the running target is in scope, did you confirm the suspicion against it before opening a finding?
---

# Secure code review

Source code shows how an application decides things, which traffic alone
can only hint at. A review is useful when it is systematic: know where
input enters, know where it can do harm, and follow the path between
them. Everything you suspect along the way goes into the workspace as a note
on the file, so the review can be resumed, checked and turned into
findings.

## How to review

1. **Orient first.** Open the files in Files and identify the language,
   framework, routing style and the layers a request passes through.
   Write a short orientation note: where routes are declared, where
   authentication happens, where data is stored.
2. **List the entry points.** Routes and handlers, scheduled jobs, queue
   consumers, webhooks, file and archive readers, command-line arguments.
   Anything that accepts data from outside the process is an entry point.
3. **List the sinks.** Database queries, shell and process calls, template
   rendering, file paths, redirects, deserialisation, outbound requests,
   and any place that writes to logs or responses without encoding.
4. **Trace untrusted data.** Pick a sink and walk back to the entry
   points that can reach it, or pick an entry point and walk forward.
   Note each transformation: validation, encoding, type conversion. A
   check that happens on one path but not another is a common gap.
5. **Check authorization per handler.** For each handler that reads or
   changes data, find the check that decides whether this caller may do
   it. A check in a shared layer counts only if you confirmed the handler
   actually passes through that layer.
6. **Read the configuration.** Debug modes, session and cookie settings,
   allowed origins, error detail, upload limits and default accounts
   often matter more than any single function.
7. **Note secrets and dependencies.** Record where a credential appears
   and what it seems to grant, never its value. List dependencies with
   versions and mark the ones worth checking.
8. **Record and confirm.** Write each suspicion as a note linked to the
   file. Where the running target is in scope
   ([[skill:authorization-and-scope-validation]]), confirm it with a
   request from Repeater, then validate it with
   [[skill:finding-validation]].

## Stop and reconsider when

- you cannot find the code that actually serves the route you are reading;
- the code you are reviewing is not the version that is deployed;
- a sink looks dangerous but every path to it is from trusted input;
- the protection you expect lives in a framework default you have not
  checked for this version;
- you are about to report a secret you found without knowing what it
  grants or whether it is still valid.

## What this skill cannot do

Reading code shows what the code allows, not what the deployment does.
Configuration, proxies and infrastructure in front of the application
can open or close a path. Treat a code-only suspicion as a lead until
the running target, or a clear argument from the code, confirms it.

## Section: Entry points and sinks

Useful places to start:

- route tables, controller annotations and handler registration;
- middleware or filter chains, and the order they run in;
- functions named for parsing, importing, uploading or rendering;
- raw query construction, string building near query or command calls;
- any place a path, a URL or a class name is built from input.

Keep the lists in one note per review and tick items off as you read
them. An unread entry point is a gap you can see; a forgotten one is not.

## Section: Authorization at each handler

Write down, per handler, three things: who may call it, what object it
acts on, and where the code checks both. Look especially for:

- handlers that load an object by id without checking its owner or
  tenant;
- checks on the read path that are missing on the update or delete path;
- role checks in the interface that have no matching check on the server;
- administrative routes that rely on not being linked anywhere.

## Section: Recording suspicions

A good review note names the file and line range, quotes the minimum of
code needed, states the suspected issue in one sentence and says what
would confirm or rule it out. Link it to the file so it appears in the
file's backlinks. When it is confirmed, open a finding and link the note
and the proving requests from it; when it is ruled out, say why and
leave the note, so nobody reviews the same path twice.
