---
layout: home
title: Phantom Framework
titleTemplate: ":title · Documentation"

intro:
  name: Phantom Framework
  text: Find it. Prove it. Report it.
  tagline: Phantom is a security workstation with an agent inside. Ask for what you want tested; the proxy, scans, notes, findings and the report share one workspace on your own machine.
  actions:
    - text: Get started
      link: /en/getting-started
    - text: Why Phantom
      link: /en/why-phantom
    - text: Connect Claude Code
      link: /en/agents/mcp

tour:
  - title: Ask
    body: Say what to test. It shows every step and asks before it acts.
    image: /tour/agent.webp
    alt: A conversation in which the agent explains that one customer can read another customer's invoice
  - title: Look
    body: Every request your browser sends, ready to change and send again.
    image: /tour/proxy.webp
    alt: The proxy history with methods, hosts, paths and status codes
  - title: Record
    body: Findings keep their severity, steps and the requests that prove them.
    image: /tour/findings.webp
    alt: The findings list, sorted by severity
  - title: Report
    body: A finished document from the findings you choose.
    image: /tour/report.webp
    alt: The first page of a penetration test report with its contents

pillars:
  - title: Proxy
    status: available
    link: /en/guides/proxy/
    body: History, Intercept, Repeater, Intruder, Comparer, Decoder and WebSocket sessions around one message viewer.
  - title: Agent
    status: available
    link: /en/agents/model-providers
    body: Your own model key, or a model on this machine. You choose what it may do, from only looking to everything.
  - title: MCP
    status: available
    link: /en/agents/mcp
    body: Claude Code, Codex and other clients use the same tools as the interface, with a token you can limit and revoke.
  - title: Scans
    status: available
    link: /en/guides/scans
    body: A crawler and signatures that stay inside your scope and say what they could not check.
  - title: Findings and reports
    status: available
    link: /en/guides/reports
    body: Evidence stays attached to the finding. Export to a printable page, Word or Markdown.
  - title: Notes and files
    status: available
    link: /en/guides/notes
    body: Markdown notes that link to requests, targets and findings, next to the files you collect.

principles:
  - title: Leave your scope
    body: Targets, scans, replays and every agent call are checked against the scope in the backend, not in the interface.
  - title: Send your work away
    body: Everything runs on your machine and listens on 127.0.0.1. A model gets data only when you attach or allow it.
  - title: Show your secrets
    body: Passwords, cookies and tokens are masked in views, exports and what an agent reads, until you ask for them.
  - title: Pretend
    body: Nothing in the interface is simulated. When a check could not run, Phantom says so.
---
