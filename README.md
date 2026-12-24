<p align="center">
  <img src="docs/public/logo.svg" width="72" alt="Phantom logo">
</p>

<h1 align="center">Phantom</h1>

<p align="center">
  <b>A web security workstation with an AI pentester inside.</b><br>
  Capture traffic, scan, investigate and report, in one app on your own machine.
</p>

<p align="center">
  <a href="https://kuduxaaa.github.io/phantom-framework/">Documentation</a> ·
  <a href="docs/getting-started.md">Getting started</a> ·
  <a href="docs/roadmap/status.md">What works today</a> ·
  <a href="LICENSE">MIT License</a>
</p>

![The agent checks whether one customer can read another customer's invoice](docs/public/tour/agent.webp)

## What it does

- **Scan.** Crawls a site, runs signature checks, then an AI model researches it like a pentester: it forms ideas, tests them and proves them.
- **Investigate by hand.** Intercepting proxy, Repeater, Intruder, Comparer and Decoder.
- **Work with an agent.** Chat with the model you connect, or plug in Claude Code over MCP. It works with the same data as you, and you decide what it may do.
- **Report.** Findings keep their evidence and become a report.

![HTTP history in the proxy](docs/public/tour/proxy.webp)

## Install

Windows (PowerShell):

```powershell
irm https://kuduxaaa.github.io/phantom-framework/install.ps1 | iex
```

Linux, macOS, WSL:

```bash
curl -fsSL https://kuduxaaa.github.io/phantom-framework/install.sh | sh
```

Run `phantom` and open http://127.0.0.1:5173. You need Git, Python 3.12+ and Node.js 20.19+ or 22.12+.

[Docker, running from source and connecting an agent](docs/getting-started.md)

## Status

Alpha. Phantom runs locally and listens on `127.0.0.1` only. Test only systems you own or have permission to test.

[Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [Roadmap](ROADMAP.md) · [Issues](https://github.com/Kuduxaaa/phantom-framework/issues) · [Support the project](docs/support.md) · [Third-party notices](THIRD_PARTY_NOTICES.md)
