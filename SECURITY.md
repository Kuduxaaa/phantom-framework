# Security policy

Phantom is a security research workstation, so its own security matters
to the people who use it. Thank you for reporting problems responsibly.

## Reporting a vulnerability

Report vulnerabilities privately through GitHub: open the repository's
**Security** tab and choose **Report a vulnerability**. Please do not
open a public issue, discussion or pull request for a vulnerability
before it is fixed.

A useful report says:

- the version or commit you tested;
- how Phantom was running (`run.py`, Docker, the bind address, the
  platform);
- the steps to reproduce, with the smallest input that shows the
  problem;
- what an attacker gains, and what they need first (a local process, a
  web page the user visits, a connected agent with a given grant,
  traffic passing through the proxy).

You will get an acknowledgement, a discussion of the fix if the report
is confirmed, and credit in the advisory if you want it.

## Supported versions

Phantom is alpha software. Only the latest commit on `main` receives
security fixes.

## What is in scope

The deployment Phantom supports is described in the
[threat model](docs/reference/threat-model.md). Reports that break one of
its guarantees are in scope, for example:

- a web page in the user's browser changing state in Phantom, or reading
  data from it;
- a connected agent acting beyond its token's grants or workspaces, reaching
  another workspace, or reading secrets that redaction should mask;
- captured traffic, a file, a note or a model reply causing Phantom to
  run code, follow instructions or send requests it should not;
- path traversal or symlink escapes from file storage;
- the proxy forwarding traffic for others when it should not.

Out of scope: attacks that need code already running as the user on the
same machine, or a configuration the threat model lists as unsupported
(such as exposing the API to a network without the protections it
describes).
