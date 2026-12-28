# Recon

Recon tells you what is known about one host before you test it: its
names, software, protection and history, on one page.

Open **More › Targets › Recon** (or press `G` then `C`), type a host in
the scope of the workspace and press **Look up**. A URL or `host:port`
works too; with a port, only that port is tried and the others are left
alone. The steps show while they run, and what each one learned
appears as soon as it ends.

## Full, or public records only

| Step | Sends traffic to the host | What it learns |
|---|---|---|
| DNS and mail | No | A, AAAA, CNAME, MX, NS, TXT, SOA and CAA records; SPF, DKIM, DMARC, CAA and DNSSEC |
| Registration | No | Registrar, dates and name servers, from RDAP. People's details are left out |
| Subdomains | No | Names from public certificates and common names that resolve |
| Archive | No | Addresses public archives remember; ones like backups and configuration files come first |
| Ports | Yes | Which common ports are open, or only the port you named |
| Website | Yes | Status, title, technologies with the versions they show, security headers, a known advisory for jQuery, Bootstrap or Angular at that version |
| TLS | Yes | Whether the certificate is trusted, its names, dates and key, accepted protocol versions, forward secrecy |
| Live names | Yes | The front page of up to 20 names in scope, and names open to takeover |

**Full** runs every step. **Public records only** stops after the first
four, so nothing is sent to the host.

Steps that send traffic follow the same rules as a scan: the scope, the
networks it excludes, the [engagement rules](./workspace.md) and the
emergency stop. Their page requests are recorded in History.

### Who is told the name

The DNS, `crt.sh`, `rdap.org` (which forwards to the registry) and
`web.archive.org` receive the name you look up, and nothing about you or
your workspace. An IP address, `localhost` and internal names such as
`app.internal` or `shop.test` are never sent to them; those steps are
skipped and say so. `crt.sh` shares its daily limit with
[Assets](./assets.md).

## Reading the page

The top shows four numbers: issues, subdomains, open ports and archived
addresses. **Worth attention** lists the issues, the worst first, with
why and how to fix each. **Record finding** keeps one as a
[finding](./findings.md); recording it again returns the same one while
it is open. Missing hardening is often not worth reporting by itself, so
nothing is recorded for you.

A question that got no answer is shown as not known, never as missing.

**Subdomain takeover** is always *suspected*. It means that a name points
to a hosted service, and either the service says that nobody claims it or
the name it points to is gone. Only claiming it, with permission, proves
it.

**An exposed service** is also *suspected*. Ports learns when one of the
open ports answers as a service that should rarely be reachable from
outside at all — Redis, MongoDB, the Docker API, Memcached,
Elasticsearch, etcd, a kubelet, CouchDB, ZooKeeper, VNC or Telnet — most
of which ship with no authentication by default. The port being open is
certain; whether it still asks for a credential this scan never tried is
not, so it is a lead to check, not a finished finding.

**A known-vulnerable library** is suspected too. jQuery, Bootstrap and
Angular (from its own `ng-version` mark) are published to npm under the
same code Website reads a version from, so that version is asked about
on OSV.dev; a listed advisory is a version match, not proof the page
reaches the weak code. Other technologies Website fingerprints — a
server, a CMS, a framework with no npm package of its own — are not
checked this way yet.

### Subdomains

Each name shows its address, what it answered and whether it was
scanned. Choose the ones you want and press **Scan** to queue a scan of
each; targets that are missing are added. Names outside the scope are
listed but cannot be chosen: finding a name is not permission to test it.

### Next

**Scan this host** opens a new [scan](./scans.md) of it. Names,
addresses, ports, technologies, certificates and up to 300 archived
addresses also join [Assets](./assets.md), waiting for your review.

## Limits

- Three runs at once per workspace, and the newest 100 are kept. Deleting
  a run keeps its assets and findings.
- 200 subdomains and 1,000 archived addresses are shown per run.
- Versions are only those the host shows itself. They are not matched to
  known vulnerabilities yet.
- A takeover check knows a set of common services. No lead does not prove
  that a name is safe.

## Agents

| Tool | Needs | Does |
|---|---|---|
| `recon_start` | testing: execute | Starts a run; `active: false` for public records only |
| `recon_list` | workspace: read | Lists the runs |
| `recon_get` | workspace: read | Reads what a run learned, whole or by section |
| `recon_cancel` | testing: execute | Stops a run and keeps what it learned |
| `recon_finding` | findings: create | Records an issue of a finished run |

With [agent approvals](./agent-approvals.md) on, a run that sends traffic
waits for you like a scan does.
