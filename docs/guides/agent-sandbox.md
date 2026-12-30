# Agent sandbox

Ask the agent to "run nmap against the target" or "use dirb here", and it
installs the tool in a container, runs it and works with the output.
Nothing is installed or run on your machine itself.

Available: nmap, dirb, gobuster, nikto, sqlmap, whatweb, wafw00f, curl and
wget. nikto comes from its official repository at a fixed version, the
others from Debian.

## What is checked before a run

- **One target.** A host, `host:port` or http(s) URL. Address ranges and
  lists are refused.
- **Scope.** The target must be in [scope](./workspace.md), port and path
  rules included. While the scope is off, only your targets and the names
  below them are allowed. A host with rules for paths can only be asked with
  curl or wget, because the other tools choose paths themselves.
- **Engagement rules and the emergency stop.** They refuse a run, and end
  one that is under way. With a daily request budget only curl and wget run,
  because the requests of the other tools cannot be counted.
- **Your approval**, as for a scan ([Agent approvals](./agent-approvals.md)).
- **Options.** Each tool accepts a list of options. Those that lead to
  another host (a list of targets, a proxy, following redirects) or run code
  are not on it.

A service on the machine Phantom runs on needs its port, such as
`127.0.0.1:8081`. Phantom's own ports are refused there.

These checks are made by Phantom before the tool starts; there is no
firewall around the container. It can reach the network, as it has to
download the tools.

## The containers

| | Tools | Workspace commands |
|---|---|---|
| MCP tool | `sandbox_tool` | `sandbox_run` |
| Runs | The tools above, without a shell | Any shell command |
| Network | Yes | None |
| `/workspace` | Read only | Read and write |

The agent uses `sandbox_run` to write a wordlist or search earlier output,
which is kept under `runs/`. `sandbox_read`, `sandbox_write`, `sandbox_edit`,
`sandbox_glob` and `sandbox_grep` read, change and search the files of
`/workspace` directly. Neither container gets a folder of your
machine, the Docker socket or Phantom's settings. Installed tools and files
stay between commands. An unused container is stopped after half an hour;
`sandbox_reset` removes both and keeps the files, which live in the Docker
volume `phantom-sandbox-workspace`.

## Requirements

Docker has to be running. When you start Phantom with `run.py`, install the
new package once:

```sh
pip install -r backend/requirements.txt
```

### Docker Compose

The backend needs the Docker socket to start containers. Access to it is as
good as root on the machine, so it is off unless you add the second file:

```sh
docker compose -f docker-compose.yml -f docker-compose.sandbox.yml up --build
```

On Linux, set `DOCKER_GID` to the group of the socket
(`stat -c %g /var/run/docker.sock`).

## Settings

| Variable | Default | |
|---|---|---|
| `PHANTOM_SANDBOX_ENABLED` | `true` | `false` turns the sandbox off |
| `PHANTOM_SANDBOX_IMAGE` | `debian:stable-slim` | Debian-based image |
| `PHANTOM_SANDBOX_TIMEOUT` | `300` | Seconds a command may run |
| `PHANTOM_SANDBOX_MAX_TIMEOUT` | `1800` | Most the agent may ask for |
| `PHANTOM_SANDBOX_MEMORY_MB` | `1024` | Memory of each container |
| `PHANTOM_SANDBOX_CPUS` | `2` | CPU cores of each container |
| `PHANTOM_SANDBOX_PIDS` | `512` | Processes in each container |
| `PHANTOM_SANDBOX_IDLE_SECONDS` | `1800` | When an unused container stops |
| `PHANTOM_SANDBOX_DOCKER_HOST` | | Another Docker daemon |
