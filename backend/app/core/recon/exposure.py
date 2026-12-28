"""
Services that should almost never answer directly from outside: most
ship with no authentication at all, or turn reaching them into running
code on the host.

A port being open and naming one of these services is a lead: the
service might still require a credential this scan never tried, so it
is reported as suspected, same as a takeover.
"""

from dataclasses import dataclass
from typing import Dict, Optional

from app.core.recon.checks import Check


@dataclass(frozen=True)
class Exposure:
    """
    One service that should rarely be reachable from outside.

    Attributes:
        service: The name `PORTS` gives this port; a mismatch (the
            port answers as something else) is not reported.
        why: Why reaching it at all, before any credential is tried,
            is already a risk.
        severity: Severity of the finding it would become.
    """

    service:  str
    why:      str
    severity: str = 'high'


EXPOSURES: Dict[int, Exposure] = {
    23:    Exposure('telnet', 'A remote shell with no encryption at all: a password typed here is sent in the clear to whoever can read the traffic.', 'medium'),
    2181:  Exposure('zookeeper', "Its four-letter admin commands have no authentication by default, one of them listing the whole tree it coordinates."),
    2375:  Exposure('docker', "Docker's own API, without TLS: whoever reaches it can run any container, which means running any command on the host."),
    2379:  Exposure('etcd', "Holds a Kubernetes cluster's secrets and configuration, with no authentication unless client certificates are turned on."),
    5900:  Exposure('vnc', 'Remote control of the desktop, routinely left with no password or a weak shared one.'),
    5984:  Exposure('couchdb', '"Admin Party" mode, once its default, gives whoever reaches it full administrative access.'),
    6379:  Exposure('redis', 'No authentication by default: whoever reaches it can read, write or wipe all its data.'),
    9200:  Exposure('elasticsearch', 'No authentication unless a security plugin is turned on: whoever reaches it can read, write or delete its indices.'),
    9300:  Exposure('elasticsearch', 'No authentication unless a security plugin is turned on: whoever reaches it can read, write or delete its indices.'),
    10250: Exposure('kubelet', 'Anonymous access, if left on, lets whoever reaches it run commands in any pod on the node.'),
    11211: Exposure('memcached', 'No authentication at all. Besides reading whatever it caches, an open instance is routinely abused to amplify denial-of-service traffic.'),
    27017: Exposure('mongodb', 'Many quick deployments leave it with no authentication: whoever reaches it can read, write or wipe its data.'),
}


def exposure_check(port: int, service: str) -> Optional[Check]:
    """
    The lead for one open port, if the service found there is one that
    should rarely answer from outside at all.
    """

    exposure = EXPOSURES.get(port)

    if exposure is None or exposure.service != service:
        return None

    return Check(
        f'exposure:{port}', f'{exposure.service} is reachable on port {port}', 'bad', exposure.why, exposure.severity, 'CWE-284',
        'Keep it reachable only from a private network or a VPN, and turn its authentication on.', suspected=True,
    )
