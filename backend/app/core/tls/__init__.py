"""
Upstream TLS verification policy.

One policy object decides how certificates of upstream servers are checked
by the intercepting proxy, the replay tool and the scan HTTP client.
"""

from app.core.tls.failures import PREFIX as TLS_FAILURE_PREFIX
from app.core.tls.failures import describe_failure, scheme_mismatch_message, tls_failure_message, verification_error
from app.core.tls.patterns import matches, normalize_pattern
from app.core.tls.policy import (
    DEFAULT_POLICY,
    MAX_INSECURE_HOSTS,
    UpstreamTLSPolicy,
    check_ca_bundle,
    insecure_context,
    verified_context,
)

__all__ = [
    'DEFAULT_POLICY',
    'MAX_INSECURE_HOSTS',
    'TLS_FAILURE_PREFIX',
    'UpstreamTLSPolicy',
    'check_ca_bundle',
    'describe_failure',
    'insecure_context',
    'matches',
    'normalize_pattern',
    'scheme_mismatch_message',
    'tls_failure_message',
    'verification_error',
    'verified_context',
]
