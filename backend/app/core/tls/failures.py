"""
Recognize and describe upstream TLS verification failures.

asyncio raises `ssl.SSLCertVerificationError` directly, aiohttp wraps it in
`ClientConnectorCertificateError.certificate_error` (the wrapper is itself
an `SSLCertVerificationError` without OpenSSL's reason, so the wrapped
error is preferred), and httpx chains it as
the cause of a `ConnectError`. `verification_error` finds it in any of
these, so the proxy, replay and scans report the same message.
"""

import ssl

from typing import Optional


PREFIX = 'Upstream TLS verification failed'

MAX_CHAIN = 16


def verification_error(error: BaseException) -> Optional[ssl.SSLCertVerificationError]:
    """
    Find a certificate verification error in an exception chain.

    Args:
        error: Exception raised while connecting.

    Returns:
        The verification error, or None when the failure is something else.
    """

    seen = set()
    current: Optional[BaseException] = error

    while current is not None and id(current) not in seen and len(seen) < MAX_CHAIN:
        seen.add(id(current))

        wrapped = getattr(current, 'certificate_error', None)

        if isinstance(wrapped, ssl.SSLCertVerificationError):
            return wrapped

        if isinstance(current, ssl.SSLCertVerificationError):
            return current

        current = current.__cause__ or current.__context__

    return None


def failure_reason(error: ssl.SSLCertVerificationError) -> str:
    """
    Short reason of a verification failure.

    Args:
        error: Verification error.

    Returns:
        OpenSSL's verify message (for example `self-signed certificate`),
        or the error text.
    """

    reason = getattr(error, 'verify_message', None) or getattr(error, 'reason', None) or str(error)

    return str(reason).strip().rstrip('.')


def describe_failure(error: ssl.SSLCertVerificationError, host: str) -> str:
    """
    Message recorded on the flow and returned to the client.

    It states what failed, that nothing was sent, and how an authorized
    researcher can proceed.

    Args:
        error: Verification error.
        host: Upstream host.

    Returns:
        Human readable message starting with `PREFIX`.
    """

    return (
        f'{PREFIX}: {failure_reason(error)}. '
        f'The request was not sent to {host}. '
        f'If you are authorized to test {host} without certificate checks, add "{host}" to the upstream '
        f'TLS exceptions (Proxy settings > Upstream TLS, PUT /api/v1/proxy/tls "insecure_hosts"), '
        f'or trust its CA with "ca_bundle".'
    )


def tls_failure_message(error: BaseException, host: str) -> Optional[str]:
    """
    Describe an exception if it is a TLS verification failure.

    Args:
        error: Exception raised while connecting.
        host: Upstream host.

    Returns:
        The message, or None for any other failure.
    """

    found = verification_error(error)

    return None if found is None else describe_failure(found, host)


def plaintext_error(error: BaseException) -> bool:
    """
    Whether the failure is a TLS handshake against a server that answered
    in plaintext, the sign of sending HTTPS to an HTTP listener.

    Args:
        error: Exception raised while connecting.

    Returns:
        True when `WRONG_VERSION_NUMBER` appears in the exception chain.
    """

    seen = set()
    current: Optional[BaseException] = error

    while current is not None and id(current) not in seen and len(seen) < MAX_CHAIN:
        seen.add(id(current))

        if isinstance(current, ssl.SSLError) and 'WRONG_VERSION_NUMBER' in (getattr(current, 'reason', None) or str(current)):
            return True

        current = current.__cause__ or current.__context__

    return False


def scheme_mismatch_message(error: BaseException, host: str) -> Optional[str]:
    """
    Describe an exception if it is HTTPS sent to a plaintext server.

    Args:
        error: Exception raised while connecting.
        host: Upstream host.

    Returns:
        The message, or None for any other failure.
    """

    if not plaintext_error(error):
        return None

    return (
        f'{host} answered without TLS. The request was sent over HTTPS but the server speaks plain HTTP. '
        f'Switch this request to http:// (the scheme control sits by the address) and send it again.'
    )
