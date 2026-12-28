"""
Names left pointing at a hosted service nobody claims any more.

A match is a lead: whoever can claim the resource at the service could
serve content under the name, but only trying (with permission) proves
it, so it is reported as suspected.
"""

from dataclasses import dataclass
from typing import Optional

from app.core.recon.checks import Check


@dataclass(frozen=True)
class Service:
    """
    A service whose abandoned names were claimable.

    Attributes:
        suffixes: Names the CNAME ends in.
        said: Text of its page for a name nobody claims; None when the
            name itself stops existing instead.
    """

    name:     str
    suffixes: tuple
    said:     Optional[str]


SERVICES = (
    Service('GitHub Pages', ('github.io',), "There isn't a GitHub Pages site here."),
    Service('Amazon S3', ('s3.amazonaws.com', '.amazonaws.com'), 'NoSuchBucket'),
    Service('AWS Elastic Beanstalk', ('elasticbeanstalk.com',), None),
    Service('Azure', ('azurewebsites.net', 'cloudapp.net', 'cloudapp.azure.com', 'trafficmanager.net', 'blob.core.windows.net', 'azureedge.net', 'azure-api.net', 'azurefd.net'), None),
    Service('Bitbucket', ('bitbucket.io',), 'Repository not found'),
    Service('Ghost', ('ghost.io',), 'Failed to resolve DNS path for this host'),
    Service('Pantheon', ('pantheonsite.io',), '404 error unknown site!'),
    Service('Surge', ('surge.sh',), 'project not found'),
    Service('WordPress.com', ('wordpress.com',), 'Do you want to register'),
    Service('Help Scout', ('helpscoutdocs.com',), 'No settings were found for this company:'),
    Service('Helpjuice', ('helpjuice.com',), "We could not find what you're looking for."),
    Service('ngrok', ('ngrok.io', 'ngrok-free.app'), 'ERR_NGROK_3200'),
    Service('Heroku', ('herokuapp.com',), "There's nothing here, yet."),
    Service('Shopify', ('myshopify.com',), 'Sorry, this shop is currently unavailable.'),
    Service('Tumblr', ('tumblr.com',), "Whatever you were looking for doesn't currently exist at this address"),
    Service('Fastly', ('fastly.net',), 'Fastly error: unknown domain:'),
    Service('Zendesk', ('zendesk.com',), 'Help Center Closed'),
    Service('UserVoice', ('uservoice.com',), 'This UserVoice subdomain is currently available!'),
    Service('Webflow', ('webflow.io',), "The page you are looking for doesn't exist or has been moved."),
    Service('Statuspage', ('statuspage.io',), 'You are being'),
    Service('Unbounce', ('unbouncepages.com',), 'The requested URL was not found on this server.'),
    Service('Campaign Monitor', ('createsend.com',), 'Trying to access your account?'),
)


def service_of(cname: str) -> Optional[Service]:
    name = cname.lower().rstrip('.')

    return next((service for service in SERVICES if any(name.endswith(suffix if suffix.startswith('.') else f'.{suffix}') or name == suffix for suffix in service.suffixes)), None)


def takeover_check(name: str, cname: str, exists: bool, body: Optional[str]) -> Optional[Check]:
    """
    The lead for a name, if there is one.

    Args:
        exists: Whether the CNAME's target still exists in the DNS.
        body: The page served under the name, when it was asked for.
    """

    service = service_of(cname)

    if service is None:
        return None

    said = service.said is not None and body is not None and service.said.lower() in body.lower()
    gone = service.said is None and not exists

    if not (said or gone):
        return None

    evidence = f'the page says "{service.said}"' if said else 'that name no longer exists'

    return Check(
        f'takeover:{name}', f'{name} may be open to takeover', 'bad', f'{name} points to {cname} ({service.name}), and {evidence}. Whoever claims it there could serve content under this name.',
        'high', 'CWE-350', f'Remove the CNAME of {name}, or claim the resource at {service.name} again.', f'https://{name}/', suspected=True,
    )
