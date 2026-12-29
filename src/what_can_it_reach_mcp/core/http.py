"""HTTP requests with an allowlist of destinations.

Security rule 5 (see README): a token may only travel to the official API of its issuer, over HTTPS.
Redirects are not followed (httpx default), so a response cannot send the token elsewhere.
"""

from urllib.parse import urlparse

import httpx

ALLOWED_HOSTS = {
    "api.github.com",
    "gitlab.com",
    "api.openai.com",
    "api.anthropic.com",
    "registry.npmjs.org",
    "slack.com",
    "api.stripe.com",
}


def safe_request(method: str, url: str, headers: dict[str, str], timeout: float = 5) -> httpx.Response:
    parsed = urlparse(url)
    if parsed.scheme != "https" or parsed.hostname not in ALLOWED_HOSTS:
        raise ValueError(f"Destination not allowed: {parsed.scheme}://{parsed.hostname}")
    return httpx.request(method, url, headers=headers, timeout=timeout)
