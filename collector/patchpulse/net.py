from __future__ import annotations

import httpx

from . import __version__

USER_AGENT = f"PatchPulseCollector/{__version__}"


def make_client(timeout: float = 30.0) -> httpx.Client:
    return httpx.Client(
        timeout=timeout,
        follow_redirects=True,
        headers={"User-Agent": USER_AGENT},
        transport=httpx.HTTPTransport(retries=2),
    )
