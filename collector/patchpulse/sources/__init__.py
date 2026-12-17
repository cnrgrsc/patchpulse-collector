from __future__ import annotations

from ..config import Settings
from .base import Source
from .cisa_kev import CisaKevSource
from .endoflife import EndOfLifeSource
from .feeds import FEEDS, FeedSource
from .github_advisories import GithubAdvisorySource
from .nvd import NvdSource


def build_sources(settings: Settings) -> list[Source]:
    sources: list[Source] = [
        CisaKevSource(),
        GithubAdvisorySource(settings.github_token),
        NvdSource(settings.nvd_api_key),
        EndOfLifeSource(),
    ]
    sources.extend(FeedSource(cfg) for cfg in FEEDS)
    return sources


__all__ = ["Source", "build_sources"]
