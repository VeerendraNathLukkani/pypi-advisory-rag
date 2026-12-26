"""Decides whether a version is affected by an advisory, following the OSV evaluation rules.

https://ossf.github.io/osv-schema/#evaluation
"""

from enum import StrEnum
from functools import lru_cache

from packaging.version import InvalidVersion, Version


class Verdict(StrEnum):
    AFFECTED = "affected"
    NOT_AFFECTED = "not_affected"
    UNKNOWN = "unknown"


# Django alone has about 650 advisory entries, each listing up to 400 versions.
@lru_cache(maxsize=100_000)
def parse(version: str) -> Version | None:
    try:
        parsed = Version(version)
    except InvalidVersion:
        return None
    # 2.0.0+cu118 is a build of 2.0.0. PEP 440 sorts it after 2.0.0, which would put it
    # outside a range whose last affected version is 2.0.0.
    return Version(parsed.public)


def check(version: str, listed: list[str], ranges: list[list[dict]]) -> Verdict:
    """Check one version against an advisory's explicit version list and its ranges."""
    wanted = parse(version)
    if wanted is None:
        return Verdict.AFFECTED if version in listed else Verdict.UNKNOWN
    if any(parse(candidate) == wanted for candidate in listed):
        return Verdict.AFFECTED

    results = [_in_range(wanted, events) for events in ranges]
    if any(results):
        return Verdict.AFFECTED
    if None in results or not (listed or ranges):
        return Verdict.UNKNOWN
    return Verdict.NOT_AFFECTED


def fixes(ranges: list[list[dict]], after: str | None = None) -> list[str]:
    """The versions that fix an issue. Given a version, only the next one above it."""
    found = {event["fixed"] for events in ranges for event in events if "fixed" in event}
    ordered = sorted((fix for fix in found if parse(fix)), key=parse)
    if after is None:
        return ordered
    installed = parse(after)
    return [fix for fix in ordered if installed and parse(fix) > installed][:1]


def _in_range(version: Version, events: list[dict]) -> bool | None:
    """True or False for a readable range, None if one of its bounds isn't a PEP 440 version."""
    bounds = []
    for event in events:
        ((kind, value),) = event.items()
        # OSV uses "0" for "from the first release", which must also cover 0.dev1 and 0a1.
        bound = Version("0.dev0") if value == "0" else parse(value)
        if bound is None:
            return None
        bounds.append((bound, kind))

    affected = False
    for bound, kind in sorted(bounds, key=lambda item: (item[0], item[1] == "introduced")):
        if kind == "introduced" and version >= bound:
            affected = True
        elif (kind == "fixed" and version >= bound) or (
            kind == "last_affected" and version > bound
        ):
            affected = False
    return affected
