"""Turns OSV records into the fields this project stores."""

import re
from dataclasses import dataclass

from cvss import CVSS3, CVSS4
from cvss.exceptions import CVSSError
from packaging.utils import canonicalize_name

SEVERITIES = ["UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
SERIOUS = {"HIGH", "CRITICAL"}


@dataclass
class Affected:
    package: str
    versions: list[str]
    ranges: list[list[dict]]


@dataclass
class Advisory:
    id: str
    issue: str
    aliases: list[str]
    summary: str
    details: str
    severity: str
    published: str
    withdrawn: bool
    affected: list[Affected]

    @property
    def malicious(self) -> bool:
        return self.id.startswith("MAL-")


def parse_record(record: dict) -> Advisory:
    affected: dict[str, Affected] = {}
    for entry in record.get("affected", []):
        # GitHub advisories can also list npm or Maven packages.
        if entry.get("package", {}).get("ecosystem") != "PyPI":
            continue
        name = canonicalize_name(entry["package"]["name"])
        merged = affected.setdefault(name, Affected(name, [], []))
        merged.versions += entry.get("versions", [])
        merged.ranges += [r["events"] for r in entry.get("ranges", []) if r["type"] == "ECOSYSTEM"]

    details = record.get("details", "").strip()
    return Advisory(
        id=record["id"],
        issue=issue_key(record),
        aliases=record.get("aliases", []),
        summary=(record.get("summary") or first_sentence(details)).strip(),
        details=details,
        severity=severity(record),
        published=record["published"],
        withdrawn="withdrawn" in record,
        affected=list(affected.values()),
    )


def issue_key(record: dict) -> str:
    """One name for one vulnerability.

    GitHub and PyPA often publish the same CVE under their own IDs. Without a shared key,
    each problem would be counted twice and fill two places in the search results.
    """
    names = sorted([record["id"], *record.get("aliases", [])])
    for prefix in ("CVE-", "GHSA-"):
        for name in names:
            if name.startswith(prefix):
                return name
    return record["id"]


def severity(record: dict) -> str:
    if record["id"].startswith("MAL-"):
        return "CRITICAL"  # the package itself is the attack
    label = (record.get("database_specific") or {}).get("severity")
    if label:
        return {"MODERATE": "MEDIUM"}.get(label, label)
    vectors = {entry["type"]: entry["score"] for entry in record.get("severity", [])}
    try:
        if "CVSS_V4" in vectors:
            label = CVSS4(vectors["CVSS_V4"]).severity
        elif "CVSS_V3" in vectors:
            label = CVSS3(vectors["CVSS_V3"]).severities()[0]
    except CVSSError:
        label = None
    label = (label or "").upper()
    return label if label in SEVERITIES else "UNKNOWN"


def first_sentence(text: str, limit: int = 200) -> str:
    sentence = re.split(r"(?<=[.!?])\s", text, maxsplit=1)[0]
    return sentence if len(sentence) <= limit else sentence[:limit].rsplit(" ", 1)[0] + "..."
