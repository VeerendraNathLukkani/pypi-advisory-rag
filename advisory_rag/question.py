"""Finds the package, version and advisory IDs named in a question."""

import re
from dataclasses import dataclass, field

from packaging.utils import canonicalize_name

ID = re.compile(r"\b(?:CVE-\d{4}-\d{4,}|GHSA(?:-[0-9a-z]{4}){3}|(?:PYSEC|MAL)-\d{4}-\d+)\b", re.I)
NUMBER = r"v?\d+(?:\.\d+)*(?:[-_.]?(?:a|b|c|rc|alpha|beta|post|dev)\.?\d*)*(?:\+[\w.]+)?"
VERSION = re.compile(rf"(?<![\w.-]){NUMBER}(?![\w-]|\.\d)", re.I)
WORD = re.compile(r"[A-Za-z0-9](?:[\w.-]*[A-Za-z0-9])?")
# "django 4.2.1", "django==4.2.1", "Django version 4.2.1"
NAME_AND_VERSION = re.compile(
    rf"`?(?P<name>[A-Za-z][\w.-]*)`?(?:\[[\w,]+\])?\s*(?:==|@|\(|\bversion\b|\brelease\b|\s)\s*"
    rf"(?P<version>{NUMBER})(?![\w-]|\.\d)",
    re.I,
)

CLEARLY_A_PACKAGE = [
    re.compile(r"`([\w.-]+)`"),
    re.compile(r"([\w.-]+) (?:package|library|module)\b", re.I),
    re.compile(r"\b(?:package|library|module) ([\w.-]+)", re.I),
    re.compile(r"\bis ([\w.-]+) (?:safe|malicious|malware|vulnerable|affected)\b", re.I),
]

# Real package names that are also ordinary words. "SSRF in requests to internal hosts" is not
# about requests, so these count only with a version, in backticks, or as "the requests package".
# fmt: off
ORDINARY_WORDS = {
    "accelerate", "aim", "arches", "babel", "banks", "beaker", "beets", "beginner", "black",
    "bleach", "bottle", "briefcase", "brotli", "channels", "cheetah", "cinder", "click",
    "colander", "confidant", "copier", "crate", "datasets", "definitions", "deluge", "designate",
    "diagrams", "distributed", "djust", "dosage", "electrum", "envd", "eve", "extractor", "fabric",
    "feast", "flair", "flask-security", "flower", "future", "gateone", "glance", "glances", "hail",
    "hermes", "horizon", "ironic", "keep", "kerberos", "keystone", "late", "lightning", "llm",
    "locust", "magnum", "mako", "mammoth", "manila", "mariadb", "markdown", "max", "mcp",
    "mechanize", "mercurial", "mercury", "mistral", "modular", "multicast", "multipart", "neutron",
    "notebook", "nova", "oncall", "openssl", "ops", "paste", "pip", "plane", "planet", "poetry",
    "portage", "prefect", "priority", "protobuf", "py", "pyramid", "pytorch", "quart", "ray",
    "redis", "reflex", "requests", "richie", "rope", "roundup", "safety", "salt", "sentry", "sh",
    "shiny", "slippers", "snorkel", "spam", "stanza", "steam", "superset", "supervisor", "swift",
    "tables", "tink", "tornado", "trac", "tutor", "twisted", "unicorn", "unstructured",
    "validators", "waitress", "weave", "webp", "websockets", "wheel", "wiki", "zstd",
}
# fmt: on
# Words that come before a number without being a package, as in "Python 3.12" or "TLS 1.3".
# fmt: off
NOT_PACKAGES = {
    "cpython", "cuda", "cvss", "debian", "http", "in", "is", "of", "oauth", "on", "or", "python",
    "release", "ssl", "than", "tls", "to", "ubuntu", "version", "windows",
}
# fmt: on
# What is left of a question after these is its topic: "is django 4.2.1 affected by SQL injection"
# fmt: off
FILLER = {
    "a", "about", "advisories", "advisory", "affect", "affected", "affects", "against", "am", "an",
    "and", "any", "anything", "are", "bad", "be", "bug", "bugs", "by", "can", "critical", "cve",
    "cves", "do", "does", "error", "exist", "flaw", "flaws", "for", "from", "got", "has", "have",
    "high", "how", "i", "in", "installed", "is", "issue", "issues", "it", "known", "list",
    "malicious", "malware", "me", "my", "of", "ok", "on", "or", "our", "package", "problem",
    "problems", "pypi", "python", "release", "risk", "risks", "running", "safe", "secure",
    "security", "serious", "severe", "severity", "should", "show", "still", "tell", "that", "the",
    "there", "this", "to", "upgrade", "us", "use", "using", "version", "versions",
    "vulnerabilities", "vulnerability", "vulnerable", "we", "what", "which", "with", "worry",
    "you",
}
# fmt: on
SERIOUS = re.compile(r"\b(serious|severe|critical|high[- ]severity)\b", re.I)


@dataclass
class Question:
    text: str
    ids: list[str] = field(default_factory=list)
    package: str | None = None
    version: str | None = None
    serious_only: bool = False
    topic: str = ""


def candidate_names(text: str) -> list[str]:
    """Every word that could be a package name, for looking up in the database."""
    return sorted({canonicalize_name(word) for word in WORD.findall(ID.sub(" ", text))})


def parse_question(text: str, known: dict[str, bool]) -> Question:
    """Known maps package names in the database to whether they have ordinary advisories.

    False means the only entry is a malware report. Those packages often have names like
    "requesting" or "filename", so a bare mention of one isn't enough.
    """
    question = Question(text, ids=[_normal_id(match) for match in ID.findall(text)])
    question.serious_only = bool(SERIOUS.search(text))
    rest = ID.sub(" ", text)

    for match in NAME_AND_VERSION.finditer(rest):
        name = canonicalize_name(match["name"])
        # An unknown name counts too, so "is leftpad 1.2 safe?" isn't answered with
        # advisories for some other package. It needs a dotted version: "top 5" is not one.
        plausible = "." in match["version"] and name not in NOT_PACKAGES | FILLER
        if name in known or plausible:
            question.package, question.version = name, match["version"]
            break
    else:
        question.package = _named_package(rest, known)
        versions = [v for v in VERSION.findall(rest) if "." in v]
        if question.package and len(versions) == 1:
            question.version = versions[0]

    words = [word for word in WORD.findall(rest) if canonicalize_name(word) != question.package]
    question.topic = " ".join(
        w for w in words if w.lower() not in FILLER and not VERSION.fullmatch(w)
    )
    return question


def _named_package(text: str, known: dict[str, bool]) -> str | None:
    for pattern in CLEARLY_A_PACKAGE:
        for name in map(canonicalize_name, pattern.findall(text)):
            if name in known:
                return name
    for name in map(canonicalize_name, WORD.findall(text)):
        if known.get(name) and name not in ORDINARY_WORDS:
            return name
    return None


def _normal_id(text: str) -> str:
    prefix, rest = text.split("-", 1)
    return f"{prefix.upper()}-{rest.lower()}"
