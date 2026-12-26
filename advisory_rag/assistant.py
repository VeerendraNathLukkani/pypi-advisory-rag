"""Finds the advisories that answer a question. No language model is involved in this part."""

from collections import defaultdict
from dataclasses import dataclass

import psycopg

from advisory_rag import search, versions
from advisory_rag.osv import SERIOUS, SEVERITIES
from advisory_rag.question import Question, candidate_names, parse_question
from advisory_rag.versions import Verdict

RETURNED = 5  # for open questions, where every result is only a possible match


@dataclass
class Issue:
    """One vulnerability, combined from every record that describes it."""

    id: str
    summary: str
    details: str
    severity: str
    published: str
    withdrawn: bool
    packages: list[str]
    sources: list[str]
    fixed_in: list[str]
    verdict: Verdict | None = None
    on_topic: bool = False


@dataclass
class Finding:
    question: Question
    status: str  # affected, not_affected, unknown, found or no_match
    issues: list[Issue]


def investigate(conn: psycopg.Connection, text: str) -> Finding:
    known = dict(
        conn.execute(
            "SELECT package, bool_or(advisory_id NOT LIKE 'MAL-%%') FROM affected "
            "WHERE package = ANY(%s) GROUP BY package",
            [candidate_names(text)],
        ).fetchall()
    )
    question = parse_question(text, known)
    if question.ids:
        issues = _by_id(conn, question)
    elif question.package:
        issues = _by_package(conn, question)
        if issues is None:
            return Finding(question, "no_match", [])
    else:
        found = search.search(conn, question.text)[:RETURNED]
        issues = _in_order(found, load(conn, _issue_names(conn, found)))

    if question.package and question.version and (issues or not question.ids):
        status = combine([issue.verdict for issue in issues]).value
    else:
        status = "found" if issues else "no_match"
    return Finding(question, status, issues)


def _by_id(conn: psycopg.Connection, question: Question) -> list[Issue]:
    names = conn.execute(
        "SELECT DISTINCT issue FROM advisories WHERE id = ANY(%s) OR aliases && %s",
        [question.ids, question.ids],
    )
    return load(conn, [row[0] for row in names], question.package, question.version)


def _by_package(conn: psycopg.Connection, question: Question) -> list[Issue] | None:
    """The package's issues, closest to the question first. None if it has no advisories."""
    names = conn.execute(
        "SELECT DISTINCT issue FROM advisories JOIN affected ON advisory_id = id "
        "WHERE package = %s AND NOT withdrawn",
        [question.package],
    ).fetchall()
    if not names:
        return None
    issues = load(conn, [row[0] for row in names], question.package, question.version)
    if question.version:
        issues = [i for i in issues if i.verdict != Verdict.NOT_AFFECTED]
    if question.serious_only:
        # Unrated issues stay in: leaving them out could hide a serious one.
        issues = [i for i in issues if i.severity in SERIOUS | {"UNKNOWN"}]
    if question.topic:
        # The topic only moves issues to the front. Filtering by it would hide real problems
        # whenever the topic is misread.
        found = search.search(conn, question.topic, among=[i.sources[0] for i in issues])
        for issue in issues:
            issue.on_topic = issue.sources[0] in found
        issues = _in_order(found, issues) + [i for i in issues if not i.on_topic]
    return issues


def _issue_names(conn: psycopg.Connection, ids: list[str]) -> list[str]:
    rows = conn.execute("SELECT issue FROM advisories WHERE id = ANY(%s)", [ids])
    return [row[0] for row in rows]


def _in_order(ids: list[str], issues: list[Issue]) -> list[Issue]:
    by_record = {issue.sources[0]: issue for issue in issues}
    return [by_record[id_] for id_ in ids]


def load(
    conn: psycopg.Connection,
    names: list[str],
    package: str | None = None,
    version: str | None = None,
) -> list[Issue]:
    """Load issues by name, most severe and newest first, with a verdict if a version is given."""
    records = defaultdict(list)
    for record in conn.execute(
        "SELECT issue, id, summary, details, severity, published::date::text, withdrawn, "
        "       string_to_array(packages, ' ') "
        "FROM advisories WHERE issue = ANY(%s) ORDER BY searchable DESC, withdrawn, id",
        [names],
    ):
        records[record[0]].append(record[1:])

    ranges = defaultdict(list)
    for name, listed, events in conn.execute(
        "SELECT issue, versions, ranges FROM affected JOIN advisories ON id = advisory_id "
        "WHERE issue = ANY(%s) AND (%s::text IS NULL OR package = %s) AND NOT withdrawn",
        [names, package, package],
    ):
        ranges[name].append((listed, events))

    issues = []
    for name, group in records.items():
        _, summary, details, _, published, withdrawn, _ = group[0]
        issue = Issue(
            id=name,
            summary=summary,
            details=details,
            severity=next((r[3] for r in group if r[3] != "UNKNOWN"), "UNKNOWN"),
            published=published,
            withdrawn=withdrawn,
            packages=sorted({package for r in group for package in r[6]}),
            sources=[r[0] for r in group],
            fixed_in=versions.fixes([e for _, r in ranges[name] for e in r], after=version),
        )
        if version:
            issue.verdict = combine([versions.check(version, *r) for r in ranges[name]])
        issues.append(issue)
    issues.sort(key=lambda i: (SEVERITIES.index(i.severity), i.published, i.id), reverse=True)
    return issues


def combine(verdicts: list[Verdict]) -> Verdict:
    """GitHub and PyPA sometimes disagree. A false alarm is cheaper than a missed hole."""
    for verdict in (Verdict.AFFECTED, Verdict.UNKNOWN, Verdict.NOT_AFFECTED):
        if verdict in verdicts:
            return verdict
    return Verdict.NOT_AFFECTED
