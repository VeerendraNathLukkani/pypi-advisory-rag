from dataclasses import replace

import httpx
import pytest

from advisory_rag import answer
from advisory_rag.assistant import Finding, Issue
from advisory_rag.question import Question

ISSUE = Issue(
    id="CVE-2024-1000",
    summary="SQL injection in demo",
    details="Versions through 1.2.2 are affected. See CVE-2023-7000 for the earlier report.",
    severity="HIGH",
    published="2024-01-01",
    withdrawn=False,
    packages=["demo"],
    sources=["GHSA-aaaa-bbbb-cccc"],
    fixed_in=["1.2.3"],
    verdict="affected",
)
FINDING = Finding(Question("is demo 1.0 safe?", package="demo", version="1.0"), "affected", [ISSUE])


@pytest.mark.parametrize(
    ("sentence", "usable"),
    [
        ("Attackers can run their own SQL.", True),
        ("Attackers can run SQL, as in CVE-2023-7000.", True),
        ("Attackers can run SQL, as in CVE-2020-9000.", False),
        ("Attackers can run SQL up to 1.2.4.", False),
        ("Attackers can run SQL. No fix is available.", False),
        ("", False),
    ],
)
def test_model_sentences_are_checked(sentence, usable):
    assert (answer.find_problem(sentence, ISSUE) is None) == usable


@pytest.mark.parametrize(
    ("reply", "expected"),
    [
        ("CVE-2024-1000: Attackers can run their own SQL.", "Attackers can run their own SQL"),
        ("- [CVE-2024-1000]: Attackers can run their own SQL.", "Attackers can run their own SQL"),
        ("CVE-2024-1000: It is fixed in 9.9.", "SQL injection in demo"),
        ("CVE-2024-9999: Something else.", "SQL injection in demo"),
    ],
)
def test_rejected_sentences_are_replaced_by_the_title(monkeypatch, reply, expected):
    body = {"choices": [{"message": {"content": reply}}]}
    response = httpx.Response(200, json=body, request=httpx.Request("POST", "http://model"))
    monkeypatch.setattr(answer, "LLM_URL", "http://model")
    monkeypatch.setattr(httpx, "post", lambda *args, **kwargs: response)
    assert answer.write_answer(FINDING) == (
        "demo 1.0 is affected by 1 known issue, 1 of them high or critical.\n\n"
        f"- {expected} (high, demo). Fixed in 1.2.3. [CVE-2024-1000]"
    )


def test_unreadable_versions_are_not_called_safe():
    unclear = replace(ISSUE, verdict="unknown")
    text = answer.headline(replace(FINDING, status="unknown", issues=[unclear]))
    assert text.startswith("I can't tell if demo 1.0 is affected.")
