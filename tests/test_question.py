import pytest

from advisory_rag.question import candidate_names, parse_question

KNOWN = {"django": True, "requests": True, "flask": True, "ruamel-yaml": True, "filename": False}


def parse(text):
    names = candidate_names(text)
    return parse_question(text, {name: KNOWN[name] for name in names if name in KNOWN})


@pytest.mark.parametrize(
    ("text", "package", "version"),
    [
        ("Is Django 4.2.1 affected by anything serious?", "django", "4.2.1"),
        ("django==4.2.1", "django", "4.2.1"),
        ("Django version 5.0rc1 problems", "django", "5.0rc1"),
        ("we are still on 3.2.4 of Django, is that ok?", "django", "3.2.4"),
        ("is ruamel.yaml 0.17 safe", "ruamel-yaml", "0.17"),
        ("requests 2.31.0", "requests", "2.31.0"),
        ("problems in the requests library", "requests", None),
        ("SSRF in requests to internal hosts", None, None),
        ("is leftpad-utils 1.2.0 safe?", "leftpad-utils", "1.2.0"),  # not in the data
        ("does this need Python 3.12?", None, None),
        ("a crafted filename escapes the folder", None, None),  # only known as malware
        ("is the filename package safe", "filename", None),
        ("top 5 template injection bugs", None, None),
    ],
)
def test_package_and_version(text, package, version):
    question = parse(text)
    assert (question.package, question.version) == (package, version)


def test_ids_are_normalised():
    question = parse("is cve-2021-33203 the same as ghsa-68W8-qjq3-2gfm?")
    assert question.ids == ["CVE-2021-33203", "GHSA-68w8-qjq3-2gfm"]


def test_topic_is_what_remains():
    assert parse("Is Django 4.2.1 vulnerable to SQL injection?").topic == "SQL injection"
    assert parse("Is Django 4.2.1 affected by anything serious?").topic == ""


def test_serious():
    assert parse("any critical issues in flask?").serious_only
    assert not parse("any issues in flask?").serious_only
