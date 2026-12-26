import pytest

from advisory_rag.versions import Verdict, check, fixes

DJANGO = [
    [
        {"introduced": "3.0"},
        {"fixed": "3.1.12"},
        {"introduced": "3.2"},
        {"fixed": "3.2.4"},
    ]
]


@pytest.mark.parametrize(
    ("version", "affected"),
    [
        ("2.2.24", False),
        ("3.0", True),
        ("3.1.9", True),
        ("3.1.12", False),  # the fixed version itself is safe
        ("3.1.13", False),  # between two affected ranges
        ("3.2.0", True),  # the same version as 3.2
        ("3.2.3", True),
        ("3.2.4", False),
        ("3.2.10", False),  # as text, 3.2.10 sorts before 3.2.4
        ("v3.2.3", True),
    ],
)
def test_ranges(version, affected):
    expected = Verdict.AFFECTED if affected else Verdict.NOT_AFFECTED
    assert check(version, [], DJANGO) == expected


def test_event_order_does_not_matter():
    shuffled = [[DJANGO[0][i] for i in (3, 0, 2, 1)]]
    assert check("3.2.3", [], shuffled) == Verdict.AFFECTED
    assert check("3.1.13", [], shuffled) == Verdict.NOT_AFFECTED


def test_zero_means_from_the_first_release():
    ranges = [[{"introduced": "0"}, {"fixed": "1.0"}]]
    assert check("0.0.1.dev1", [], ranges) == Verdict.AFFECTED


def test_release_candidate_of_the_fix_is_still_affected():
    ranges = [[{"introduced": "0"}, {"fixed": "4.2"}]]
    assert check("4.2rc1", [], ranges) == Verdict.AFFECTED


def test_last_affected_is_included():
    ranges = [[{"introduced": "0"}, {"last_affected": "2.0.0"}]]
    assert check("2.0.0", [], ranges) == Verdict.AFFECTED
    assert check("2.0.0+cu118", [], ranges) == Verdict.AFFECTED
    assert check("2.0.1", [], ranges) == Verdict.NOT_AFFECTED


def test_listed_version_counts_even_outside_the_ranges():
    # PYSEC-2024-225 lists cryptography 2.4, but its range starts at 38.0.0.
    ranges = [[{"introduced": "38.0.0"}, {"fixed": "42.0.4"}]]
    assert check("2.4", ["2.4"], ranges) == Verdict.AFFECTED


@pytest.mark.parametrize(
    ("version", "listed", "ranges"),
    [
        ("1.0", [], []),  # the advisory gives only Git commits
        ("1.0", [], [[{"introduced": "0"}, {"fixed": "0.8.3ubuntu7.5"}]]),
        ("not-a-version", ["1.0"], DJANGO),
    ],
)
def test_says_unknown_instead_of_guessing(version, listed, ranges):
    assert check(version, listed, ranges) == Verdict.UNKNOWN


def test_fixes():
    assert fixes(DJANGO) == ["3.1.12", "3.2.4"]
    assert fixes(DJANGO, after="3.0.1") == ["3.1.12"]
    assert fixes(DJANGO, after="3.2.1") == ["3.2.4"]
    assert fixes(DJANGO, after="3.2.4") == []
