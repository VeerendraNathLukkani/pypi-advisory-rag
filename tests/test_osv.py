from advisory_rag.osv import issue_key, parse_record, severity


def test_records_for_one_vulnerability_share_a_key(record):
    github = record("GHSA-aaaa-bbbb-cccc", aliases=["CVE-2024-1", "PYSEC-2024-9"])
    pypa = record("PYSEC-2024-9", aliases=["CVE-2024-1", "GHSA-aaaa-bbbb-cccc"])
    assert issue_key(github) == issue_key(pypa) == "CVE-2024-1"


def test_key_without_a_cve(record):
    pypa = record("PYSEC-2024-9", aliases=["GHSA-aaaa-bbbb-cccc"])
    assert issue_key(pypa) == "GHSA-aaaa-bbbb-cccc"
    assert issue_key(record("PYSEC-2024-10")) == "PYSEC-2024-10"


def test_severity_from_label_or_score(record):
    vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    labelled = record("GHSA-1", database_specific={"severity": "MODERATE"})
    scored = record("PYSEC-1", severity=[{"type": "CVSS_V3", "score": vector}])
    broken = record("PYSEC-2", severity=[{"type": "CVSS_V3", "score": "nonsense"}])
    assert severity(labelled) == "MEDIUM"
    assert severity(scored) == "CRITICAL"
    assert severity(broken) == "UNKNOWN"


def test_only_pypi_packages_are_kept(record):
    raw = record("GHSA-1", package="My_Package", versions=["1.0"])
    raw["affected"].append({"package": {"ecosystem": "npm", "name": "my-package"}})
    raw["affected"].append(record("GHSA-1", package="my.package", versions=["2.0"])["affected"][0])
    (affected,) = parse_record(raw).affected
    assert affected.package == "my-package"
    assert affected.versions == ["1.0", "2.0"]
    assert len(affected.ranges) == 2
