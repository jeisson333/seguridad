from app.core.severity import build_summary, sort_findings
from app.models.schemas import Finding, Severity


def _f(sev: Severity, title="x") -> Finding:
    return Finding(
        id="t",
        title=title,
        category="c",
        severity=sev,
        description="d",
        recommendation="r",
        scanner="s",
    )


def test_summary_counts_and_score():
    findings = [_f(Severity.HIGH), _f(Severity.LOW), _f(Severity.INFO)]
    summary = build_summary(findings)
    assert summary.total == 3
    assert summary.high == 1
    assert summary.low == 1
    assert summary.info == 1
    # 100 - (6 + 1 + 0) = 93
    assert summary.score == 93
    assert summary.grade == "A"


def test_score_floored_at_zero():
    findings = [_f(Severity.CRITICAL) for _ in range(20)]
    summary = build_summary(findings)
    assert summary.score == 0
    assert summary.grade == "F"


def test_empty_is_perfect():
    summary = build_summary([])
    assert summary.score == 100
    assert summary.grade == "A"


def test_sort_by_severity_desc():
    findings = [_f(Severity.LOW, "a"), _f(Severity.CRITICAL, "b"), _f(Severity.MEDIUM, "c")]
    ordered = sort_findings(findings)
    assert [f.severity for f in ordered] == [
        Severity.CRITICAL,
        Severity.MEDIUM,
        Severity.LOW,
    ]
