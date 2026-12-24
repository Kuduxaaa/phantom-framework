"""
The report check: a severity that contradicts the CVSS score is flagged.
"""

from app.core.reports.validation import rating


def test_a_score_names_its_severity() -> None:
    assert [rating(score) for score in ('9.8', '7.0', '4.0', '0.0', None, 'n/a')] == ['critical', 'high', 'medium', 'info', None, None]
