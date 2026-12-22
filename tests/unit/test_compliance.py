"""Tests for EU AI Act Compliance module."""

from aisentinel.compliance import (
    COMPLIANCE_CHECKS,
    ComplianceReport,
    run_compliance_check,
)


class TestCompliance:
    def test_returns_report(self, tmp_path):
        (tmp_path / "app.py").write_text("# test")
        report = run_compliance_check(str(tmp_path))
        assert isinstance(report, ComplianceReport)
        assert len(report.checks) > 0

    def test_all_checks_defined(self):
        assert len(COMPLIANCE_CHECKS) >= 10

    def test_checks_have_required_fields(self):
        for check in COMPLIANCE_CHECKS:
            assert check.check_id
            assert check.title
            assert check.article
            assert check.category

    def test_summary(self, tmp_path):
        report = run_compliance_check(str(tmp_path))
        s = report.summary
        assert "total_checks" in s
        assert sum(s["statuses"].values()) == s["total_checks"]
        assert "disclaimer" in s

    def test_to_dict(self, tmp_path):
        report = run_compliance_check(str(tmp_path))
        d = report.to_dict()
        assert "compliance_report" in d

    def test_to_markdown(self, tmp_path):
        report = run_compliance_check(str(tmp_path))
        md = report.to_markdown()
        assert "EU AI Act" in md
        assert report.project_name in md

    def test_detects_logging(self, tmp_path):
        (tmp_path / "app.py").write_text("import logging\nlogging.info('test')")
        report = run_compliance_check(str(tmp_path))
        logging_check = next(c for c in report.checks if c.check_id == "EU-014")
        assert logging_check.status == "signal_found"
        assert logging_check.evidence == "app.py:2: logging.info"

    def test_detects_no_logging(self, tmp_path):
        (tmp_path / "app.py").write_text("print('hello')")
        report = run_compliance_check(str(tmp_path))
        logging_check = next(c for c in report.checks if c.check_id == "EU-014")
        assert logging_check.status == "no_signal"

    def test_empty_project_passes_nothing(self, tmp_path):
        report = run_compliance_check(str(tmp_path))
        assert all(c.status != "signal_found" for c in report.checks)

    def test_items_code_cannot_answer_need_a_person(self, tmp_path):
        report = run_compliance_check(str(tmp_path))
        manual = {c.check_id for c in report.checks if c.status == "manual_review"}
        assert manual == {"EU-001", "EU-002", "EU-003", "EU-004", "EU-015"}

    def test_documentation_is_listed(self, tmp_path):
        (tmp_path / "MODEL_CARD.md").write_text("# Model")
        report = run_compliance_check(str(tmp_path))
        item = next(c for c in report.checks if c.check_id == "EU-011")
        assert item.evidence == "MODEL_CARD.md"
