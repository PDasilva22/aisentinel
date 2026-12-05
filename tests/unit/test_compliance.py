"""Tests for EU AI Act Compliance module."""

import pytest
from pathlib import Path

from aisentinel.compliance import run_compliance_check, ComplianceReport, COMPLIANCE_CHECKS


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
        assert "compliance_score" in s
        assert "risk_level" in s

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
        assert logging_check.status == "pass"

    def test_detects_no_logging(self, tmp_path):
        (tmp_path / "app.py").write_text("print('hello')")
        report = run_compliance_check(str(tmp_path))
        logging_check = next(c for c in report.checks if c.check_id == "EU-014")
        assert logging_check.status == "fail"

    def test_risk_classification(self, tmp_path):
        report = run_compliance_check(str(tmp_path))
        assert report.risk_level in ("high", "limited", "minimal")
