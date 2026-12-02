"""core/scoring.py — risk skoru ve severity özeti testleri."""

from core import scoring


class TestSummarize:
    def test_empty_is_grade_a(self):
        s = scoring.summarize([])
        assert s["risk_score"] == 0 and s["grade"] == "A" and s["total"] == 0

    def test_single_critical(self):
        s = scoring.summarize(["critical"])
        assert s["risk_score"] == 40 and s["worst"] == "critical" and s["grade"] == "D"

    def test_low_only_is_grade_b(self):
        s = scoring.summarize(["low", "low"])
        assert s["risk_score"] == 4 and s["grade"] == "B" and s["worst"] == "low"

    def test_score_capped_at_100(self):
        s = scoring.summarize(["critical"] * 5)
        assert s["risk_score"] == 100 and s["grade"] == "F"

    def test_unknown_severity_counts_as_info(self):
        s = scoring.summarize(["weird"])
        assert s["counts"]["info"] == 1 and s["risk_score"] == 0

    def test_counts_breakdown(self):
        s = scoring.summarize(["critical", "high", "high", "medium"])
        assert s["counts"] == {"critical": 1, "high": 2, "medium": 1, "low": 0, "info": 0}
        assert s["risk_score"] == 40 + 20 + 20 + 8


class TestSeveritiesFrom:
    def test_vuln(self):
        data = {"type": "vulnerability_scan", "vulnerabilities": [{"severity": "high"}, {"severity": "low"}]}
        assert scoring.severities_from(data) == ["high", "low"]

    def test_cve(self):
        data = {"type": "cve_scan", "matches": [{"severity": "critical"}]}
        assert scoring.severities_from(data) == ["critical"]

    def test_advanced_web_aggregates_sections(self):
        data = {
            "type": "advanced_web",
            "subdomain_takeover": {"findings": [{"severity": "high"}]},
            "cors": {"findings": [{"severity": "medium"}]},
        }
        assert sorted(scoring.severities_from(data)) == ["high", "medium"]

    def test_port_scan_has_no_severities(self):
        assert scoring.severities_from({"type": "port_scan", "open_ports": [{"port": 80}]}) == []

    def test_summarize_report_integration(self):
        data = {"type": "vulnerability_scan", "vulnerabilities": [{"severity": "critical"}]}
        s = scoring.summarize_report(data)
        assert s["worst"] == "critical" and s["total"] == 1
