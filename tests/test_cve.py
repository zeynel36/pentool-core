"""core/cve.py birim testleri — CVE eşleştirme doğruluğu."""

from core.cancellation import CancellationToken
from core.cve import (
    CONFIDENCE_CANDIDATE,
    CONFIDENCE_CONFIRMED,
    CONFIDENCE_INFORMATIONAL,
    CONFIDENCE_PROBABLE,
    _match_local,
    match_cves,
)


class TestMatchLocal:
    def test_empty_banner_informational(self):
        """Boş banner ile eşleşme bilgilendirme seviyesinde olmalı."""
        matches = _match_local(22, "SSH", "")
        assert len(matches) > 0
        assert all(m.confidence == CONFIDENCE_INFORMATIONAL for m in matches)

    def test_versioned_banner_confirmed(self):
        """Versiyon içeren banner kesinleşmiş eşleşme döndürmeli."""
        matches = _match_local(22, "SSH", "OpenSSH_8.5p1 Ubuntu-1ubuntu1")
        confirmed = [m for m in matches if m.confidence == CONFIDENCE_CONFIRMED]
        assert len(confirmed) > 0
        cve_ids = [m.cve_id for m in confirmed]
        assert "CVE-2024-6387" in cve_ids

    def test_generic_banner_candidate(self):
        """Genel anahtar kelime eşleşmesi aday seviyesinde olmalı."""
        matches = _match_local(22, "SSH", "OpenSSH_9.9 something")
        candidate_or_probable = [
            m for m in matches
            if m.confidence in (CONFIDENCE_CANDIDATE, CONFIDENCE_PROBABLE)
        ]
        assert len(candidate_or_probable) > 0

    def test_unrelated_service_no_match(self):
        """İlgisiz servis için eşleşme olmamalı."""
        matches = _match_local(12345, "unknown", "")
        assert len(matches) == 0

    def test_banner_with_specific_product(self):
        """Banner'daki ürün adı ilgili CVE'leri eşleştirmeli."""
        matches = _match_local(21, "FTP", "vsftpd 2.3.4")
        cve_ids = [m.cve_id for m in matches]
        assert "CVE-2011-2523" in cve_ids

    def test_http_apache_version(self):
        matches = _match_local(80, "HTTP", "Apache/2.4.49 (Unix)")
        cve_ids = [m.cve_id for m in matches]
        assert "CVE-2021-41773" in cve_ids

    def test_port_mapping_used(self):
        """Port numarası servis eşlemesinde kullanılmalı."""
        matches = _match_local(3306, "unknown", "5.7.33-MySQL")
        assert any(m.service == "unknown" for m in matches)
        assert any("mysql" in m.cve_id.lower() or "mysql" in m.description.lower()
                    for m in matches)


class TestMatchCVEs:
    def test_cancel_token_stops_scan(self):
        token = CancellationToken()
        token.cancel()
        result = match_cves(
            "192.168.1.1",
            [{"port": 22, "service": "SSH", "banner": "OpenSSH_8.5"}],
            cancel_token=token
        )
        assert result.cancelled is True

    def test_basic_scan_no_nvd(self):
        result = match_cves(
            "10.0.0.1",
            [{"port": 22, "service": "SSH", "banner": "OpenSSH_8.5p1"}],
            use_nvd=False,
        )
        assert len(result.matches) > 0
        assert result.duration_s >= 0

    def test_confidence_ordering(self):
        """Sonuçlar güven seviyesine göre sıralı olmalı."""
        result = match_cves(
            "10.0.0.1",
            [
                {"port": 22, "service": "SSH", "banner": "OpenSSH_8.5p1"},
                {"port": 80, "service": "HTTP", "banner": ""},
            ],
            use_nvd=False,
        )
        if len(result.matches) >= 2:
            conf_order = {
                CONFIDENCE_CONFIRMED: 0, CONFIDENCE_PROBABLE: 1,
                CONFIDENCE_CANDIDATE: 2, CONFIDENCE_INFORMATIONAL: 3
            }
            for i in range(len(result.matches) - 1):
                a = conf_order.get(result.matches[i].confidence, 4)
                b = conf_order.get(result.matches[i + 1].confidence, 4)
                assert a <= b
