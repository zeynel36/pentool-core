"""PenTool i18n - Internationalization / Çoklu dil desteği.

Kullanım:
    from core.i18n import t, set_language, get_language

    label = t("nav.dashboard")           # -> "Dashboard" / "Dashboard"
    label = t("nav.port_scan")           # -> "Port Tarama" / "Port Scan"
    set_language("en")                   # Dil değiştir
    lang = get_language()                # Mevcut dil
"""

from __future__ import annotations

import json
from typing import Any

from core.config import DATA_DIR, get_logger

_logger = get_logger("i18n")

# ── Desteklenen diller ──────────────────────────────────────────────────
LANGUAGES = {
    "tr": "Türkçe",
    "en": "English",
}

DEFAULT_LANGUAGE = "tr"

# Aktif dil (module-level state)
_current_language = DEFAULT_LANGUAGE

# Language callback listeners (dil değişince UI güncellemek için)
_listeners: list = []

# Ayarlar dosyası
_SETTINGS_FILE = DATA_DIR / "settings.json"


# ── Sözlükler ───────────────────────────────────────────────────────────

TRANSLATIONS: dict[str, dict[str, str]] = {
    # ═══════════════════════════════════════════════════════════════════
    # Türkçe
    # ═══════════════════════════════════════════════════════════════════
    "tr": {
        # Uygulama başlığı
        "app.title": "PenTool v{version} — Penetrasyon Test Aracı",
        "app.subtitle": "Penetration Testing Suite",

        # Navigasyon grupları
        "nav.group.recon": "KEŞİF",
        "nav.group.network": "AĞ",
        "nav.group.web": "WEB",
        "nav.group.exploit": "SALDIRI",
        "nav.group.tools": "ARAÇLAR",

        # Sekme adları
        "nav.dashboard": "Dashboard",
        "nav.history": "Tarama Geçmişi",
        "nav.reports": "Raporlar",
        "nav.osint": "OSINT",
        "nav.threat": "Tehdit Modelleme",
        "nav.ai": "AI Asistan",
        "nav.port": "Port Tarama",
        "nav.nmap": "Nmap Tarayıcı",
        "nav.network": "Ağ Keşfi",
        "nav.sniffer": "Paket Dinleyici",
        "nav.hostmap": "Host Haritası",
        "nav.web": "Web Tarama",
        "nav.advweb": "Gelişmiş Web",
        "nav.dns": "DNS Sorgulama",
        "nav.ssl": "SSL/TLS Analiz",
        "nav.http": "HTTP Görüntüleyici",
        "nav.subdomain": "Subdomain Takeover",
        "nav.brute": "Brute Force",
        "nav.cve": "CVE Eşleştirme",
        "nav.vuln": "Zafiyet Tarama",
        "nav.exploit": "Exploit Önerileri",
        "nav.fuzzer": "Payload Fuzzer",
        "nav.hash": "Hash Kırıcı",
        "nav.social": "Sosyal Müh.",
        "nav.cvss": "CVSS Hesaplayıcı",
        "nav.findings": "Bulgular DB",
        "nav.nuclei": "Nuclei Tarayıcı",

        # Dil ve tema
        "settings.language": "Dil",
        "settings.language_tr": "Türkçe",
        "settings.language_en": "English",
        "settings.theme": "Tema",
        "settings.dark_mode": "Karanlık Mod",
        "settings.light_mode": "Aydınlık Mod",
        "settings.theme_notice": "Açık tema henüz desteklenmiyor.\nİleriki sürümlerde eklenecektir.",

        # Ortak butonlar
        "btn.scan": "Tara",
        "btn.stop": "Durdur",
        "btn.clear": "Temizle",
        "btn.load": "Yükle",
        "btn.export": "Dışa Aktar",
        "btn.import": "İçe Aktar",
        "btn.refresh": "Yenile",
        "btn.cancel": "İptal",
        "btn.close": "Kapat",
        "btn.ok": "Tamam",
        "btn.apply": "Uygula",
        "btn.settings": "Ayarlar",
        "btn.copy": "Kopyala",
        "btn.paste": "Yapıştır",
        "btn.delete": "Sil",
        "btn.search": "Ara",
        "btn.start": "Başlat",

        # Genel etiketler
        "label.target": "Hedef",
        "label.host": "Sunucu",
        "label.port": "Port",
        "label.ports": "Portlar",
        "label.domain": "Alan Adı",
        "label.url": "URL",
        "label.status": "Durum",
        "label.results": "Sonuçlar",
        "label.log": "Günlük",
        "label.threads": "İş Parçacığı",
        "label.timeout": "Zaman Aşımı",
        "label.protocol": "Protokol",
        "label.method": "Metod",
        "label.username": "Kullanıcı Adı",
        "label.password": "Parola",
        "label.hash": "Hash",
        "label.hash_type": "Hash Tipi",
        "label.wordlist": "Kelime Listesi",
        "label.output": "Çıktı",
        "label.filter": "Filtre",
        "label.progress": "İlerleme",
        "label.severity": "Önem",
        "label.description": "Açıklama",
        "label.date": "Tarih",
        "label.name": "İsim",
        "label.type": "Tip",
        "label.value": "Değer",
        "label.language": "Dil",

        # Durum mesajları
        "status.ready": "Hazır",
        "status.running": "Çalışıyor...",
        "status.scanning": "Taranıyor...",
        "status.completed": "Tamamlandı",
        "status.failed": "Başarısız",
        "status.stopped": "Durduruldu",
        "status.no_data": "Veri yok",
        "status.loading": "Yükleniyor...",

        # Breadcrumb
        "breadcrumb.home": "PenTool",

        # Alt bilgi
        "footer.crafted_by": "yapımcı",

        # Diyalog başlıkları
        "dialog.error": "Hata",
        "dialog.warning": "Uyarı",
        "dialog.info": "Bilgi",
        "dialog.confirm": "Onay",
        "dialog.success": "Başarılı",

        # Severity
        "severity.critical": "Kritik",
        "severity.high": "Yüksek",
        "severity.medium": "Orta",
        "severity.low": "Düşük",
        "severity.info": "Bilgi",

        # ── Dashboard ─────────────────────────────────────
        "dashboard.subtitle": "Tarama istatistikleri ve özet",
        "dashboard.refresh": "↻  Yenile",
        "dashboard.card.total_scans": "Toplam Tarama",
        "dashboard.card.open_ports": "Açık Port",
        "dashboard.card.vulns": "Zafiyet",
        "dashboard.card.hosts": "Aktif Host",
        "dashboard.activity.title": "Son 7 Gün — Tarama Aktivitesi",
        "dashboard.activity.hint": "(bugün sağda)",
        "dashboard.vuln_dist": "Zafiyet Dağılımı",
        "dashboard.recent_scans": "Son Taramalar",
        "dashboard.no_data": "Veri yok",
        "dashboard.no_vulns": "Henüz zafiyet taraması yok",
        "dashboard.no_scans": "Henüz tarama yapılmadı",
        "dashboard.col.type": "Tür",
        "dashboard.col.target": "Hedef",
        "dashboard.col.date": "Tarih",
        "dashboard.col.result": "Sonuç",
        "dashboard.type.port": "Port Tarama",
        "dashboard.type.vuln": "Zafiyet",
        "dashboard.type.network": "Ağ Keşfi",
        "dashboard.type.web": "Web Tarama",
        "dashboard.type.dns": "DNS",
        "dashboard.type.brute": "Brute Force",
        "dashboard.type.nmap": "Nmap",
        "dashboard.type.ssl": "SSL/TLS",
        "dashboard.type.advweb": "Gelişmiş Web",
        "dashboard.type.hash": "Hash Kırıcı",
        "dashboard.type.exploit": "Exploit",
        "dashboard.type.cve": "CVE Tarama",
        "dashboard.type.sniffer": "Paket Dinleyici",
        "dashboard.result.open": "{n} açık",
        "dashboard.result.findings": "{n} bulgu",
        "dashboard.result.host": "{n} host",
        "dashboard.result.record": "{n} kayıt",
        "dashboard.result.creds": "{n} kimlik",
        "dashboard.result.not_found": "Bulunamadı",
        "dashboard.result.open_ports": "{n} açık port",
        "dashboard.result.suggestions": "{n} öneri",
        "dashboard.result.matches": "{n} eşleşme",
        "dashboard.result.packets": "{n} paket",
        "dashboard.filter.all_net": "Tüm ağ",

        # ── Ortak header ──────────────────────────────────
        "hdr.stats": "İstatistikler",
        "hdr.settings": "Ayarlar",
        "hdr.results_placeholder": "Sonuçlar burada görüntülenecek...",
        "hdr.log_placeholder": "Günlük burada görüntülenecek...",

        # ── Port Scanner ──────────────────────────────────
        "port.subtitle": "TCP/UDP port keşfi",
        "port.ports": "Portlar",
        "port.ports_placeholder": "örn: 1-1000, 22, 80, 443",
        "port.mode": "Mod",
        "port.mode_tcp": "TCP",
        "port.mode_udp": "UDP",
        "port.threads": "İş Parçacığı",
        "port.timeout": "Zaman Aşımı (s)",
        "port.start": "Taramayı Başlat",
        "port.stop": "Durdur",
        "port.log_title": "Tarama Günlüğü",
        "port.results_title": "Açık Portlar",
        "port.col.port": "Port",
        "port.col.service": "Servis",
        "port.col.state": "Durum",
        "port.state.open": "Açık",
        "port.state.closed": "Kapalı",
        "port.state.filtered": "Filtreli",

        # ── DNS Lookup ────────────────────────────────────
        "dns.subtitle": "Alan adı DNS kayıt sorgusu",
        "dns.domain": "Alan Adı",
        "dns.record_type": "Kayıt Tipi",
        "dns.lookup": "Sorgula",
        "dns.col.type": "Tip",
        "dns.col.value": "Değer",
        "dns.col.ttl": "TTL",

        # ── SSL/TLS ───────────────────────────────────────
        "ssl.subtitle": "SSL/TLS sertifika ve şifre analizi",
        "ssl.host": "Host",
        "ssl.port": "Port",
        "ssl.analyze": "Analiz Et",
        "ssl.cert_info": "Sertifika Bilgisi",
        "ssl.issues": "Sorunlar",
        "ssl.ciphers": "Şifre Setleri",

        # ── Web Scanner ───────────────────────────────────
        "web.subtitle": "Web zafiyet taraması",
        "web.url": "URL",
        "web.depth": "Derinlik",
        "web.threads": "İş Parçacığı",
        "web.start": "Taramayı Başlat",
        "web.findings": "Bulgular",

        # ── Nmap ──────────────────────────────────────────
        "nmap.subtitle": "Gelişmiş port ve servis taraması",
        "nmap.target": "Hedef",
        "nmap.scan_type": "Tarama Tipi",
        "nmap.args": "Argümanlar",
        "nmap.run": "Nmap Çalıştır",

        # ── Hash Cracker ──────────────────────────────────
        "hash.subtitle": "Hash kırma (sözlük saldırısı)",
        "hash.value": "Hash Değeri",
        "hash.type": "Hash Tipi",
        "hash.wordlist": "Kelime Listesi",
        "hash.browse": "Gözat",
        "hash.crack": "Kır",
        "hash.result": "Sonuç",

        # ── Brute Force ───────────────────────────────────
        "brute.subtitle": "Kimlik doğrulama testleri",
        "brute.service": "Servis",
        "brute.user_list": "Kullanıcı Listesi",
        "brute.pass_list": "Parola Listesi",
        "brute.credentials": "Kimlik Bilgileri",

        # ── CVE ───────────────────────────────────────────
        "cve.subtitle": "CVE eşleştirme ve taraması",
        "cve.service": "Servis",
        "cve.version": "Versiyon",
        "cve.search": "Ara",
        "cve.matches": "Eşleşmeler",

        # ── Reports ───────────────────────────────────────
        "reports.subtitle": "PDF ve DOCX rapor oluşturma",
        "reports.no_scans": "Rapor için tarama bulunamadı",
        "reports.generate_pdf": "PDF Oluştur",
        "reports.generate_docx": "DOCX Oluştur",
        "reports.open_folder": "Klasörü Aç",

        # ── History ───────────────────────────────────────
        "history.subtitle": "Tüm tarama geçmişi",
        "history.no_history": "Geçmişte tarama yok",
        "history.col.type": "Tür",
        "history.col.target": "Hedef",
        "history.col.date": "Tarih",
        "history.col.actions": "İşlemler",
        "history.view": "Görüntüle",
        "history.delete": "Sil",

        # ── OSINT ─────────────────────────────────────────
        "osint.subtitle": "Açık kaynak istihbaratı",
        "osint.query": "Sorgu",
        "osint.search": "Ara",

        # ── AI Assistant ──────────────────────────────────
        "ai.subtitle": "AI destekli güvenlik asistanı",
        "ai.ask": "Sor",
        "ai.placeholder": "Sorunuzu buraya yazın...",

        # ── Findings DB ───────────────────────────────────
        "findings.subtitle": "Bulgular veritabanı",
        "findings.col.id": "ID",
        "findings.col.severity": "Önem",
        "findings.col.title": "Başlık",
        "findings.col.target": "Hedef",
        "findings.col.date": "Tarih",

        # ── Sniffer ───────────────────────────────────────
        "sniffer.subtitle": "Ağ paket dinleyici",
        "sniffer.interface": "Arayüz",
        "sniffer.filter": "Filtre",
        "sniffer.start": "Dinlemeyi Başlat",
        "sniffer.packets": "Paketler",

        # ── Network Discovery ─────────────────────────────
        "network.subtitle": "Ağ keşfi (CIDR)",
        "network.cidr": "CIDR",
        "network.discover": "Keşif Başlat",
        "network.hosts": "Aktif Hostlar",

        # ── CVSS ──────────────────────────────────────────
        "cvss.subtitle": "CVSS 3.1 skor hesaplayıcı",
        "cvss.score": "Skor",
        "cvss.vector": "Vektör",
        "cvss.calculate": "Hesapla",

        # ── Social Eng ────────────────────────────────────
        "social.subtitle": "Sosyal mühendislik araçları",
        "social.template": "Şablon",
        "social.target_email": "Hedef E-posta",
        "social.generate": "Oluştur",

        # ── Threat Modeling ───────────────────────────────
        "threat.subtitle": "Tehdit modelleme",
        "threat.system": "Sistem",
        "threat.assess": "Değerlendir",

        # ── HTTP Viewer ───────────────────────────────────
        "http.subtitle": "HTTP istek/yanıt görüntüleyici",
        "http.url": "URL",
        "http.method": "Metod",
        "http.headers": "Başlıklar",
        "http.body": "Gövde",
        "http.send": "Gönder",
        "http.request": "İstek",
        "http.response": "Yanıt",

        # ── Host Map ──────────────────────────────────────
        "hostmap.subtitle": "Host haritası ve görselleştirme",

        # ── Subdomain ─────────────────────────────────────
        "subdomain.subtitle": "Subdomain takeover kontrolü",
        "subdomain.domain": "Alan Adı",
        "subdomain.check": "Kontrol Et",

        # ── Vuln Scanner ──────────────────────────────────
        "vuln.subtitle": "Otomatik zafiyet taraması",
        "vuln.host": "Host",
        "vuln.scan": "Taramayı Başlat",

        # ── Advanced Web ──────────────────────────────────
        "advweb.subtitle": "Gelişmiş web zafiyet testleri",

        # ── Exploit ───────────────────────────────────────
        "exploit.subtitle": "Exploit öneri motoru",
        "exploit.service": "Servis",
        "exploit.version": "Versiyon",
        "exploit.suggest": "Öneri Getir",
        "exploit.suggestions": "Öneriler",

        # ── Payload Fuzzer ────────────────────────────────
        "fuzzer.subtitle": "Payload fuzzing",
        "fuzzer.url": "URL",
        "fuzzer.param": "Parametre",
        "fuzzer.payloads": "Payload Listesi",
        "fuzzer.fuzz": "Fuzz Başlat",
        "fuzzer.subtitle_full": "HTTP parametrelerine payload enjeksiyonu testi",
        "fuzzer.settings": "Fuzzer Ayarları",
        "fuzzer.output_title": "Fuzzer Çıktısı",
        "fuzzer.summary_title": "Sonuç Özeti",
        "fuzzer.show": "Göster",
        "fuzzer.save_results": "💾 Sonuçları Kaydet",

        # ── Ortak (common) ──────────────────────────
        "common.target": "Hedef",
        "common.progress": "İlerleme",
        "common.waiting": "— Bekleniyor —",
        "common.findings": "Bulgular",
        "common.output": "Çıktı",
        "common.result": "Sonuç",
        "common.detail": "Detay",
        "common.summary": "Özet",
        "common.history": "Geçmiş",
        "common.status": "Durum",

        # ── Ortak butonlar (icon'lu) ───────────────
        "btn.scan_arrow": "▶  Tara",
        "btn.stop_arrow": "⬛  Durdur",
        "btn.start_arrow": "▶  Başlat",
        "btn.stop_square": "■ Durdur",
        "btn.save_json": "💾 JSON Kaydet",
        "btn.save": "💾  Kaydet",
        "btn.save_icon": "💾 Kaydet",
        "btn.clear_icon": "🗑 Temizle",
        "btn.delete_icon": "🗑 Sil",
        "btn.refresh_arrow": "↻  Yenile",
        "btn.refresh_icon": "🔄 Yenile",
        "btn.copy_icon": "📋 Kopyala",
        "btn.reset_arrow": "↺ Sıfırla",

        # ── Port Scanner ek ─────────────────────────
        "port.subtitle_full": "TCP bağlantı taraması ve servis tespiti",
        "port.settings_title": "Hedef ve Ayarlar",
        "port.host": "Hedef (IP/Host)",
        "port.host_placeholder": "192.168.1.1 veya example.com",
        "port.range": "Port Aralığı",
        "port.range_placeholder": "1-1024, 8080, 8443",
        "port.banner": "Banner Grabbing",
        "port.presets": "Hızlı Presetler",
        "port.output": "Tarama Çıktısı",
        "port.btn_cve": "🛡 CVE Tara",
        "port.btn_exploit": "⚡ Exploit Öner",

        # ── DNS ek ──────────────────────────────────
        "dns.subtitle_full": "DNS kayıtları, alt alan adları ve Whois",
        "dns.target_title": "Hedef Alan Adı",
        "dns.record_types_title": "Sorgulanan Kayıt Tipleri",
        "dns.records_title": "DNS Kayıtları ve Bulgular",
        "dns.subdomain_scan": "Alt Alan Adı Taraması",
        "dns.zone_transfer": "Zone Transfer Testi",
        "dns.whois": "Whois Bilgisi",
        "dns.lookup_btn": "▶  Sorgula",

        # ── SSL ek ──────────────────────────────────
        "ssl.subtitle_full": "Sertifika, protokol ve cipher analizi",
        "ssl.analyze_btn": "▶  Analiz Et",
        "ssl.checks_title": "Ne Kontrol Edilir?",

        # ── Web ek ──────────────────────────────────
        "web.subtitle_full": "Dizin, XSS, SQLi ve başlık güvenlik kontrolleri",
        "web.target_title": "Hedef URL",
        "web.dir_scan": "Dizin Tarama",
        "web.dirs_scanned": "Taranan Dizinler",

        # ── Nmap ek ─────────────────────────────────
        "nmap.subtitle_full": "Derin OS ve servis tespiti",
        "nmap.settings_title": "Hedef ve Tarama Ayarları",
        "nmap.run_btn": "▶  Nmap Çalıştır",
        "nmap.install_title": "Kurulum",
        "nmap.output_title": "Nmap Çıktısı",

        # ── Hash ek ─────────────────────────────────
        "hash.crack_title": "Hash Kır",
        "hash.crack_btn": "▶  Kır",
        "hash.generate_title": "Hash Üret",
        "hash.generate_btn": "⬡  Üret",

        # ── Brute ek ────────────────────────────────
        "brute.target_title": "Hedef ve Protokol",
        "brute.stop_first": "İlk başarıda dur",
        "brute.wordlist_title": "Wordlist Ayarları",

        # ── CVE ek ──────────────────────────────────
        "cve.subtitle_full": "Açık portları CVE veritabanıyla karşılaştır",
        "cve.scan_btn": "▶  CVE Tara",
        "cve.local_db": "Yerel CVE Veritabanı",
        "cve.matches_title": "CVE Eşleşmeleri",

        # ── Reports ek ──────────────────────────────
        "reports.subtitle_full": "Kaydedilen tarama raporlarını yönet ve dışa aktar",
        "reports.actions": "İşlemler",
        "reports.open_folder_btn": "📂  Klasörü Aç",
        "reports.clear_all": "🗑  Tümünü Temizle",
        "reports.pdf_title": "PDF Rapor Oluştur",
        "reports.pdf_btn": "📄  PDF Oluştur",
        "reports.docx_title": "DOCX Rapor Oluştur",
        "reports.docx_btn": "📝  DOCX Oluştur",
        "reports.compare_title": "Tarama Karşılaştır",
        "reports.compare_btn": "⬡  Karşılaştır",
        "reports.html_title": "HTML Rapor",
        "reports.html_btn": "🌐  HTML Oluştur",
        "reports.files_title": "Rapor Dosyaları",

        # ── History ek ──────────────────────────────
        "history.subtitle_full": "Önceki taramaları incele ve karşılaştır",
        "history.scans_title": "Taramalar",
        "history.open_file": "📂 Dosyayı Aç",
        "history.delete_scan": "🗑 Bu Taramayı Sil",

        # ── OSINT ek ────────────────────────────────
        "osint.subtitle_full": "Açık kaynak istihbarat toplama",
        "osint.collect_btn": "▶ Topla",
        "osint.output_title": "OSINT Çıktısı",
        "osint.sources": "Kaynaklar",

        # ── AI ek ───────────────────────────────────
        "ai.title_full": "AI Pentest Asistanı",
        "ai.subtitle_full": "GPT-4 / Claude / Ollama ile akıllı analiz",
        "ai.api_settings": "API Ayarları",
        "ai.include_context": "Rapor bağlamı ekle",
        "ai.quick_queries": "Hızlı Sorgular",
        "ai.chat": "Sohbet",
        "ai.send_btn": "▶ Gönder",
        "ai.reset_btn": "🔄 Sıfırla",
        "ai.load_context": "📋 Bağlamı Yükle",
        "ai.usage": "Kullanım",
        "ai.ollama_status": "Ollama Durumu",
        "ai.check_btn": "🔍 Kontrol Et",

        # ── Findings ek ─────────────────────────────
        "findings.subtitle_full": "Tüm tarama bulgularını yönet ve takip et",
        "findings.filter_title": "Filtrele",
        "findings.retest_title": "Retest Takibi",
        "findings.retest_save": "✔ Retest Kaydet",
        "findings.add_title": "Yeni Bulgu Ekle",
        "findings.add_btn": "➕ Bulgu Ekle",

        # ── Sniffer ek ──────────────────────────────
        "sniffer.subtitle_full": "Ağ trafiğini gerçek zamanlı yakala",
        "sniffer.admin_warn": "⚠ Yönetici yetkisi gerekli",
        "sniffer.filter_title": "Filtre Ayarları",
        "sniffer.live_stats": "Anlık İstatistik",
        "sniffer.packets_title": "Paketler",

        # ── Network ek ──────────────────────────────
        "network.subtitle_full": "Ağdaki aktif hostları ping ile keşfet",
        "network.target_title": "Hedef Ağ",
        "network.tcp_ping": "TCP Ping Fallback",
        "network.os_guess": "OS Tahmini",
        "network.discover_btn": "▶  Keşfet",
        "network.quick_targets": "Hızlı Hedefler",
        "network.output_title": "Keşif Çıktısı",

        # ── CVSS ek ─────────────────────────────────
        "cvss.title_full": "CVSS v3.1 Hesaplayıcı",
        "cvss.exploit_metrics": "Exploitability Metrikleri",
        "cvss.impact_metrics": "Impact Metrikleri",
        "cvss.metric_desc": "Metrik Açıklamaları",
        "cvss.reset_btn": "↺  Sıfırla",

        # ── Social ek ───────────────────────────────
        "social.title_full": "Sosyal Mühendislik",
        "social.subtitle_full": "Phishing şablonları · Email header analizi",
        "social.template_title": "Şablon Seç & Kaydet",
        "social.preview_btn": "👁  Önizle",
        "social.template_info": "Şablon Bilgisi",
        "social.html_preview": "HTML Önizleme",
        "social.paste_header": "Email Header'ı Yapıştır",
        "social.analyze_btn": "▶  Analiz Et",
        "social.analysis_result": "Analiz Sonucu",

        # ── Threat ek ───────────────────────────────
        "threat.subtitle_full": "PTES 1.1 — Tehdit Modelleme Çerçevesi",
        "threat.project_info": "Proje Bilgisi",
        "threat.add_asset": "Yeni Varlık Ekle",
        "threat.add_asset_btn": "＋ Varlık Ekle",
        "threat.assets": "İş Varlıkları",
        "threat.add_process": "Yeni İş Süreci",
        "threat.add_process_btn": "＋ Süreç Ekle",
        "threat.processes": "İş Süreçleri",
        "threat.agent_title": "Tehdit Ajanı Seç",
        "threat.add_agent_btn": "＋ Tehdit Ajanı Ekle",
        "threat.agents": "Tehdit Ajanları",
        "threat.add_scenario": "Tehdit Senaryosu Ekle",
        "threat.add_threat_btn": "＋ Tehdit Ekle",
        "threat.scenarios": "Tehdit Senaryoları",
        "threat.risk_summary": "Risk Özeti",

        # ── HTTP ek ─────────────────────────────────
        "http.title_full": "HTTP İstek / Cevap",
        "http.subtitle_full": "Manuel HTTP istek gönder ve cevabı incele",
        "http.send_btn": "▶ Gönder",
        "http.clear_btn": "✕ Temizle",
        "http.req_headers": "İstek Başlıkları",
        "http.req_body": "İstek Body (POST/PUT için)",
        "http.resp_info": "Cevap Bilgisi",

        # ── HostMap ek ──────────────────────────────
        "hostmap.subtitle_full": "Ağdaki cihazları görsel olarak haritalandır",
        "hostmap.scan_btn": "⟳ Tara",
        "hostmap.load_json": "📂 JSON Yükle",
        "hostmap.node_detail": "Node Detayı",
        "hostmap.stats": "İstatistik",

        # ── Subdomain ek ────────────────────────────
        "subdomain.subtitle_full": "DNS CNAME zafiyeti ve sahipsiz servis tespiti",
        "subdomain.scan_results": "Tarama Sonuçları",
        "subdomain.how_works": "Nasıl Çalışır?",

        # ── Vuln ek ─────────────────────────────────
        "vuln.subtitle_full": "Servislerde bilinen güvenlik açıklarını tara",
        "vuln.scan_btn": "▶  Zafiyet Tara",
        "vuln.checks_title": "Yapılan Kontroller",

        # ── AdvWeb ek ───────────────────────────────
        "advweb.what_checked": "Ne Kontrol Edilir?",

        # ── Exploit ek ──────────────────────────────
        "exploit.title_full": "Exploit Öneri Sistemi",
        "exploit.subtitle_full": "CVE → Metasploit modül eşleştirme",
        "exploit.load_from_port": "Port Tarama Sonucundan Yükle",
        "exploit.load_btn": "⬡  JSON Yükle & Öner",
        "exploit.manual_ports": "Manuel Port Gir",
        "exploit.suggest_btn": "▶  Öner",
        "exploit.db_title": "Exploit Veritabanı",
        "exploit.suggestions_title": "Exploit Önerileri",
        "exploit.info": "Raporlar klasöründeki port tarama\nJSON'unu otomatik okur.",
        "exploit.ports_label": "Portlar (virgülle)",

        # ── Bruteforce ek ──────────────────────────
        "brute.users_label": "Kullanıcı Adları (her satır bir tane):",
        "brute.pass_label": "Şifreler (her satır bir tane):",
        "brute.status_cancelled": "İptal Edildi",

        # ── AI ek ──────────────────────────────────
        "ai.status_ready": "⬤ Hazır",
        "ai.status_thinking": "⬤ Düşünüyor...",
        "ai.status_waiting": "⟳ Yanıt bekleniyor...",
        "ai.status_received": "✓ Yanıt alındı",
        "ai.provider": "Sağlayıcı",
        "ai.provider_ollama": "Ollama (Yerel)",
        "ai.provider_openai": "OpenAI Uyumlu (Özel URL)",
        "ai.model": "Model",
        "ai.api_key": "API Key / URL",
        "ai.ollama_not_found": "✗ Ollama bulunamadı\n(ollama serve çalıştır)",
        "ai.prompt.scan_analysis": "Tarama Analizi",
        "ai.prompt.attack_plan": "Saldırı Planı",
        "ai.prompt.cve_analysis": "CVE Analizi",
        "ai.prompt.report_summary": "Rapor Özeti",
        "ai.prompt.remediation": "Düzeltme Önerileri",
        "ai.prompt.recon": "Recon Stratejisi",
        "ai.tip.select_api": "API sağlayıcı seç",
        "ai.tip.ollama_free": "(Ollama ücretsiz!)",
        "ai.tip.enter_model": "Model adını gir",
        "ai.tip.quick_prompts": "Hızlı sorgulardan",
        "ai.tip.select_one": "birini seç",
        "ai.tip.context": "Tarama bağlamı",
        "ai.tip.auto_added": "otomatik eklenir",
        "ai.tip.for_ollama": "Ollama için:",
        "ai.tip.for_openai": "OpenAI için:",
        "ai.tip.enter_key": "sk-... API key gir",
        "ai.tip.for_claude": "Claude için:",

        # ── DNS ek ────────────────────────────────
        "dns.count_records": "0 kayıt",
        "dns.count_subdomains": "0 alt alan",
        "dns.status_started": "Başlatılıyor...",
        "dns.status_completed": "Tamamlandı",
        "dns.domain_label": "Domain",

        # ── SSL ek ────────────────────────────────
        "ssl.status_connecting": "Bağlanıyor...",
        "ssl.status_completed": "Tamamlandı",
        "ssl.count_findings": "0 bulgu",
        "ssl.check.expiry": "Sertifika geçerlilik tarihi",
        "ssl.check.selfsigned": "Self-signed sertifika",
        "ssl.check.weak_tls": "TLS 1.0 / 1.1 desteği (zayıf)",
        "ssl.check.weak_ciphers": "RC4, DES, NULL cipher (zayıf)",
        "ssl.check.heartbleed": "Heartbleed (CVE-2014-0160)",
        "ssl.label.validity": "Geçerlilik",
        "ssl.label.remaining_days": "Kalan Gün",
        "ssl.label.protocol": "Protokol",

        # ── CVE ek ───────────────────────────────
        "cve.json_label": "Port Tarama JSON Dosyası (opsiyonel):",
        "cve.json_placeholder": "Boş bırakırsan otomatik bulur",
        "cve.nvd_check": "NVD API'yi de sorgula (internet gerektirir)",
        "cve.status_started": "Başlatılıyor...",
        "cve.status_completed": "Tamamlandı",

        # ── HostMap ek ───────────────────────────
        "hostmap.status_ready": "Hazır.",
        "hostmap.target_label": "Hedef CIDR/IP",
        "hostmap.empty_state": "⬡\n\nAğ haritası boş.\nBir CIDR tarayın veya JSON yükleyin.",
        "hostmap.label.ip": "IP",
        "hostmap.label.hostname": "Hostname",
        "hostmap.label.os": "OS",
        "hostmap.label.latency": "Gecikme",
        "hostmap.label.ports": "Portlar",
        "hostmap.label.total_host": "Toplam Host",
        "hostmap.label.unknown": "Bilinmiyor",

        # ── History ek ───────────────────────────
        "history.no_records": "Kayıt bulunamadı.",
        "history.filter_label": "Filtrele",
        "history.filter_all": "Tümü",

        # ── Findings ek ──────────────────────────
        "findings.search_placeholder": "başlık, host, açıklama...",
        "findings.severity_label": "Önem",
        "findings.status_label": "Durum",
        "findings.no_findings": "Bulgu bulunamadı.",
        "findings.severity_all": "Tümü",
        "findings.title_label": "Başlık",
        "findings.host_label": "Host",
        "findings.retest_pending": "Bekliyor",
        "findings.retest_verified": "Doğrulandı (Hâlâ Açık)",
        "findings.retest_fixed": "Giderildi (Kapatıldı)",
        "findings.retest_partial": "Kısmen Giderildi",
        "findings.retest_not_tested": "Yeniden Test Edilmedi",
        "findings.retest_result": "Retest Sonucu",
        "findings.notes": "Notlar",
        "findings.description_placeholder": "Açıklama...",
        "findings.stat_total": "Toplam",

        # ── HTTP ek ──────────────────────────────
        "http.time_dash": "Süre: —",
        "http.size_dash": "Boyut: —",
        "http.time_sending": "Süre: gönderiliyor...",
        "http.no_response": "(henüz cevap yok)",
        "http.no_request": "(henüz istek gönderilmedi)",
        "http.resp_headers": "Cevap Başlıkları",
        "http.raw_request": "Ham İstek",

        # ── Hash ek ──────────────────────────────
        "hash.type_label": "Hash Türü",
        "hash.type_auto": "Otomatik",
        "hash.wordlist_label": "Wordlist (her satır bir kelime):",
        "hash.load_file": "📂 Dosyadan Yükle",
        "hash.text_label": "Metin",

        # ── Nmap ek ──────────────────────────────
        "nmap.status_ready": "● Nmap hazır",
        "nmap.status_not_found": "● Nmap bulunamadı",
        "nmap.port_range_label": "Port Aralığı (opsiyonel)",
        "nmap.scan_type_label": "Tarama Tipi",
        "nmap.extra_args_label": "Ekstra Argümanlar",
        "nmap.count_openports": "0 açık port",
        "nmap.count_hosts": "0 host",
        "nmap.install_notice": "Nmap kurulu değil!\n\n1. https://nmap.org/download adresine git\n2. Windows için .exe indir\n3. Kurulumda 'Add to PATH' seç\n4. PenTool'u yeniden başlat",
        "nmap.status_started": "Başlatılıyor...",
        "nmap.status_cancelled": "İptal Edildi",
        "nmap.status_completed": "Tamamlandı",

        # ── Port Scanner ek ───────────────────────
        "port.host_ip_label": "Hedef (IP/Host)",
        "port.status_cancelled": "İptal Edildi",
        "port.preset.top20": "Top 20 Port",
        "port.preset.top100": "Top 100 Port",
        "port.preset.full": "Tam Tarama",
        "port.preset.web": "Web Portları",
        "port.preset.db": "DB Portları",

        # ── Web scanner ek ────────────────────────
        "web.url_label": "URL",
        "web.params_label": "Test Parametreleri",
        "web.params_placeholder": "id,q,search (virgülle)",
        "web.status_started": "Başlatılıyor...",
        "web.status_cancelled": "İptal Edildi",
        "web.status_completed": "Tamamlandı",

        # ── Reports ek ────────────────────────────
        "reports.info_pdf": "Tüm JSON taramalarını tek\nprofesyonel PDF'e aktar.",
        "reports.info_docx": "Tüm JSON taramalarını Word\ndosyasına (.docx) aktar.",
        "reports.info_compare": "İki port taramasını karşılaştır:\nyeni/kapanan portları göster.",
        "reports.info_html": "Taramaları web tarayıcısında\ngörüntülenebilir HTML'e aktar.",
        "reports.old_scan": "Eski tarama .json",
        "reports.new_scan": "Yeni tarama .json",
        "reports.search": "Ara",
        "reports.search_placeholder": "dosya adı, tür veya tarih...",
        "reports.status_pdf_creating": "PDF oluşturuluyor...",
        "reports.status_docx_creating": "DOCX oluşturuluyor...",
        "reports.status_created": "✓ Oluşturuldu!",

        # ── Sniffer ek ────────────────────────────
        "sniffer.ip_filter": "IP Filtresi (opsiyonel)",
        "sniffer.protocol": "Protokol (TCP/UDP/ICMP)",
        "sniffer.max_pkt": "Maks Paket",
        "sniffer.label_packet": "Paket",
        "sniffer.col_time": "Zaman",
        "sniffer.col_src": "Kaynak IP",
        "sniffer.col_dst": "Hedef IP",
        "sniffer.col_proto": "Proto",
        "sniffer.col_size": "Boyut",
        "sniffer.col_service": "Servis",

        # ── Network Discovery ek ──────────────────
        "network.cidr_label": "CIDR / IP",
        "network.count_hosts": "0 host",
        "network.preset.24": "Yerel Ağ /24",
        "network.preset.16": "Yerel Ağ /16",

        # ── OSINT ek ──────────────────────────────
        "osint.target_label": "Domain / IP",
        "osint.target_placeholder": "example.com  veya  8.8.8.8",
        "osint.mod.dns": "DNS Kayıtları",
        "osint.mod.email": "E-posta Toplama",
        "osint.label.email": "E-posta",
        "osint.label.ip": "IP Adresi",
        "osint.label.reverse_ip": "Reverse IP",

        # ── Social ek ─────────────────────────────
        "social.mode_phishing": "Phishing Şablonları",
        "social.mode_header": "Email Header Analizi",
        "social.template_label": "Şablon",
        "social.save_path": "Kayıt Yolu",
        "social.warning": "⚠ Bu şablonlar sadece\n   izinli ortamlarda kullanılmalıdır.",
        "social.raw_header": "Raw email header (Gmail: ⋮ → Orijinali göster → Kopyala):",
        "social.source_ip": "Kaynak IP",

        # ── Subdomain ek ──────────────────────────
        "subdomain.mode_label": "Mod",
        "subdomain.mode_auto": "Otomatik (crt.sh'den subdomain bul)",
        "subdomain.mode_manual": "Manuel (aşağıya tek tek yaz)",
        "subdomain.list_label": "Subdomain listesi (her satıra bir):",
        "subdomain.label_scanned": "Taranan",
        "subdomain.label_cname": "CNAME Var",
        "subdomain.label_vuln": "Zafiyet!",

        # ── Vuln Scanner ek ───────────────────────
        "vuln.check.telnet": "Telnet (23) açık mı?",
        "vuln.check.ftp": "FTP Anonim giriş",
        "vuln.check.smb": "SMB (445) erişimi",
        "vuln.check.rdp": "RDP (3389) maruziyeti",
        "vuln.check.ssl": "SSL/TLS zayıf protokol",
        "vuln.check.cert": "SSL sertifikası süresi",
        "vuln.check.headers": "HTTP güvenlik başlıkları",
        "vuln.check.info_leak": "Sunucu bilgisi sızıntısı",
        "vuln.checks_info": "8 aşamalı zafiyet\nkontrol paketi",

        # ── AdvWeb ek ─────────────────────────────
        "advweb.url_label": "URL",
        "advweb.domain_label": "Domain (Takeover için)",
        "advweb.check.subdomain": "Sahipsiz alt alan adları",
        "advweb.check.traversal": "../../../etc/passwd gibi path'ler",
        "advweb.check.cors": "evil.com origin ile test",
        "advweb.count": "0 / 4 kontrol",
        "advweb.count_findings": "0 bulgu",

        # ── CVSS ek ───────────────────────────────
        "cvss.score_label": "CVSS Skoru",
        "cvss.vector_label": "Vektör Stringi",

        # ── Threat ek ─────────────────────────────
        "threat.project_name": "Proje Adı",
        "threat.project_placeholder": "Web Uygulaması Pentest",
        "threat.target_system": "Hedef Sistem",
        "threat.scope": "Kapsam",
        "threat.tab_assets": "1. Varlık Analizi",
        "threat.tab_process": "2. İş Süreci Analizi",
        "threat.tab_agents": "3. Tehdit Ajanları",
        "threat.tab_capability": "4. Tehdit Yeteneği",
        "threat.tab_matrix": "Risk Matrisi",
        "threat.asset_name": "Varlık Adı",
        "threat.asset_type": "Varlık Tipi",
        "threat.value": "İş Değeri",
        "threat.description": "Açıklama",
        "threat.info.assets": "  ◈ PTES: İş varlıkları saldırı yüzeyini tanımlar",
        "threat.info.processes": "  ◈ PTES: Süreçler veri akışı zafiyetlerini ortaya çıkarır",
        "threat.info.agents": "  ◈ PTES: Saldırgan profillemesi saldırı vektörlerini yönlendirir",
        "threat.info.risk": "  ◈ PTES: Olasılık × Etki = Risk Seviyesi",
        "threat.source": "Tehdit Kaynağı",
        "threat.motivation": "Motivasyon",
        "threat.skill_level": "Yetenek Seviyesi",
        "threat.process_name": "Süreç Adı",
        "threat.criticality": "Kritiklik",
        "threat.data_type": "Veri Tipi",
        "threat.data_flow": "Veri Akışı",
        "threat.attack_cat": "Saldırı Kategorisi",
        "threat.scenario_name": "Senaryo Adı",
        "threat.probability": "Olasılık (1-3)",
        "threat.impact": "Etki (1-3)",
        "threat.scenario_desc": "Senaryo Açıklaması",
        "threat.agent.insider": "İç Tehdit (Çalışan)",
        "threat.agent.external_opp": "Dış Saldırgan (Fırsatçı)",
        "threat.agent.external_apt": "Dış Saldırgan (Hedefli APT)",
        "threat.agent.supply_chain": "Tedarik Zinciri",
        "threat.agent.social_eng": "Sosyal Mühendislik",
        "threat.agent.state": "Devlet Destekli",
        "threat.agent.script_kid": "Script Kiddie",
        "threat.agent.partner": "İş Ortağı / Üçüncü Taraf",
        "threat.attack.auth_bypass": "Kimlik Doğrulama Bypass",
        "threat.attack.priv_esc": "Yetki Yükseltme",
        "threat.attack.sqli": "SQL/NoSQL Enjeksiyonu",
        "threat.attack.dos": "Servis Dışı Bırakma (DoS)",
        "threat.attack.info_leak": "Bilgi Sızdırma",
        "threat.attack.mitm": "Ağ Dinleme (MITM)",
        "threat.attack.physical": "Fiziksel Erişim",
        "threat.attack.supply_chain": "Tedarik Zinciri Saldırısı",
        "threat.attack.ransomware": "Veri Şifrelemesi (Ransomware)",
        "threat.attack.api_abuse": "API Kötüye Kullanımı",
        "threat.example.user_login": "Kullanıcı Girişi",
        "threat.data.pii": "PII (Kişisel Veri)",
        "threat.data.financial": "Finansal",
        "threat.data.health": "Sağlık",
        "threat.data.commercial": "Ticari Sır",
        "threat.data.public": "Genel",
        "threat.data.credentials": "Kimlik Bilgisi",
        "threat.motive.financial": "Finansal Kazanç",
        "threat.motive.espionage": "Casusluk",
        "threat.motive.sabotage": "Sabotaj",
        "threat.motive.reputation": "İtibar Zararı",
        "threat.motive.data_theft": "Veri Hırsızlığı",
        "threat.motive.activism": "Aktivizm",
        "threat.motive.curiosity": "Merak / Test",
        "threat.skill.low": "Düşük (Script Kiddie)",
        "threat.skill.expert": "Uzman (APT)",

        # ── Fuzzer ek ─────────────────────────────
        "fuzzer.target_url": "Hedef URL",
        "fuzzer.method": "Method",
        "fuzzer.payload_set": "Payload Seti",
        "fuzzer.payload_custom": "Özel",
        "fuzzer.delay": "Gecikme (ms)",
        "fuzzer.body_placeholder": "POST Body (FUZZ yer tutucusu kullanın):",
        "fuzzer.custom_placeholder": "Özel Payload Listesi (her satıra bir payload):",
        "fuzzer.info": "◈ PayloadsAllTheThings & FuzzDB kategorileri entegre...",
        "fuzzer.stat_total": "Toplam",
        "fuzzer.stat_hits": "Potansiyel Hit",
        "fuzzer.stat_reflect": "Yansıma",
        "fuzzer.stat_error": "Hata Kodu",
        "fuzzer.filter_all": "Tümü",
        "fuzzer.filter_reflect": "Yansıma",
        "fuzzer.filter_error": "Hata",

        # ── Nuclei ────────────────────────────────
        "nuclei.subtitle_full": "YAML template tabanlı zafiyet taraması (Nuclei uyumlu)",
        "nuclei.settings_title": "Tarama Ayarları",
        "nuclei.target_url": "Hedef URL",
        "nuclei.severity_filter": "Önem Filtresi",
        "nuclei.scan_btn": "▶  Tara",
        "nuclei.templates_info": "Yüklü Template'ler",
        "nuclei.templates_loading": "Template'ler yükleniyor...",
        "nuclei.reload_templates": "↻ Template'leri Yenile",
        "nuclei.templates_loaded": "template yüklendi",
        "nuclei.by_severity": "Önem dağılımı",
        "nuclei.top_tags": "Popüler tag'ler",
        "nuclei.load_error": "Yükleme hatası",
        "nuclei.results_title": "Tarama Sonuçları",
        "nuclei.count_findings": "0 bulgu",
        "nuclei.already_running": "Zaten çalışan bir tarama var.",
        "nuclei.enter_target": "Hedef URL girin.",
        "nuclei.select_severity": "En az bir önem seviyesi seçin.",
        "nuclei.starting": "Nuclei taraması başladı",
        "nuclei.templates_total": "Toplam template",
        "nuclei.scan_completed": "Tarama tamamlandı",
        "nuclei.templates_run": "Çalıştırılan",
        "nuclei.total_findings": "Toplam bulgu",
        "nuclei.no_findings": "Herhangi bir bulgu tespit edilmedi.",
        "nuclei.stopping": "Tarama durduruluyor...",
        "nuclei.no_result": "Kaydedilecek sonuç yok.",
        "nuclei.saved": "Kaydedildi",
        "nuclei.download_community": "⬇  Community İndir",
        "nuclei.download_confirm_title": "Community Template'lerini İndir",
        "nuclei.download_confirm": "ProjectDiscovery nuclei-templates repository'sinden ~10.000 template indirilecek.\n\nBoyut: ~50 MB\nSüre: 1-3 dakika (internete bağlı)\n\nDevam etmek istiyor musunuz?",
        "nuclei.download_confirm_existing": "Zaten {n} community template mevcut.\n\nİndirmek eskisini SİLECEK ve yeniden indirecek.\n\nDevam etmek istiyor musunuz?",
        "nuclei.download_starting": "Community template indirme başladı",
        "nuclei.download_connecting": "GitHub'a bağlanılıyor...",
        "nuclei.downloading": "İndiriliyor:",
        "nuclei.extracting": "Açılıyor:",
        "nuclei.download_completed": "İndirme tamamlandı",
        "nuclei.downloaded_size": "İndirilen boyut",
        "nuclei.templates_saved": "Kaydedilen template",
        "nuclei.skipped": "Atlanan dosya",
        "nuclei.errors": "Hata sayısı",
    },

    # ═══════════════════════════════════════════════════════════════════
    # English
    # ═══════════════════════════════════════════════════════════════════
    "en": {
        # App title
        "app.title": "PenTool v{version} — Penetration Testing Tool",
        "app.subtitle": "Penetration Testing Suite",

        # Nav groups
        "nav.group.recon": "RECONNAISSANCE",
        "nav.group.network": "NETWORK",
        "nav.group.web": "WEB",
        "nav.group.exploit": "EXPLOITATION",
        "nav.group.tools": "TOOLS",

        # Tab names
        "nav.dashboard": "Dashboard",
        "nav.history": "Scan History",
        "nav.reports": "Reports",
        "nav.osint": "OSINT",
        "nav.threat": "Threat Modeling",
        "nav.ai": "AI Assistant",
        "nav.port": "Port Scan",
        "nav.nmap": "Nmap Scanner",
        "nav.network": "Network Discovery",
        "nav.sniffer": "Packet Sniffer",
        "nav.hostmap": "Host Map",
        "nav.web": "Web Scan",
        "nav.advweb": "Advanced Web",
        "nav.dns": "DNS Lookup",
        "nav.ssl": "SSL/TLS Analysis",
        "nav.http": "HTTP Viewer",
        "nav.subdomain": "Subdomain Takeover",
        "nav.brute": "Brute Force",
        "nav.cve": "CVE Matching",
        "nav.vuln": "Vulnerability Scan",
        "nav.exploit": "Exploit Suggestions",
        "nav.fuzzer": "Payload Fuzzer",
        "nav.hash": "Hash Cracker",
        "nav.social": "Social Eng.",
        "nav.cvss": "CVSS Calculator",
        "nav.findings": "Findings DB",
        "nav.nuclei": "Nuclei Scanner",

        # Language and theme
        "settings.language": "Language",
        "settings.language_tr": "Türkçe",
        "settings.language_en": "English",
        "settings.theme": "Theme",
        "settings.dark_mode": "Dark Mode",
        "settings.light_mode": "Light Mode",
        "settings.theme_notice": "Light theme is not yet supported.\nIt will be added in future versions.",

        # Common buttons
        "btn.scan": "Scan",
        "btn.stop": "Stop",
        "btn.clear": "Clear",
        "btn.load": "Load",
        "btn.export": "Export",
        "btn.import": "Import",
        "btn.refresh": "Refresh",
        "btn.cancel": "Cancel",
        "btn.close": "Close",
        "btn.ok": "OK",
        "btn.apply": "Apply",
        "btn.settings": "Settings",
        "btn.copy": "Copy",
        "btn.paste": "Paste",
        "btn.delete": "Delete",
        "btn.search": "Search",
        "btn.start": "Start",

        # Common labels
        "label.target": "Target",
        "label.host": "Host",
        "label.port": "Port",
        "label.ports": "Ports",
        "label.domain": "Domain",
        "label.url": "URL",
        "label.status": "Status",
        "label.results": "Results",
        "label.log": "Log",
        "label.threads": "Threads",
        "label.timeout": "Timeout",
        "label.protocol": "Protocol",
        "label.method": "Method",
        "label.username": "Username",
        "label.password": "Password",
        "label.hash": "Hash",
        "label.hash_type": "Hash Type",
        "label.wordlist": "Wordlist",
        "label.output": "Output",
        "label.filter": "Filter",
        "label.progress": "Progress",
        "label.severity": "Severity",
        "label.description": "Description",
        "label.date": "Date",
        "label.name": "Name",
        "label.type": "Type",
        "label.value": "Value",
        "label.language": "Language",

        # Status
        "status.ready": "Ready",
        "status.running": "Running...",
        "status.scanning": "Scanning...",
        "status.completed": "Completed",
        "status.failed": "Failed",
        "status.stopped": "Stopped",
        "status.no_data": "No data",
        "status.loading": "Loading...",

        # Breadcrumb
        "breadcrumb.home": "PenTool",

        # Footer
        "footer.crafted_by": "crafted by",

        # Dialog titles
        "dialog.error": "Error",
        "dialog.warning": "Warning",
        "dialog.info": "Info",
        "dialog.confirm": "Confirm",
        "dialog.success": "Success",

        # Severity
        "severity.critical": "Critical",
        "severity.high": "High",
        "severity.medium": "Medium",
        "severity.low": "Low",
        "severity.info": "Info",

        # ── Dashboard ─────────────────────────────────────
        "dashboard.subtitle": "Scan statistics and overview",
        "dashboard.refresh": "↻  Refresh",
        "dashboard.card.total_scans": "Total Scans",
        "dashboard.card.open_ports": "Open Ports",
        "dashboard.card.vulns": "Vulnerabilities",
        "dashboard.card.hosts": "Active Hosts",
        "dashboard.activity.title": "Last 7 Days — Scan Activity",
        "dashboard.activity.hint": "(today on the right)",
        "dashboard.vuln_dist": "Vulnerability Distribution",
        "dashboard.recent_scans": "Recent Scans",
        "dashboard.no_data": "No data",
        "dashboard.no_vulns": "No vulnerability scans yet",
        "dashboard.no_scans": "No scans yet",
        "dashboard.col.type": "Type",
        "dashboard.col.target": "Target",
        "dashboard.col.date": "Date",
        "dashboard.col.result": "Result",
        "dashboard.type.port": "Port Scan",
        "dashboard.type.vuln": "Vulnerability",
        "dashboard.type.network": "Network Discovery",
        "dashboard.type.web": "Web Scan",
        "dashboard.type.dns": "DNS",
        "dashboard.type.brute": "Brute Force",
        "dashboard.type.nmap": "Nmap",
        "dashboard.type.ssl": "SSL/TLS",
        "dashboard.type.advweb": "Advanced Web",
        "dashboard.type.hash": "Hash Cracker",
        "dashboard.type.exploit": "Exploit",
        "dashboard.type.cve": "CVE Scan",
        "dashboard.type.sniffer": "Packet Sniffer",
        "dashboard.result.open": "{n} open",
        "dashboard.result.findings": "{n} findings",
        "dashboard.result.host": "{n} host",
        "dashboard.result.record": "{n} records",
        "dashboard.result.creds": "{n} creds",
        "dashboard.result.not_found": "Not found",
        "dashboard.result.open_ports": "{n} open ports",
        "dashboard.result.suggestions": "{n} suggestions",
        "dashboard.result.matches": "{n} matches",
        "dashboard.result.packets": "{n} packets",
        "dashboard.filter.all_net": "All network",

        # ── Common header ─────────────────────────────────
        "hdr.stats": "Statistics",
        "hdr.settings": "Settings",
        "hdr.results_placeholder": "Results will be displayed here...",
        "hdr.log_placeholder": "Log will be displayed here...",

        # ── Port Scanner ──────────────────────────────────
        "port.subtitle": "TCP/UDP port discovery",
        "port.ports": "Ports",
        "port.ports_placeholder": "e.g. 1-1000, 22, 80, 443",
        "port.mode": "Mode",
        "port.mode_tcp": "TCP",
        "port.mode_udp": "UDP",
        "port.threads": "Threads",
        "port.timeout": "Timeout (s)",
        "port.start": "Start Scan",
        "port.stop": "Stop",
        "port.log_title": "Scan Log",
        "port.results_title": "Open Ports",
        "port.col.port": "Port",
        "port.col.service": "Service",
        "port.col.state": "State",
        "port.state.open": "Open",
        "port.state.closed": "Closed",
        "port.state.filtered": "Filtered",

        # ── DNS Lookup ────────────────────────────────────
        "dns.subtitle": "Domain name DNS record lookup",
        "dns.domain": "Domain",
        "dns.record_type": "Record Type",
        "dns.lookup": "Lookup",
        "dns.col.type": "Type",
        "dns.col.value": "Value",
        "dns.col.ttl": "TTL",

        # ── SSL/TLS ───────────────────────────────────────
        "ssl.subtitle": "SSL/TLS certificate and cipher analysis",
        "ssl.host": "Host",
        "ssl.port": "Port",
        "ssl.analyze": "Analyze",
        "ssl.cert_info": "Certificate Info",
        "ssl.issues": "Issues",
        "ssl.ciphers": "Cipher Suites",

        # ── Web Scanner ───────────────────────────────────
        "web.subtitle": "Web vulnerability scanning",
        "web.url": "URL",
        "web.depth": "Depth",
        "web.threads": "Threads",
        "web.start": "Start Scan",
        "web.findings": "Findings",

        # ── Nmap ──────────────────────────────────────────
        "nmap.subtitle": "Advanced port and service scanning",
        "nmap.target": "Target",
        "nmap.scan_type": "Scan Type",
        "nmap.args": "Arguments",
        "nmap.run": "Run Nmap",

        # ── Hash Cracker ──────────────────────────────────
        "hash.subtitle": "Hash cracking (dictionary attack)",
        "hash.value": "Hash Value",
        "hash.type": "Hash Type",
        "hash.wordlist": "Wordlist",
        "hash.browse": "Browse",
        "hash.crack": "Crack",
        "hash.result": "Result",

        # ── Brute Force ───────────────────────────────────
        "brute.subtitle": "Authentication testing",
        "brute.service": "Service",
        "brute.user_list": "User List",
        "brute.pass_list": "Password List",
        "brute.credentials": "Credentials",

        # ── CVE ───────────────────────────────────────────
        "cve.subtitle": "CVE matching and scanning",
        "cve.service": "Service",
        "cve.version": "Version",
        "cve.search": "Search",
        "cve.matches": "Matches",

        # ── Reports ───────────────────────────────────────
        "reports.subtitle": "PDF and DOCX report generation",
        "reports.no_scans": "No scans found for reporting",
        "reports.generate_pdf": "Generate PDF",
        "reports.generate_docx": "Generate DOCX",
        "reports.open_folder": "Open Folder",

        # ── History ───────────────────────────────────────
        "history.subtitle": "All scan history",
        "history.no_history": "No scans in history",
        "history.col.type": "Type",
        "history.col.target": "Target",
        "history.col.date": "Date",
        "history.col.actions": "Actions",
        "history.view": "View",
        "history.delete": "Delete",

        # ── OSINT ─────────────────────────────────────────
        "osint.subtitle": "Open source intelligence",
        "osint.query": "Query",
        "osint.search": "Search",

        # ── AI Assistant ──────────────────────────────────
        "ai.subtitle": "AI-powered security assistant",
        "ai.ask": "Ask",
        "ai.placeholder": "Type your question here...",

        # ── Findings DB ───────────────────────────────────
        "findings.subtitle": "Findings database",
        "findings.col.id": "ID",
        "findings.col.severity": "Severity",
        "findings.col.title": "Title",
        "findings.col.target": "Target",
        "findings.col.date": "Date",

        # ── Sniffer ───────────────────────────────────────
        "sniffer.subtitle": "Network packet sniffer",
        "sniffer.interface": "Interface",
        "sniffer.filter": "Filter",
        "sniffer.start": "Start Sniffing",
        "sniffer.packets": "Packets",

        # ── Network Discovery ─────────────────────────────
        "network.subtitle": "Network discovery (CIDR)",
        "network.cidr": "CIDR",
        "network.discover": "Start Discovery",
        "network.hosts": "Active Hosts",

        # ── CVSS ──────────────────────────────────────────
        "cvss.subtitle": "CVSS 3.1 score calculator",
        "cvss.score": "Score",
        "cvss.vector": "Vector",
        "cvss.calculate": "Calculate",

        # ── Social Eng ────────────────────────────────────
        "social.subtitle": "Social engineering tools",
        "social.template": "Template",
        "social.target_email": "Target Email",
        "social.generate": "Generate",

        # ── Threat Modeling ───────────────────────────────
        "threat.subtitle": "Threat modeling",
        "threat.system": "System",
        "threat.assess": "Assess",

        # ── HTTP Viewer ───────────────────────────────────
        "http.subtitle": "HTTP request/response viewer",
        "http.url": "URL",
        "http.method": "Method",
        "http.headers": "Headers",
        "http.body": "Body",
        "http.send": "Send",
        "http.request": "Request",
        "http.response": "Response",

        # ── Host Map ──────────────────────────────────────
        "hostmap.subtitle": "Host map and visualization",

        # ── Subdomain ─────────────────────────────────────
        "subdomain.subtitle": "Subdomain takeover check",
        "subdomain.domain": "Domain",
        "subdomain.check": "Check",

        # ── Vuln Scanner ──────────────────────────────────
        "vuln.subtitle": "Automated vulnerability scanning",
        "vuln.host": "Host",
        "vuln.scan": "Start Scan",

        # ── Advanced Web ──────────────────────────────────
        "advweb.subtitle": "Advanced web vulnerability tests",

        # ── Exploit ───────────────────────────────────────
        "exploit.subtitle": "Exploit suggestion engine",
        "exploit.service": "Service",
        "exploit.version": "Version",
        "exploit.suggest": "Get Suggestions",
        "exploit.suggestions": "Suggestions",

        # ── Payload Fuzzer ────────────────────────────────
        "fuzzer.subtitle": "Payload fuzzing",
        "fuzzer.url": "URL",
        "fuzzer.param": "Parameter",
        "fuzzer.payloads": "Payload List",
        "fuzzer.fuzz": "Start Fuzz",
        "fuzzer.subtitle_full": "HTTP parameter payload injection testing",
        "fuzzer.settings": "Fuzzer Settings",
        "fuzzer.output_title": "Fuzzer Output",
        "fuzzer.summary_title": "Result Summary",
        "fuzzer.show": "Show",
        "fuzzer.save_results": "💾 Save Results",

        # ── Common ──────────────────────────────────
        "common.target": "Target",
        "common.progress": "Progress",
        "common.waiting": "— Waiting —",
        "common.findings": "Findings",
        "common.output": "Output",
        "common.result": "Result",
        "common.detail": "Detail",
        "common.summary": "Summary",
        "common.history": "History",
        "common.status": "Status",

        # ── Common icon buttons ─────────────────────
        "btn.scan_arrow": "▶  Scan",
        "btn.stop_arrow": "⬛  Stop",
        "btn.start_arrow": "▶  Start",
        "btn.stop_square": "■ Stop",
        "btn.save_json": "💾 Save JSON",
        "btn.save": "💾  Save",
        "btn.save_icon": "💾 Save",
        "btn.clear_icon": "🗑 Clear",
        "btn.delete_icon": "🗑 Delete",
        "btn.refresh_arrow": "↻  Refresh",
        "btn.refresh_icon": "🔄 Refresh",
        "btn.copy_icon": "📋 Copy",
        "btn.reset_arrow": "↺ Reset",

        # ── Port Scanner add ─────────────────────────
        "port.subtitle_full": "TCP connection scan and service detection",
        "port.settings_title": "Target and Settings",
        "port.host": "Target (IP/Host)",
        "port.host_placeholder": "192.168.1.1 or example.com",
        "port.range": "Port Range",
        "port.range_placeholder": "1-1024, 8080, 8443",
        "port.banner": "Banner Grabbing",
        "port.presets": "Quick Presets",
        "port.output": "Scan Output",
        "port.btn_cve": "🛡 Scan CVE",
        "port.btn_exploit": "⚡ Suggest Exploit",

        # ── DNS add ──────────────────────────────────
        "dns.subtitle_full": "DNS records, subdomains and Whois",
        "dns.target_title": "Target Domain",
        "dns.record_types_title": "Queried Record Types",
        "dns.records_title": "DNS Records and Findings",
        "dns.subdomain_scan": "Subdomain Scan",
        "dns.zone_transfer": "Zone Transfer Test",
        "dns.whois": "Whois Info",
        "dns.lookup_btn": "▶  Lookup",

        # ── SSL add ──────────────────────────────────
        "ssl.subtitle_full": "Certificate, protocol and cipher analysis",
        "ssl.analyze_btn": "▶  Analyze",
        "ssl.checks_title": "What is Checked?",

        # ── Web add ──────────────────────────────────
        "web.subtitle_full": "Directory, XSS, SQLi and security header checks",
        "web.target_title": "Target URL",
        "web.dir_scan": "Directory Scan",
        "web.dirs_scanned": "Scanned Directories",

        # ── Nmap add ─────────────────────────────────
        "nmap.subtitle_full": "Deep OS and service detection",
        "nmap.settings_title": "Target and Scan Settings",
        "nmap.run_btn": "▶  Run Nmap",
        "nmap.install_title": "Installation",
        "nmap.output_title": "Nmap Output",

        # ── Hash add ─────────────────────────────────
        "hash.crack_title": "Crack Hash",
        "hash.crack_btn": "▶  Crack",
        "hash.generate_title": "Generate Hash",
        "hash.generate_btn": "⬡  Generate",

        # ── Brute add ────────────────────────────────
        "brute.target_title": "Target and Protocol",
        "brute.stop_first": "Stop on first success",
        "brute.wordlist_title": "Wordlist Settings",

        # ── CVE add ──────────────────────────────────
        "cve.subtitle_full": "Match open ports with CVE database",
        "cve.scan_btn": "▶  Scan CVE",
        "cve.local_db": "Local CVE Database",
        "cve.matches_title": "CVE Matches",

        # ── Reports add ──────────────────────────────
        "reports.subtitle_full": "Manage and export saved scan reports",
        "reports.actions": "Actions",
        "reports.open_folder_btn": "📂  Open Folder",
        "reports.clear_all": "🗑  Clear All",
        "reports.pdf_title": "Generate PDF Report",
        "reports.pdf_btn": "📄  Generate PDF",
        "reports.docx_title": "Generate DOCX Report",
        "reports.docx_btn": "📝  Generate DOCX",
        "reports.compare_title": "Compare Scans",
        "reports.compare_btn": "⬡  Compare",
        "reports.html_title": "HTML Report",
        "reports.html_btn": "🌐  Generate HTML",
        "reports.files_title": "Report Files",

        # ── History add ──────────────────────────────
        "history.subtitle_full": "Review and compare previous scans",
        "history.scans_title": "Scans",
        "history.open_file": "📂 Open File",
        "history.delete_scan": "🗑 Delete This Scan",

        # ── OSINT add ────────────────────────────────
        "osint.subtitle_full": "Open source intelligence gathering",
        "osint.collect_btn": "▶ Collect",
        "osint.output_title": "OSINT Output",
        "osint.sources": "Sources",

        # ── AI add ───────────────────────────────────
        "ai.title_full": "AI Pentest Assistant",
        "ai.subtitle_full": "Smart analysis with GPT-4 / Claude / Ollama",
        "ai.api_settings": "API Settings",
        "ai.include_context": "Include report context",
        "ai.quick_queries": "Quick Queries",
        "ai.chat": "Chat",
        "ai.send_btn": "▶ Send",
        "ai.reset_btn": "🔄 Reset",
        "ai.load_context": "📋 Load Context",
        "ai.usage": "Usage",
        "ai.ollama_status": "Ollama Status",
        "ai.check_btn": "🔍 Check",

        # ── Findings add ─────────────────────────────
        "findings.subtitle_full": "Manage and track all scan findings",
        "findings.filter_title": "Filter",
        "findings.retest_title": "Retest Tracking",
        "findings.retest_save": "✔ Save Retest",
        "findings.add_title": "Add New Finding",
        "findings.add_btn": "➕ Add Finding",

        # ── Sniffer add ──────────────────────────────
        "sniffer.subtitle_full": "Capture network traffic in real time",
        "sniffer.admin_warn": "⚠ Administrator privileges required",
        "sniffer.filter_title": "Filter Settings",
        "sniffer.live_stats": "Live Statistics",
        "sniffer.packets_title": "Packets",

        # ── Network add ──────────────────────────────
        "network.subtitle_full": "Discover active hosts on the network via ping",
        "network.target_title": "Target Network",
        "network.tcp_ping": "TCP Ping Fallback",
        "network.os_guess": "OS Guess",
        "network.discover_btn": "▶  Discover",
        "network.quick_targets": "Quick Targets",
        "network.output_title": "Discovery Output",

        # ── CVSS add ─────────────────────────────────
        "cvss.title_full": "CVSS v3.1 Calculator",
        "cvss.exploit_metrics": "Exploitability Metrics",
        "cvss.impact_metrics": "Impact Metrics",
        "cvss.metric_desc": "Metric Descriptions",
        "cvss.reset_btn": "↺  Reset",

        # ── Social add ───────────────────────────────
        "social.title_full": "Social Engineering",
        "social.subtitle_full": "Phishing templates · Email header analysis",
        "social.template_title": "Select Template & Save",
        "social.preview_btn": "👁  Preview",
        "social.template_info": "Template Info",
        "social.html_preview": "HTML Preview",
        "social.paste_header": "Paste Email Header",
        "social.analyze_btn": "▶  Analyze",
        "social.analysis_result": "Analysis Result",

        # ── Threat add ───────────────────────────────
        "threat.subtitle_full": "PTES 1.1 — Threat Modeling Framework",
        "threat.project_info": "Project Info",
        "threat.add_asset": "Add New Asset",
        "threat.add_asset_btn": "＋ Add Asset",
        "threat.assets": "Business Assets",
        "threat.add_process": "New Business Process",
        "threat.add_process_btn": "＋ Add Process",
        "threat.processes": "Business Processes",
        "threat.agent_title": "Select Threat Agent",
        "threat.add_agent_btn": "＋ Add Threat Agent",
        "threat.agents": "Threat Agents",
        "threat.add_scenario": "Add Threat Scenario",
        "threat.add_threat_btn": "＋ Add Threat",
        "threat.scenarios": "Threat Scenarios",
        "threat.risk_summary": "Risk Summary",

        # ── HTTP add ─────────────────────────────────
        "http.title_full": "HTTP Request / Response",
        "http.subtitle_full": "Manually send HTTP requests and inspect responses",
        "http.send_btn": "▶ Send",
        "http.clear_btn": "✕ Clear",
        "http.req_headers": "Request Headers",
        "http.req_body": "Request Body (for POST/PUT)",
        "http.resp_info": "Response Info",

        # ── HostMap add ──────────────────────────────
        "hostmap.subtitle_full": "Visually map devices on the network",
        "hostmap.scan_btn": "⟳ Scan",
        "hostmap.load_json": "📂 Load JSON",
        "hostmap.node_detail": "Node Detail",
        "hostmap.stats": "Statistics",

        # ── Subdomain add ────────────────────────────
        "subdomain.subtitle_full": "DNS CNAME vulnerability and orphaned service detection",
        "subdomain.scan_results": "Scan Results",
        "subdomain.how_works": "How It Works?",

        # ── Vuln add ─────────────────────────────────
        "vuln.subtitle_full": "Scan for known security issues in services",
        "vuln.scan_btn": "▶  Scan Vulns",
        "vuln.checks_title": "Performed Checks",

        # ── AdvWeb add ───────────────────────────────
        "advweb.what_checked": "What is Checked?",

        # ── Exploit add ──────────────────────────────
        "exploit.title_full": "Exploit Suggestion System",
        "exploit.subtitle_full": "CVE → Metasploit module matching",
        "exploit.load_from_port": "Load from Port Scan",
        "exploit.load_btn": "⬡  Load JSON & Suggest",
        "exploit.manual_ports": "Enter Manual Ports",
        "exploit.suggest_btn": "▶  Suggest",
        "exploit.db_title": "Exploit Database",
        "exploit.suggestions_title": "Exploit Suggestions",
        "exploit.info": "Automatically reads port scan JSON\nfrom the reports folder.",
        "exploit.ports_label": "Ports (comma-separated)",

        # ── Bruteforce add ──────────────────────────
        "brute.users_label": "Usernames (one per line):",
        "brute.pass_label": "Passwords (one per line):",
        "brute.status_cancelled": "Cancelled",

        # ── AI add ──────────────────────────────────
        "ai.status_ready": "⬤ Ready",
        "ai.status_thinking": "⬤ Thinking...",
        "ai.status_waiting": "⟳ Waiting for response...",
        "ai.status_received": "✓ Response received",
        "ai.provider": "Provider",
        "ai.provider_ollama": "Ollama (Local)",
        "ai.provider_openai": "OpenAI Compatible (Custom URL)",
        "ai.model": "Model",
        "ai.api_key": "API Key / URL",
        "ai.ollama_not_found": "✗ Ollama not found\n(run: ollama serve)",
        "ai.prompt.scan_analysis": "Scan Analysis",
        "ai.prompt.attack_plan": "Attack Plan",
        "ai.prompt.cve_analysis": "CVE Analysis",
        "ai.prompt.report_summary": "Report Summary",
        "ai.prompt.remediation": "Remediation Suggestions",
        "ai.prompt.recon": "Recon Strategy",
        "ai.tip.select_api": "Select API provider",
        "ai.tip.ollama_free": "(Ollama is free!)",
        "ai.tip.enter_model": "Enter model name",
        "ai.tip.quick_prompts": "Choose one of the",
        "ai.tip.select_one": "quick prompts",
        "ai.tip.context": "Scan context is",
        "ai.tip.auto_added": "auto-added",
        "ai.tip.for_ollama": "For Ollama:",
        "ai.tip.for_openai": "For OpenAI:",
        "ai.tip.enter_key": "sk-... API key",
        "ai.tip.for_claude": "For Claude:",

        # ── DNS add ────────────────────────────────
        "dns.count_records": "0 records",
        "dns.count_subdomains": "0 subdomains",
        "dns.status_started": "Starting...",
        "dns.status_completed": "Completed",
        "dns.domain_label": "Domain",

        # ── SSL add ────────────────────────────────
        "ssl.status_connecting": "Connecting...",
        "ssl.status_completed": "Completed",
        "ssl.count_findings": "0 findings",
        "ssl.check.expiry": "Certificate expiration date",
        "ssl.check.selfsigned": "Self-signed certificate",
        "ssl.check.weak_tls": "TLS 1.0 / 1.1 support (weak)",
        "ssl.check.weak_ciphers": "RC4, DES, NULL cipher (weak)",
        "ssl.check.heartbleed": "Heartbleed (CVE-2014-0160)",
        "ssl.label.validity": "Validity",
        "ssl.label.remaining_days": "Days Left",
        "ssl.label.protocol": "Protocol",

        # ── CVE add ───────────────────────────────
        "cve.json_label": "Port Scan JSON File (optional):",
        "cve.json_placeholder": "Leave empty for auto-detect",
        "cve.nvd_check": "Also query NVD API (requires internet)",
        "cve.status_started": "Starting...",
        "cve.status_completed": "Completed",

        # ── HostMap add ───────────────────────────
        "hostmap.status_ready": "Ready.",
        "hostmap.target_label": "Target CIDR/IP",
        "hostmap.empty_state": "⬡\n\nNetwork map is empty.\nScan a CIDR or load a JSON file.",
        "hostmap.label.ip": "IP",
        "hostmap.label.hostname": "Hostname",
        "hostmap.label.os": "OS",
        "hostmap.label.latency": "Latency",
        "hostmap.label.ports": "Ports",
        "hostmap.label.total_host": "Total Hosts",
        "hostmap.label.unknown": "Unknown",

        # ── History add ────────────────────────────
        "history.no_records": "No records found.",
        "history.filter_label": "Filter",
        "history.filter_all": "All",

        # ── Findings add ───────────────────────────
        "findings.search_placeholder": "title, host, description...",
        "findings.severity_label": "Severity",
        "findings.status_label": "Status",
        "findings.no_findings": "No findings.",
        "findings.severity_all": "All",
        "findings.title_label": "Title",
        "findings.host_label": "Host",
        "findings.retest_pending": "Pending",
        "findings.retest_verified": "Verified (Still Open)",
        "findings.retest_fixed": "Fixed (Closed)",
        "findings.retest_partial": "Partially Fixed",
        "findings.retest_not_tested": "Not Retested",
        "findings.retest_result": "Retest Result",
        "findings.notes": "Notes",
        "findings.description_placeholder": "Description...",
        "findings.stat_total": "Total",

        # ── HTTP add ───────────────────────────────
        "http.time_dash": "Time: —",
        "http.size_dash": "Size: —",
        "http.time_sending": "Time: sending...",
        "http.no_response": "(no response yet)",
        "http.no_request": "(no request sent yet)",
        "http.resp_headers": "Response Headers",
        "http.raw_request": "Raw Request",

        # ── Hash add ───────────────────────────────
        "hash.type_label": "Hash Type",
        "hash.type_auto": "Auto",
        "hash.wordlist_label": "Wordlist (one word per line):",
        "hash.load_file": "📂 Load from File",
        "hash.text_label": "Text",

        # ── Nmap add ───────────────────────────────
        "nmap.status_ready": "● Nmap ready",
        "nmap.status_not_found": "● Nmap not found",
        "nmap.port_range_label": "Port Range (optional)",
        "nmap.scan_type_label": "Scan Type",
        "nmap.extra_args_label": "Extra Arguments",
        "nmap.count_openports": "0 open ports",
        "nmap.count_hosts": "0 hosts",
        "nmap.install_notice": "Nmap is not installed!\n\n1. Go to https://nmap.org/download\n2. Download the Windows .exe\n3. Check 'Add to PATH' during install\n4. Restart PenTool",
        "nmap.status_started": "Starting...",
        "nmap.status_cancelled": "Cancelled",
        "nmap.status_completed": "Completed",

        # ── Port Scanner add ────────────────────────
        "port.host_ip_label": "Target (IP/Host)",
        "port.status_cancelled": "Cancelled",
        "port.preset.top20": "Top 20 Ports",
        "port.preset.top100": "Top 100 Ports",
        "port.preset.full": "Full Scan",
        "port.preset.web": "Web Ports",
        "port.preset.db": "DB Ports",

        # ── Web scanner add ─────────────────────────
        "web.url_label": "URL",
        "web.params_label": "Test Parameters",
        "web.params_placeholder": "id,q,search (comma-separated)",
        "web.status_started": "Starting...",
        "web.status_cancelled": "Cancelled",
        "web.status_completed": "Completed",

        # ── Reports add ─────────────────────────────
        "reports.info_pdf": "Export all JSON scans to\na single professional PDF.",
        "reports.info_docx": "Export all JSON scans to\na Word (.docx) file.",
        "reports.info_compare": "Compare two port scans:\nshow new/closed ports.",
        "reports.info_html": "Export scans to HTML\nviewable in a browser.",
        "reports.old_scan": "Old scan .json",
        "reports.new_scan": "New scan .json",
        "reports.search": "Search",
        "reports.search_placeholder": "filename, type or date...",
        "reports.status_pdf_creating": "Creating PDF...",
        "reports.status_docx_creating": "Creating DOCX...",
        "reports.status_created": "✓ Created!",

        # ── Sniffer add ─────────────────────────────
        "sniffer.ip_filter": "IP Filter (optional)",
        "sniffer.protocol": "Protocol (TCP/UDP/ICMP)",
        "sniffer.max_pkt": "Max Packets",
        "sniffer.label_packet": "Packet",
        "sniffer.col_time": "Time",
        "sniffer.col_src": "Source IP",
        "sniffer.col_dst": "Destination IP",
        "sniffer.col_proto": "Proto",
        "sniffer.col_size": "Size",
        "sniffer.col_service": "Service",

        # ── Network Discovery add ────────────────────
        "network.cidr_label": "CIDR / IP",
        "network.count_hosts": "0 hosts",
        "network.preset.24": "Local Network /24",
        "network.preset.16": "Local Network /16",

        # ── OSINT add ────────────────────────────────
        "osint.target_label": "Domain / IP",
        "osint.target_placeholder": "example.com  or  8.8.8.8",
        "osint.mod.dns": "DNS Records",
        "osint.mod.email": "Email Harvesting",
        "osint.label.email": "Email",
        "osint.label.ip": "IP Address",
        "osint.label.reverse_ip": "Reverse IP",

        # ── Social add ───────────────────────────────
        "social.mode_phishing": "Phishing Templates",
        "social.mode_header": "Email Header Analysis",
        "social.template_label": "Template",
        "social.save_path": "Save Path",
        "social.warning": "⚠ These templates should ONLY\n   be used in authorized environments.",
        "social.raw_header": "Raw email header (Gmail: ⋮ → Show original → Copy):",
        "social.source_ip": "Source IP",

        # ── Subdomain add ────────────────────────────
        "subdomain.mode_label": "Mode",
        "subdomain.mode_auto": "Auto (fetch subdomains from crt.sh)",
        "subdomain.mode_manual": "Manual (list below one per line)",
        "subdomain.list_label": "Subdomain list (one per line):",
        "subdomain.label_scanned": "Scanned",
        "subdomain.label_cname": "Has CNAME",
        "subdomain.label_vuln": "Vulnerable!",

        # ── Vuln Scanner add ─────────────────────────
        "vuln.check.telnet": "Telnet (23) open?",
        "vuln.check.ftp": "FTP anonymous login",
        "vuln.check.smb": "SMB (445) access",
        "vuln.check.rdp": "RDP (3389) exposure",
        "vuln.check.ssl": "SSL/TLS weak protocol",
        "vuln.check.cert": "SSL certificate expiration",
        "vuln.check.headers": "HTTP security headers",
        "vuln.check.info_leak": "Server information leak",
        "vuln.checks_info": "8-stage vulnerability\ncheck suite",

        # ── AdvWeb add ───────────────────────────────
        "advweb.url_label": "URL",
        "advweb.domain_label": "Domain (for Takeover)",
        "advweb.check.subdomain": "Orphaned subdomains",
        "advweb.check.traversal": "Paths like ../../../etc/passwd",
        "advweb.check.cors": "Test with evil.com origin",
        "advweb.count": "0 / 4 checks",
        "advweb.count_findings": "0 findings",

        # ── CVSS add ─────────────────────────────────
        "cvss.score_label": "CVSS Score",
        "cvss.vector_label": "Vector String",

        # ── Threat add ───────────────────────────────
        "threat.project_name": "Project Name",
        "threat.project_placeholder": "Web Application Pentest",
        "threat.target_system": "Target System",
        "threat.scope": "Scope",
        "threat.tab_assets": "1. Asset Analysis",
        "threat.tab_process": "2. Business Process Analysis",
        "threat.tab_agents": "3. Threat Agents",
        "threat.tab_capability": "4. Threat Capability",
        "threat.tab_matrix": "Risk Matrix",
        "threat.asset_name": "Asset Name",
        "threat.asset_type": "Asset Type",
        "threat.value": "Business Value",
        "threat.description": "Description",
        "threat.info.assets": "  ◈ PTES: Business assets define the attack surface",
        "threat.info.processes": "  ◈ PTES: Processes reveal data flow vulnerabilities",
        "threat.info.agents": "  ◈ PTES: Attacker profiling directs attack vectors",
        "threat.info.risk": "  ◈ PTES: Probability × Impact = Risk Level",
        "threat.source": "Threat Source",
        "threat.motivation": "Motivation",
        "threat.skill_level": "Skill Level",
        "threat.process_name": "Process Name",
        "threat.criticality": "Criticality",
        "threat.data_type": "Data Type",
        "threat.data_flow": "Data Flow",
        "threat.attack_cat": "Attack Category",
        "threat.scenario_name": "Scenario Name",
        "threat.probability": "Probability (1-3)",
        "threat.impact": "Impact (1-3)",
        "threat.scenario_desc": "Scenario Description",
        "threat.agent.insider": "Internal Threat (Employee)",
        "threat.agent.external_opp": "External Attacker (Opportunistic)",
        "threat.agent.external_apt": "External Attacker (Targeted APT)",
        "threat.agent.supply_chain": "Supply Chain",
        "threat.agent.social_eng": "Social Engineering",
        "threat.agent.state": "State-Sponsored",
        "threat.agent.script_kid": "Script Kiddie",
        "threat.agent.partner": "Partner / Third Party",
        "threat.attack.auth_bypass": "Authentication Bypass",
        "threat.attack.priv_esc": "Privilege Escalation",
        "threat.attack.sqli": "SQL/NoSQL Injection",
        "threat.attack.dos": "Denial of Service (DoS)",
        "threat.attack.info_leak": "Information Disclosure",
        "threat.attack.mitm": "Network Sniffing (MITM)",
        "threat.attack.physical": "Physical Access",
        "threat.attack.supply_chain": "Supply Chain Attack",
        "threat.attack.ransomware": "Data Encryption (Ransomware)",
        "threat.attack.api_abuse": "API Abuse",
        "threat.example.user_login": "User Login",
        "threat.data.pii": "PII (Personal Data)",
        "threat.data.financial": "Financial",
        "threat.data.health": "Health",
        "threat.data.commercial": "Trade Secret",
        "threat.data.public": "Public",
        "threat.data.credentials": "Credentials",
        "threat.motive.financial": "Financial Gain",
        "threat.motive.espionage": "Espionage",
        "threat.motive.sabotage": "Sabotage",
        "threat.motive.reputation": "Reputation Damage",
        "threat.motive.data_theft": "Data Theft",
        "threat.motive.activism": "Activism",
        "threat.motive.curiosity": "Curiosity / Testing",
        "threat.skill.low": "Low (Script Kiddie)",
        "threat.skill.expert": "Expert (APT)",

        # ── Fuzzer add ───────────────────────────────
        "fuzzer.target_url": "Target URL",
        "fuzzer.method": "Method",
        "fuzzer.payload_set": "Payload Set",
        "fuzzer.payload_custom": "Custom",
        "fuzzer.delay": "Delay (ms)",
        "fuzzer.body_placeholder": "POST Body (use FUZZ placeholder):",
        "fuzzer.custom_placeholder": "Custom Payload List (one per line):",
        "fuzzer.info": "◈ PayloadsAllTheThings & FuzzDB categories integrated...",
        "fuzzer.stat_total": "Total",
        "fuzzer.stat_hits": "Potential Hits",
        "fuzzer.stat_reflect": "Reflection",
        "fuzzer.stat_error": "Error Code",
        "fuzzer.filter_all": "All",
        "fuzzer.filter_reflect": "Reflection",
        "fuzzer.filter_error": "Error",

        # ── Nuclei ────────────────────────────────
        "nuclei.subtitle_full": "YAML template-based vulnerability scanning (Nuclei-compatible)",
        "nuclei.settings_title": "Scan Settings",
        "nuclei.target_url": "Target URL",
        "nuclei.severity_filter": "Severity Filter",
        "nuclei.scan_btn": "▶  Scan",
        "nuclei.templates_info": "Loaded Templates",
        "nuclei.templates_loading": "Loading templates...",
        "nuclei.reload_templates": "↻ Reload Templates",
        "nuclei.templates_loaded": "templates loaded",
        "nuclei.by_severity": "By severity",
        "nuclei.top_tags": "Top tags",
        "nuclei.load_error": "Load error",
        "nuclei.results_title": "Scan Results",
        "nuclei.count_findings": "0 findings",
        "nuclei.already_running": "A scan is already running.",
        "nuclei.enter_target": "Enter a target URL.",
        "nuclei.select_severity": "Select at least one severity level.",
        "nuclei.starting": "Nuclei scan started",
        "nuclei.templates_total": "Total templates",
        "nuclei.scan_completed": "Scan completed",
        "nuclei.templates_run": "Templates run",
        "nuclei.total_findings": "Total findings",
        "nuclei.no_findings": "No findings detected.",
        "nuclei.stopping": "Stopping scan...",
        "nuclei.no_result": "No result to save.",
        "nuclei.saved": "Saved",
        "nuclei.download_community": "⬇  Download Community",
        "nuclei.download_confirm_title": "Download Community Templates",
        "nuclei.download_confirm": "About to download ~10,000 templates from ProjectDiscovery's nuclei-templates repository.\n\nSize: ~50 MB\nDuration: 1-3 minutes (depending on internet)\n\nContinue?",
        "nuclei.download_confirm_existing": "There are already {n} community templates.\n\nDownloading will DELETE existing ones and re-download.\n\nContinue?",
        "nuclei.download_starting": "Community template download started",
        "nuclei.download_connecting": "Connecting to GitHub...",
        "nuclei.downloading": "Downloading:",
        "nuclei.extracting": "Extracting:",
        "nuclei.download_completed": "Download completed",
        "nuclei.downloaded_size": "Downloaded size",
        "nuclei.templates_saved": "Templates saved",
        "nuclei.skipped": "Files skipped",
        "nuclei.errors": "Errors",
    },
}


# ── Public API ──────────────────────────────────────────────────────────

def t(key: str, **kwargs: Any) -> str:
    """Anahtara göre aktif dilde metin döndür.

    Örnek:
        t("nav.dashboard")                        -> "Dashboard"
        t("app.title", version="1.1.0")           -> "PenTool v1.1.0 — ..."
    """
    lang_dict = TRANSLATIONS.get(_current_language, TRANSLATIONS[DEFAULT_LANGUAGE])
    value = lang_dict.get(key)
    if value is None:
        # Fallback: default dile bak
        value = TRANSLATIONS[DEFAULT_LANGUAGE].get(key, key)

    if kwargs:
        try:
            return value.format(**kwargs)
        except (KeyError, ValueError):
            return value
    return value


def set_language(lang_code: str) -> bool:
    """Aktif dili değiştir. Başarılıysa True döner."""
    global _current_language
    if lang_code not in LANGUAGES:
        _logger.warning("Desteklenmeyen dil: %s", lang_code)
        return False

    if lang_code == _current_language:
        return True

    old_lang = _current_language
    _current_language = lang_code
    _logger.info("Dil değişti: %s -> %s", old_lang, lang_code)

    # Ayarlara kaydet
    _save_settings()

    # Dinleyicileri bilgilendir
    for callback in _listeners:
        try:
            callback(lang_code)
        except Exception as e:
            _logger.error("Language listener hatası: %s", e)

    return True


def get_language() -> str:
    """Aktif dil kodunu döndür."""
    return _current_language


def get_language_name(lang_code: str | None = None) -> str:
    """Dilin görüntü adını döndür."""
    code = lang_code or _current_language
    return LANGUAGES.get(code, code)


def available_languages() -> dict[str, str]:
    """Desteklenen dilleri döndür {kod: isim}."""
    return dict(LANGUAGES)


def register_listener(callback) -> None:
    """Dil değişikliği dinleyicisi kaydet.

    Callback fonksiyonu, yeni dil koduyla çağrılır:
        def on_lang_change(new_lang: str) -> None: ...
    """
    if callback not in _listeners:
        _listeners.append(callback)


def unregister_listener(callback) -> None:
    """Dinleyici kaydını sil."""
    if callback in _listeners:
        _listeners.remove(callback)


# ── Ayarlar (persistence) ───────────────────────────────────────────────

def _load_settings() -> None:
    """Ayarları dosyadan yükle ve aktif dili ayarla."""
    global _current_language
    try:
        if _SETTINGS_FILE.exists():
            with open(_SETTINGS_FILE, encoding="utf-8") as f:
                settings = json.load(f)
            lang = settings.get("language")
            if lang and lang in LANGUAGES:
                _current_language = lang
                _logger.info("Kaydedilmiş dil yüklendi: %s", lang)
    except Exception as e:
        _logger.warning("Ayarlar yüklenemedi: %s", e)


def _save_settings() -> None:
    """Aktif dili ayarlar dosyasına kaydet."""
    try:
        _SETTINGS_FILE.parent.mkdir(parents=True, exist_ok=True)
        settings = {}
        if _SETTINGS_FILE.exists():
            try:
                with open(_SETTINGS_FILE, encoding="utf-8") as f:
                    settings = json.load(f)
            except Exception:
                settings = {}
        settings["language"] = _current_language
        with open(_SETTINGS_FILE, "w", encoding="utf-8") as f:
            json.dump(settings, f, ensure_ascii=False, indent=2)
    except Exception as e:
        _logger.warning("Ayarlar kaydedilemedi: %s", e)


# Modül yüklendiğinde kaydedilmiş dili yükle
_load_settings()
