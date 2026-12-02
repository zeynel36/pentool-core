import concurrent.futures
from dataclasses import dataclass, field
from typing import Callable

import requests
import urllib3

from core.authorization import authorize_scan
from core.cancellation import CancellationToken
from core.config import APP_USER_AGENT, DEFAULT_RATE_LIMIT, get_logger

log = get_logger("advanced_web")

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

SESSION = requests.Session()
SESSION.headers.update({"User-Agent": APP_USER_AGENT})

try:
    import dns.resolver
    HAS_DNSPYTHON = True
except ImportError:
    HAS_DNSPYTHON = False

# ── Subdomain Takeover ─────────────────────────────────────────────────────

TAKEOVER_SIGNATURES = [
    ("GitHub Pages",        "There isn't a GitHub Pages site here"),
    ("Heroku",              "No such app"),
    ("Shopify",             "Sorry, this shop is currently unavailable"),
    ("Fastly",              "Fastly error: unknown domain"),
    ("Amazon S3",           "NoSuchBucket"),
    ("Azure",               "404 Web Site not found"),
    ("Tumblr",              "Whatever you were looking for doesn't live here"),
    ("WordPress",           "Do you want to register"),
    ("Zendesk",             "Help Center Closed"),
    ("Ghost",               "The thing you were looking for is no longer here"),
    ("Bitbucket",           "Repository not found"),
    ("Surge.sh",            "project not found"),
    ("Pantheon",            "The gods are wise"),
    ("ReadTheDocs",         "unknown to Read the Docs"),
    ("Cargo",               "404 Not Found"),
    ("Unbounce",            "The requested URL was not found on this server"),
    ("Strikingly",          "page not found"),
    ("Webflow",             "The page you are looking for doesn't exist"),
]

# Bu sağlayıcıların resmi fingerprint'i (can-i-take-over-xyz) stok bir hata
# sayfası metniyle birebir aynı — ör. Cargo/Unbounce "404 Not Found" / "The
# requested URL was not found on this server" döndüren HER Apache/nginx
# varsayılan sayfasıyla eşleşir. Bu providerlar için CNAME'in gerçekten o
# sağlayıcıya ait olduğu doğrulanmadan bulgu üretilmez.
AMBIGUOUS_SIGNATURE_PROVIDERS = {"Cargo", "Unbounce", "Strikingly", "Webflow"}

# Provider → o sağlayıcıya ait CNAME hedef son ekleri (devralınmamış kayıt
# genelde hâlâ bu domainlere işaret eder).
CNAME_PROVIDER_SUFFIXES = {
    "GitHub Pages": (".github.io", ".github.com"),
    "Heroku": (".herokudns.com", ".herokuapp.com"),
    "Shopify": (".myshopify.com",),
    "Fastly": (".fastly.net",),
    "Amazon S3": (".s3.amazonaws.com", ".s3-website"),
    "Azure": (".azurewebsites.net", ".cloudapp.net", ".trafficmanager.net", ".blob.core.windows.net"),
    "Tumblr": (".tumblr.com",),
    "WordPress": (".wordpress.com",),
    "Zendesk": (".zendesk.com",),
    "Ghost": (".ghost.io",),
    "Bitbucket": (".bitbucket.io",),
    "Surge.sh": (".surge.sh",),
    "Pantheon": (".pantheonsite.io",),
    "ReadTheDocs": (".readthedocs.io",),
    "Cargo": (".cargocollective.com",),
    "Unbounce": (".unbouncepages.com",),
    "Strikingly": (".strikinglydns.com",),
    "Webflow": (".webflow.io", ".proxy-ssl.webflow.com"),
}


@dataclass
class TakeoverFinding:
    subdomain: str
    provider: str
    signature: str
    cname: str = ""
    severity: str = "high"


@dataclass
class TakeoverResult:
    domain: str
    findings: list[TakeoverFinding] = field(default_factory=list)
    checked: int = 0
    duration_s: float = 0.0
    error: str = ""
    cancelled: bool = False


def _resolve_cname_chain(fqdn: str, max_hops: int = 5) -> list[str]:
    """fqdn için CNAME zincirini döner. dnspython yoksa veya CNAME yoksa boş liste."""
    if not HAS_DNSPYTHON:
        return []
    chain = []
    current = fqdn
    for _ in range(max_hops):
        try:
            answers = dns.resolver.resolve(current, "CNAME", lifetime=4)
        except Exception:
            break
        target = str(answers[0].target).rstrip(".").lower()
        chain.append(target)
        current = target
    return chain


def _check_subdomain_takeover(subdomain: str, rate_limit: float = 0.0) -> TakeoverFinding | None:
    if rate_limit > 0:
        import time
        time.sleep(rate_limit)
    cname_chain = _resolve_cname_chain(subdomain)
    cname_blob = " ".join(cname_chain)

    for scheme in ["https", "http"]:
        try:
            r = SESSION.get(f"{scheme}://{subdomain}", timeout=5, verify=False,
                            allow_redirects=True)
            body = r.text.lower()
            for provider, sig in TAKEOVER_SIGNATURES:
                if sig.lower() not in body:
                    continue

                suffixes = CNAME_PROVIDER_SUFFIXES.get(provider, ())
                cname_match = any(s in cname_blob for s in suffixes)

                if provider in AMBIGUOUS_SIGNATURE_PROVIDERS and not cname_match:
                    # Jenerik hata metni (stok 404 vb.) CNAME ile doğrulanamadı
                    # → neredeyse kesin yanlış pozitif, raporlanmaz.
                    continue

                return TakeoverFinding(
                    subdomain=subdomain, provider=provider, signature=sig,
                    cname=cname_chain[-1] if cname_chain else "",
                    severity="critical" if cname_match else "high",
                )
        except Exception:
            pass
    return None


def check_subdomain_takeover(
    domain: str,
    subdomains: list[str] | None = None,
    rate_limit: float = DEFAULT_RATE_LIMIT,
    progress_cb: Callable[[str], None] | None = None,
    cancel_token: CancellationToken | None = None,
) -> TakeoverResult:
    import time
    token = cancel_token or CancellationToken()
    result = TakeoverResult(domain=domain)
    t_start = time.perf_counter()

    ok, msg = authorize_scan("subdomain_takeover", domain)
    if not ok:
        result.error = msg
        return result

    if subdomains is None:
        common = ["www", "mail", "ftp", "smtp", "api", "dev", "staging",
                  "test", "beta", "shop", "blog", "cdn", "static", "assets",
                  "admin", "portal", "app", "m", "mobile", "support"]
        subdomains = [f"{s}.{domain}" for s in common]

    result.checked = len(subdomains)

    workers = 15 if rate_limit <= 0 else max(1, min(15, int(1 / rate_limit) or 1))
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        futs = {pool.submit(_check_subdomain_takeover, s, rate_limit): s for s in subdomains}
        for fut in concurrent.futures.as_completed(futs):
            if token.is_cancelled:
                result.cancelled = True
                break
            sub = futs[fut]
            if progress_cb:
                progress_cb(f"Kontrol: {sub}")
            finding = fut.result()
            if finding:
                result.findings.append(finding)
                if progress_cb:
                    progress_cb(f"BULUNDU: {sub} → {finding.provider}")

    result.duration_s = round(time.perf_counter() - t_start, 2)
    return result


# ── Directory Traversal / LFI ─────────────────────────────────────────────

LFI_PAYLOADS = [
    "../../../etc/passwd",
    "../../../../etc/passwd",
    "../../../../../etc/passwd",
    "../../../../../../etc/shadow",
    "..%2F..%2F..%2Fetc%2Fpasswd",
    "%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd",
    "....//....//....//etc/passwd",
    "..\\..\\..\\windows\\win.ini",
    "%5C..%5C..%5C..%5Cwindows%5Cwin.ini",
    "/proc/self/environ",
    "/etc/hosts",
    "C:\\Windows\\win.ini",
]

LFI_INDICATORS = [
    "root:x:", "root:0:0", "daemon:", "nobody:",   # Linux /etc/passwd
    "[fonts]", "[extensions]", "[mci extensions",   # Windows win.ini
    "HTTP_USER_AGENT", "DOCUMENT_ROOT",              # /proc/self/environ
    "127.0.0.1", "localhost",                        # /etc/hosts
]

TRAVERSAL_PARAMS = ["file", "page", "path", "include", "doc", "document",
                    "folder", "root", "pg", "style", "template", "php_path"]


@dataclass
class TraversalFinding:
    url: str
    param: str
    payload: str
    indicator: str
    severity: str = "critical"


@dataclass
class TraversalResult:
    base_url: str
    findings: list[TraversalFinding] = field(default_factory=list)
    attempts: int = 0
    duration_s: float = 0.0
    error: str = ""
    cancelled: bool = False


def check_directory_traversal(
    base_url: str,
    params: list[str] | None = None,
    progress_cb: Callable[[str], None] | None = None,
    cancel_token: CancellationToken | None = None,
) -> TraversalResult:
    import time
    token = cancel_token or CancellationToken()
    result = TraversalResult(base_url=base_url)
    t_start = time.perf_counter()

    ok, msg = authorize_scan("directory_traversal", base_url)
    if not ok:
        result.error = msg
        return result

    test_params = params or TRAVERSAL_PARAMS

    for param in test_params:
        if token.is_cancelled:
            break
        for payload in LFI_PAYLOADS:
            if token.is_cancelled:
                break
            url = f"{base_url}?{param}={payload}"
            result.attempts += 1
            try:
                r = SESSION.get(url, timeout=5, verify=False, allow_redirects=True)
                body = r.text
                for ind in LFI_INDICATORS:
                    if ind in body:
                        result.findings.append(TraversalFinding(
                            url=url, param=param, payload=payload, indicator=ind
                        ))
                        if progress_cb:
                            progress_cb(f"LFI BULUNDU: {param}={payload}")
                        break
            except Exception:
                pass
            if progress_cb and result.attempts % 10 == 0:
                progress_cb(f"{result.attempts} deneme yapıldı...")

    if token.is_cancelled:
        result.cancelled = True
    result.duration_s = round(time.perf_counter() - t_start, 2)
    return result


# ── CORS Misconfiguration ─────────────────────────────────────────────────

CORS_ORIGINS = [
    "https://evil.com",
    "https://attacker.com",
    "null",
    "https://example.com.evil.com",
]


@dataclass
class CORSFinding:
    url: str
    origin_sent: str
    acao_header: str
    acac_header: str
    severity: str


@dataclass
class CORSResult:
    base_url: str
    findings: list[CORSFinding] = field(default_factory=list)
    duration_s: float = 0.0
    error: str = ""
    cancelled: bool = False


def check_cors(
    base_url: str,
    progress_cb: Callable[[str], None] | None = None,
    cancel_token: CancellationToken | None = None,
) -> CORSResult:
    import time
    token = cancel_token or CancellationToken()
    result = CORSResult(base_url=base_url)
    t_start = time.perf_counter()

    ok, msg = authorize_scan("cors", base_url)
    if not ok:
        result.error = msg
        return result

    for origin in CORS_ORIGINS:
        if token.is_cancelled:
            result.cancelled = True
            break
        if progress_cb:
            progress_cb(f"CORS test: Origin: {origin}")
        try:
            r = SESSION.get(
                base_url, timeout=5, verify=False,
                headers={"Origin": origin}
            )
            acao = r.headers.get("Access-Control-Allow-Origin", "")
            acac = r.headers.get("Access-Control-Allow-Credentials", "")

            if not acao:
                continue

            if acao == "*":
                result.findings.append(CORSFinding(
                    url=base_url, origin_sent=origin,
                    acao_header=acao, acac_header=acac,
                    severity="medium"
                ))
            elif acao == origin:
                sev = "critical" if acac.lower() == "true" else "high"
                result.findings.append(CORSFinding(
                    url=base_url, origin_sent=origin,
                    acao_header=acao, acac_header=acac,
                    severity=sev
                ))
        except Exception:
            pass

    result.duration_s = round(time.perf_counter() - t_start, 2)
    return result


# ── Open Redirect ─────────────────────────────────────────────────────────

REDIRECT_PAYLOADS = [
    "https://evil.com",
    "//evil.com",
    "//evil.com/%2F..",
    "https://evil.com?%09",
    r"\/\/evil.com",
    "%2F%2Fevil.com",
    "https:evil.com",
]

REDIRECT_PARAMS = ["url", "redirect", "next", "return", "returnUrl", "redirect_to",
                   "goto", "dest", "destination", "continue", "target", "to", "link"]


@dataclass
class RedirectFinding:
    url: str
    param: str
    payload: str
    location: str
    severity: str = "medium"


@dataclass
class RedirectResult:
    base_url: str
    findings: list[RedirectFinding] = field(default_factory=list)
    attempts: int = 0
    duration_s: float = 0.0
    error: str = ""
    cancelled: bool = False


def check_open_redirect(
    base_url: str,
    params: list[str] | None = None,
    progress_cb: Callable[[str], None] | None = None,
    cancel_token: CancellationToken | None = None,
) -> RedirectResult:
    import time
    from urllib.parse import urlparse
    token = cancel_token or CancellationToken()
    result = RedirectResult(base_url=base_url)
    t_start = time.perf_counter()

    ok, msg = authorize_scan("open_redirect", base_url)
    if not ok:
        result.error = msg
        return result

    test_params = params or REDIRECT_PARAMS
    own_host = urlparse(base_url).netloc.lower()

    def _redirect_target_host(location: str) -> str:
        """Location header'ındaki gerçek yönlendirme hedefinin host'unu döner."""
        if not location:
            return ""
        loc = location.strip()
        # Protokol-relatif: //evil.com/path
        if loc.startswith("//"):
            return urlparse("http:" + loc).netloc.lower()
        # Backslash varyantları (\/\/evil.com): tarayıcı normalize edebilir
        if loc.startswith("\\/\\/") or loc.startswith("\\\\"):
            cleaned = loc.replace("\\", "/").lstrip("/")
            return urlparse("http://" + cleaned.split("/")[0]).netloc.lower()
        parsed = urlparse(loc)
        return parsed.netloc.lower()

    for param in test_params:
        if token.is_cancelled:
            break
        for payload in REDIRECT_PAYLOADS:
            if token.is_cancelled:
                break
            url = f"{base_url}?{param}={payload}"
            result.attempts += 1
            try:
                r = SESSION.get(url, timeout=5, verify=False, allow_redirects=False)
                if r.status_code in (301, 302, 303, 307, 308):
                    location = r.headers.get("Location", "")
                    target_host = _redirect_target_host(location)
                    # Gerçek open redirect: hedef host var ve KENDİ domain'imizden farklı
                    if target_host and target_host != own_host and not target_host.endswith("." + own_host):
                        result.findings.append(RedirectFinding(
                            url=url, param=param, payload=payload, location=location
                        ))
                        if progress_cb:
                            progress_cb(f"REDIRECT BULUNDU: {param}={payload} -> {target_host}")
            except Exception:
                pass

    if token.is_cancelled:
        result.cancelled = True
    result.duration_s = round(time.perf_counter() - t_start, 2)
    return result
