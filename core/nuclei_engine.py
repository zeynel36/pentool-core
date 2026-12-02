"""
PenTool Nuclei-Compatible Template Engine
─────────────────────────────────────────────────────
Nuclei YAML template'lerini parse edip HTTP hedeflere karşı çalıştıran motor.

Desteklenen matcher tipleri:
    - word     : String eşleşmesi (part: body/header/all)
    - regex    : Regex pattern eşleşmesi
    - status   : HTTP status code eşleşmesi
    - size     : Response body boyutu eşleşmesi
    - dsl      : Basit DSL ifadeleri (contains, len, status_code)

Desteklenen matcher opsiyonları:
    - condition: and | or
    - negative: true (matcher'ı ters çevir)
    - part: body | header | all | response

Desteklenen extractor tipleri:
    - regex
    - kval (header extract)

Template dosya formatı: Nuclei ile uyumlu YAML
"""

from __future__ import annotations

import ast
import operator
import re
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

import yaml

from core.cancellation import CancellationToken
from core.config import APP_USER_AGENT, get_logger

logger = get_logger("nuclei")

# ── Veri sınıfları ──────────────────────────────────────────

@dataclass
class TemplateInfo:
    """Template'in info bloğu"""
    name: str = ""
    author: str = ""
    severity: str = "info"           # info, low, medium, high, critical
    description: str = ""
    tags: list[str] = field(default_factory=list)
    reference: list[str] = field(default_factory=list)
    classification: dict = field(default_factory=dict)


@dataclass
class Matcher:
    type: str                        # word, regex, status, size, dsl
    words: list[str] = field(default_factory=list)
    regexes: list[str] = field(default_factory=list)
    status: list[int] = field(default_factory=list)
    size: list[int] = field(default_factory=list)
    dsl: list[str] = field(default_factory=list)
    part: str = "body"               # body, header, all, response
    condition: str = "or"            # and, or
    negative: bool = False
    name: str = ""


@dataclass
class Extractor:
    type: str                        # regex, kval
    regex: list[str] = field(default_factory=list)
    kval: list[str] = field(default_factory=list)
    group: int = 0
    part: str = "body"
    name: str = ""


@dataclass
class HTTPRequest:
    method: str = "GET"
    path: list[str] = field(default_factory=lambda: ["{{BaseURL}}"])
    headers: dict[str, str] = field(default_factory=dict)
    body: str = ""
    matchers: list[Matcher] = field(default_factory=list)
    extractors: list[Extractor] = field(default_factory=list)
    matchers_condition: str = "or"   # and, or
    redirects: bool = False
    max_redirects: int = 5
    stop_at_first_match: bool = False
    raw: list[str] = field(default_factory=list)  # raw request format


@dataclass
class Template:
    id: str
    info: TemplateInfo
    requests: list[HTTPRequest] = field(default_factory=list)
    file_path: str = ""


@dataclass
class TemplateResult:
    template_id: str
    template_name: str
    severity: str
    matched_at: str                  # matched URL
    matcher_name: str = ""
    extracted: list[str] = field(default_factory=list)
    request_line: str = ""
    tags: list[str] = field(default_factory=list)
    description: str = ""


@dataclass
class ScanResult:
    target: str
    total_templates: int = 0
    templates_run: int = 0
    findings: list[TemplateResult] = field(default_factory=list)
    duration_s: float = 0.0
    errors: list[str] = field(default_factory=list)


# ── Template Parser ────────────────────────────────────────

def parse_template(yaml_path: Path | str) -> Template | None:
    """Bir YAML template dosyasını Template nesnesine dönüştür."""
    path = Path(yaml_path)
    try:
        text = path.read_text(encoding="utf-8")
        data = yaml.safe_load(text)
        if not data or not isinstance(data, dict):
            logger.warning("Geçersiz template: %s", path.name)
            return None

        tid = data.get("id") or path.stem
        info_raw = data.get("info") or {}
        info = TemplateInfo(
            name=info_raw.get("name") or tid,
            author=str(info_raw.get("author") or ""),
            severity=(info_raw.get("severity") or "info").lower(),
            description=info_raw.get("description") or "",
            tags=_as_list(info_raw.get("tags") or []),
            reference=_as_list(info_raw.get("reference") or []),
            classification=info_raw.get("classification") or {},
        )

        requests: list[HTTPRequest] = []
        for req_raw in (data.get("http") or data.get("requests") or []):
            try:
                req = _parse_http_request(req_raw)
                if req:
                    requests.append(req)
            except Exception as e:
                logger.debug("Request bloğu atlandı %s: %s", path.name, e)
                continue

        return Template(id=tid, info=info, requests=requests, file_path=str(path))

    except yaml.YAMLError as e:
        logger.warning("YAML parse hatası %s: %s", path.name, e)
    except Exception as e:
        logger.error("Template parse hatası %s: %s", path.name, e)
    return None


def _as_list(v: Any) -> list:
    if isinstance(v, list):
        return v
    if isinstance(v, str):
        # Comma-separated string
        return [x.strip() for x in v.split(",") if x.strip()]
    if v is None:
        return []
    return [v]


def _parse_http_request(raw: dict) -> HTTPRequest | None:
    """HTTP request bloğunu parse et."""
    if not isinstance(raw, dict):
        return None

    req = HTTPRequest(
        method=(raw.get("method") or "GET").upper(),
        path=_as_list(raw.get("path") or ["{{BaseURL}}"]),
        headers=raw.get("headers") or {},
        body=raw.get("body") or "",
        redirects=raw.get("redirects", False),
        max_redirects=raw.get("max-redirects", 5),
        matchers_condition=(raw.get("matchers-condition") or "or"),
        stop_at_first_match=raw.get("stop-at-first-match", False),
        raw=_as_list(raw.get("raw") or []),
    )

    # Matchers
    for m_raw in raw.get("matchers", []) or []:
        m = _parse_matcher(m_raw)
        if m:
            req.matchers.append(m)

    # Extractors
    for e_raw in raw.get("extractors", []) or []:
        e = _parse_extractor(e_raw)
        if e:
            req.extractors.append(e)

    return req


def _parse_matcher(raw: dict) -> Matcher | None:
    if not isinstance(raw, dict):
        return None
    mtype = (raw.get("type") or "").lower()
    if not mtype:
        return None

    try:
        status_vals = [int(s) for s in _as_list(raw.get("status") or []) if s is not None]
        size_vals = [int(s) for s in _as_list(raw.get("size") or []) if s is not None]
    except (TypeError, ValueError):
        status_vals, size_vals = [], []

    return Matcher(
        type=mtype,
        words=_as_list(raw.get("words") or []),
        regexes=_as_list(raw.get("regex") or []),
        status=status_vals,
        size=size_vals,
        dsl=_as_list(raw.get("dsl") or []),
        part=(raw.get("part") or "body").lower(),
        condition=(raw.get("condition") or "or").lower(),
        negative=raw.get("negative", False),
        name=raw.get("name") or "",
    )


def _parse_extractor(raw: dict) -> Extractor | None:
    if not isinstance(raw, dict):
        return None
    etype = (raw.get("type") or "").lower()
    if not etype:
        return None
    return Extractor(
        type=etype,
        regex=_as_list(raw.get("regex") or []),
        kval=_as_list(raw.get("kval") or []),
        group=raw.get("group", 0),
        part=(raw.get("part") or "body").lower(),
        name=raw.get("name") or "",
    )


# ── Template Loader ────────────────────────────────────────

def load_templates(templates_dir: Path | str) -> list[Template]:
    """Bir dizindeki tüm .yaml/.yml template'lerini yükle."""
    path = Path(templates_dir)
    templates: list[Template] = []
    if not path.exists():
        logger.warning("Template dizini bulunamadı: %s", path)
        return templates

    skipped = 0
    for yaml_file in list(path.rglob("*.yaml")) + list(path.rglob("*.yml")):
        try:
            tpl = parse_template(yaml_file)
            if tpl and tpl.requests:
                templates.append(tpl)
            elif tpl is None:
                skipped += 1
        except Exception as e:
            # Tek bir bozuk template tüm taramayı patlatmasın
            logger.warning("Template parse hatası %s: %s", yaml_file.name, e)
            skipped += 1

    logger.info("Yüklenen template sayısı: %d (atlanan: %d)", len(templates), skipped)
    return templates


# ── HTTP Executor ──────────────────────────────────────────

def _build_url(base_url: str, path: str) -> str:
    """Template path'ini gerçek URL'e çevir."""
    # {{BaseURL}} yerine base URL koy
    parsed = urllib.parse.urlparse(base_url)
    base_no_path = f"{parsed.scheme}://{parsed.netloc}"

    url = path.replace("{{BaseURL}}", base_url)
    url = url.replace("{{Hostname}}", parsed.netloc)
    url = url.replace("{{RootURL}}", base_no_path)
    url = url.replace("{{Host}}", parsed.hostname or "")

    # Eğer template göreli path ise base'e ekle
    if url.startswith("/") and not url.startswith("//"):
        url = base_no_path + url

    return url


def _probe_baseline(target: str, timeout: float = 10.0) -> tuple[int, int] | None:
    """Var olmayan rastgele bir yolun cevabı — hedef her yolu aynı sayfayla
    karşılıyorsa (WAF/catch-all) sadece durum koduna bakan matcher'ların
    yanlış pozitif üretmesini önlemek için kullanılır."""
    import uuid
    probe_url = _build_url(target, f"/pt-nuclei-probe-{uuid.uuid4().hex[:12]}")
    try:
        resp = _execute_http(probe_url, "GET", {}, "", timeout=timeout, follow_redirects=True)
        if resp.get("error"):
            return None
        return resp.get("status", 0), resp.get("size", 0)
    except Exception:
        return None


def _execute_http(url: str, method: str, headers: dict, body: str,
                   timeout: float = 10.0, follow_redirects: bool = False) -> dict:
    """HTTP isteği yap, sonucu dict olarak döner."""
    req_headers = {"User-Agent": APP_USER_AGENT}
    req_headers.update(headers)

    data = body.encode("utf-8") if body else None

    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)

    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    opener_handlers = [urllib.request.HTTPSHandler(context=ctx)]
    if not follow_redirects:
        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a, **kw):
                return None
        opener_handlers.append(NoRedirect)

    opener = urllib.request.build_opener(*opener_handlers)

    try:
        with opener.open(req, timeout=timeout) as resp:
            body_bytes = resp.read(1024 * 1024)  # Max 1MB
            resp_headers = {k.lower(): v for k, v in resp.getheaders()}
            return {
                "status": resp.status,
                "headers": resp_headers,
                "body": body_bytes.decode("utf-8", errors="replace"),
                "raw_headers": "\n".join(f"{k}: {v}" for k, v in resp.getheaders()),
                "size": len(body_bytes),
                "url": resp.geturl(),
            }
    except urllib.error.HTTPError as e:
        try:
            body_bytes = e.read(1024 * 1024)
        except Exception:
            body_bytes = b""
        return {
            "status": e.code,
            "headers": {k.lower(): v for k, v in (e.headers.items() if e.headers else [])},
            "body": body_bytes.decode("utf-8", errors="replace"),
            "raw_headers": "\n".join(f"{k}: {v}" for k, v in (e.headers.items() if e.headers else [])),
            "size": len(body_bytes),
            "url": url,
        }
    except Exception as e:
        return {"status": 0, "headers": {}, "body": "", "raw_headers": "", "size": 0, "url": url, "error": str(e)}


# ── Matcher Engine ─────────────────────────────────────────

def _get_part(response: dict, part: str) -> str:
    part = (part or "body").lower()
    if part in ("body", ""):
        return response.get("body", "")
    if part == "header" or part == "headers":
        return response.get("raw_headers", "")
    if part == "response" or part == "all":
        return (response.get("raw_headers", "") + "\n\n" + response.get("body", ""))
    if part == "status" or part == "status_code":
        return str(response.get("status", 0))
    return response.get("body", "")


def _match(matcher: Matcher, response: dict) -> bool:
    """Bir matcher'ın eşleşip eşleşmediğini döndür."""
    if response.get("error"):
        return False

    result = False

    if matcher.type == "status":
        result = response.get("status", 0) in matcher.status

    elif matcher.type == "size":
        result = response.get("size", 0) in matcher.size

    elif matcher.type == "word":
        target = _get_part(response, matcher.part)
        if not matcher.words:
            result = False
        elif matcher.condition == "and":
            result = all(w in target for w in matcher.words)
        else:
            result = any(w in target for w in matcher.words)

    elif matcher.type == "regex":
        target = _get_part(response, matcher.part)
        try:
            if matcher.condition == "and":
                result = all(re.search(p, target, re.MULTILINE | re.IGNORECASE) for p in matcher.regexes)
            else:
                result = any(re.search(p, target, re.MULTILINE | re.IGNORECASE) for p in matcher.regexes)
        except re.error:
            result = False

    elif matcher.type == "dsl":
        # Basit DSL desteği
        result = any(_eval_dsl(expr, response) for expr in matcher.dsl)

    if matcher.negative:
        result = not result

    return result


# ── Güvenli DSL değerlendirici ────────────────────────────────────────────────
# eval() yerine: yalnızca aşağıdaki beyaz-listedeki düğüm/operatör/fonksiyonlar
# değerlendirilir. Öznitelik erişimi (.__class__ ...), indeksleme, lambda, anlama
# (comprehension) ve beyaz-listede olmayan çağrılar ayrıştırma düzeyinde reddedilir;
# böylece kötü niyetli bir şablon ifadesiyle sandbox kaçışı imkânsız olur.
_DSL_BIN_OPS = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.Div: operator.truediv,
    ast.FloorDiv: operator.floordiv,
    ast.Mod: operator.mod,
}
_DSL_CMP_OPS = {
    ast.Eq: operator.eq,
    ast.NotEq: operator.ne,
    ast.Lt: operator.lt,
    ast.LtE: operator.le,
    ast.Gt: operator.gt,
    ast.GtE: operator.ge,
    ast.In: lambda a, b: a in b,
    ast.NotIn: lambda a, b: a not in b,
}
_DSL_ALLOWED_FUNCS = {"contains", "starts_with", "ends_with", "len"}


def _dsl_eval_node(node: ast.AST, env: dict):
    """Güvenli AST alt kümesini değerlendirir; izin verilmeyen her düğüm reddedilir."""
    if isinstance(node, ast.Expression):
        return _dsl_eval_node(node.body, env)

    if isinstance(node, ast.Constant):
        return node.value

    if isinstance(node, ast.Name):
        if node.id in env:
            return env[node.id]
        raise ValueError(f"İzin verilmeyen ad: {node.id}")

    if isinstance(node, ast.BoolOp):
        # Python gibi kısa-devre yapar ve son değerlendirilen değeri döndürür.
        if isinstance(node.op, ast.And):
            result = True
            for value in node.values:
                result = _dsl_eval_node(value, env)
                if not result:
                    return result
            return result
        result = False
        for value in node.values:
            result = _dsl_eval_node(value, env)
            if result:
                return result
        return result

    if isinstance(node, ast.UnaryOp):
        operand = _dsl_eval_node(node.operand, env)
        if isinstance(node.op, ast.Not):
            return not operand
        if isinstance(node.op, ast.USub):
            return -operand
        if isinstance(node.op, ast.UAdd):
            return +operand
        raise ValueError("İzin verilmeyen tekli operatör")

    if isinstance(node, ast.BinOp):
        op = _DSL_BIN_OPS.get(type(node.op))
        if op is None:
            raise ValueError("İzin verilmeyen ikili operatör")
        return op(_dsl_eval_node(node.left, env), _dsl_eval_node(node.right, env))

    if isinstance(node, ast.Compare):
        left = _dsl_eval_node(node.left, env)
        for op_node, comparator in zip(node.ops, node.comparators, strict=True):
            op = _DSL_CMP_OPS.get(type(op_node))
            if op is None:
                raise ValueError("İzin verilmeyen karşılaştırma operatörü")
            right = _dsl_eval_node(comparator, env)
            if not op(left, right):
                return False
            left = right
        return True

    if isinstance(node, ast.Call):
        if not isinstance(node.func, ast.Name) or node.func.id not in _DSL_ALLOWED_FUNCS:
            raise ValueError("İzin verilmeyen fonksiyon çağrısı")
        if node.keywords:
            raise ValueError("Anahtar kelime argümanı desteklenmiyor")
        func = env.get(node.func.id)
        if not callable(func):
            raise ValueError("Çağrılabilir değil")
        return func(*[_dsl_eval_node(arg, env) for arg in node.args])

    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        items = [_dsl_eval_node(elt, env) for elt in node.elts]
        if isinstance(node, ast.Set):
            return set(items)
        if isinstance(node, ast.Tuple):
            return tuple(items)
        return items

    raise ValueError(f"İzin verilmeyen ifade düğümü: {type(node).__name__}")


def _eval_dsl(expression: str, response: dict) -> bool:
    """Basit DSL ifadelerini değerlendir.

    Desteklenen:
        contains(body, "x")
        len(body) > 100
        status_code == 200
    """
    try:
        expr = expression.strip()
        # Değişkenleri değiştir
        body = response.get("body", "")
        headers = response.get("raw_headers", "")
        status_code = response.get("status", 0)
        size = response.get("size", 0)

        # Güvenli eval için sadece belirli fonksiyonlar
        safe_env = {
            "contains": lambda s, sub: sub in s,
            "starts_with": lambda s, sub: s.startswith(sub),
            "ends_with": lambda s, sub: s.endswith(sub),
            "len": len,
            "body": body,
            "headers": headers,
            "header": headers,
            "status_code": status_code,
            "status": status_code,
            "size": size,
            "true": True,
            "false": False,
        }
        # DSL ifadesi güvenli bir AST değerlendiriciyle hesaplanır (eval YOK):
        # yalnızca beyaz-listedeki operatör/fonksiyonlar çalışır, sandbox-kaçış
        # yolları (öznitelik erişimi, indeksleme, lambda, rastgele çağrı)
        # ayrıştırma düzeyinde reddedilir.
        tree = ast.parse(expr, mode="eval")
        return bool(_dsl_eval_node(tree, safe_env))
    except Exception:
        return False


def _extract(extractor: Extractor, response: dict) -> list[str]:
    """Extractor ile response'tan değer çıkar."""
    extracted = []
    target = _get_part(response, extractor.part)

    if extractor.type == "regex":
        for pattern in extractor.regex:
            try:
                matches = re.findall(pattern, target, re.MULTILINE)
                for m in matches:
                    if isinstance(m, tuple):
                        extracted.append(m[extractor.group] if extractor.group < len(m) else m[0])
                    else:
                        extracted.append(m)
            except re.error:
                pass

    elif extractor.type == "kval":
        headers = response.get("headers", {})
        for key in extractor.kval:
            v = headers.get(key.lower())
            if v:
                extracted.append(v)

    return extracted


# ── Scanner ────────────────────────────────────────────────

def scan_target(
    target: str,
    templates: list[Template],
    timeout: float = 10.0,
    progress_cb: Callable[[str, int, int], None] | None = None,
    cancel_token: CancellationToken | None = None,
    severity_filter: list[str] | None = None,
    tags_filter: list[str] | None = None,
) -> ScanResult:
    """
    Hedefe karşı tüm template'leri çalıştır.

    Args:
        target: Hedef URL (örn. https://example.com)
        templates: Template listesi
        timeout: HTTP timeout
        progress_cb: (template_name, current, total) callback
        cancel_token: İptal token'ı
        severity_filter: Sadece belirtilen severity'leri çalıştır
        tags_filter: Sadece bu tag'leri içeren template'leri çalıştır
    """
    start = time.time()
    result = ScanResult(target=target, total_templates=len(templates))

    # Hedefi normalize et
    if not target.startswith(("http://", "https://")):
        target = "http://" + target

    filtered = []
    for tpl in templates:
        if severity_filter and tpl.info.severity not in severity_filter:
            continue
        if tags_filter:
            if not any(tag in tpl.info.tags for tag in tags_filter):
                continue
        filtered.append(tpl)

    result.total_templates = len(filtered)

    # Baseline — var olmayan bir yolun cevabı. Hedef her yolu aynı sayfayla
    # karşılıyorsa (WAF/catch-all), sadece durum koduna bakan template'lerin
    # her taramada "bulundu" dönmesini önler.
    baseline = _probe_baseline(target, timeout) if filtered else None

    for i, tpl in enumerate(filtered, 1):
        if cancel_token and cancel_token.is_cancelled:
            break

        if progress_cb:
            progress_cb(tpl.info.name, i, len(filtered))

        try:
            findings = _run_template(target, tpl, timeout, baseline)
            result.findings.extend(findings)
            result.templates_run += 1
        except Exception as e:
            result.errors.append(f"{tpl.id}: {e}")
            logger.debug("Template hatası %s: %s", tpl.id, e)

    result.duration_s = round(time.time() - start, 2)
    return result


def _run_template(target: str, tpl: Template, timeout: float,
                   baseline: tuple[int, int] | None = None) -> list[TemplateResult]:
    """Bir template'i hedefe karşı çalıştır."""
    findings: list[TemplateResult] = []

    for req in tpl.requests:
        for path in req.path:
            url = _build_url(target, path)
            response = _execute_http(url, req.method, req.headers, req.body,
                                      timeout=timeout, follow_redirects=req.redirects)

            if not req.matchers:
                continue

            # Matcher'ları çalıştır
            matcher_results = []
            matched_names = []
            for m in req.matchers:
                ok = _match(m, response)
                matcher_results.append(ok)
                if ok and m.name:
                    matched_names.append(m.name)

            # Matchers-condition
            if req.matchers_condition == "and":
                template_matched = all(matcher_results)
            else:
                template_matched = any(matcher_results)

            # Yalnızca durum koduna bakan template'ler (word/regex ile
            # doğrulanmamış) — yanıt baseline'dan (var olmayan bir yol)
            # ayırt edilemiyorsa bu bir WAF/catch-all'dır, gerçek bulgu değil.
            if template_matched and baseline and all(m.type == "status" for m in req.matchers):
                same_status = response.get("status", 0) == baseline[0]
                same_size = abs(response.get("size", 0) - baseline[1]) < 50
                if same_status and same_size:
                    template_matched = False

            if template_matched:
                # Extractor çalıştır
                extracted = []
                for e in req.extractors:
                    extracted.extend(_extract(e, response))

                finding = TemplateResult(
                    template_id=tpl.id,
                    template_name=tpl.info.name,
                    severity=tpl.info.severity,
                    matched_at=url,
                    matcher_name=", ".join(matched_names),
                    extracted=extracted,
                    request_line=f"{req.method} {url}",
                    tags=tpl.info.tags,
                    description=tpl.info.description,
                )
                findings.append(finding)

                if req.stop_at_first_match:
                    return findings

    return findings


# ── Statistics ─────────────────────────────────────────────

def template_stats(templates: list[Template]) -> dict:
    """Template koleksiyonunun istatistiklerini döndür."""
    stats = {
        "total": len(templates),
        "by_severity": {},
        "by_tag": {},
    }
    for t in templates:
        sev = t.info.severity
        stats["by_severity"][sev] = stats["by_severity"].get(sev, 0) + 1
        for tag in t.info.tags:
            stats["by_tag"][tag] = stats["by_tag"].get(tag, 0) + 1
    return stats
