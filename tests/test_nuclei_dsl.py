"""core/nuclei_engine.py — güvenli DSL değerlendiricisi (_eval_dsl / _dsl_eval_node).

İki şeyi doğrular:
  1. Meşru DSL ifadeleri eskisiyle aynı sonucu verir (davranış korunur).
  2. Sandbox-kaçış denemeleri (öznitelik erişimi, dunder, rastgele çağrı, lambda,
     indeksleme, comprehension) ayrıştırma düzeyinde reddedilir — çökme değil, False.
"""

import ast

import pytest

from core.nuclei_engine import _dsl_eval_node, _eval_dsl

BODY = "<!DOCTYPE html><html>admin panel v1.2</html>"


def _resp(status=200, body=BODY, headers="Server: nginx\r\n"):
    return {"status": status, "body": body, "raw_headers": headers, "size": len(body)}


class TestLegitimateDSL:
    @pytest.mark.parametrize("expr,expected", [
        ("status_code == 200", True),
        ("status_code == 404", False),
        ("status == 200", True),               # alias
        ("status_code != 404", True),
        ('contains(body, "admin")', True),
        ('contains(body, "yoktur")', False),
        ('starts_with(body, "<!")', True),
        ('ends_with(body, "</html>")', True),
        ("len(body) > 5", True),
        ("len(body) < 5", False),
        ("size > 0", True),
        ('status_code == 200 and contains(body, "admin")', True),
        ('status_code == 404 or contains(body, "admin")', True),
        ('not contains(body, "yoktur")', True),
        ("status_code in [200, 301, 302]", True),
        ("status_code in [301, 302]", False),
        ("true", True),
        ("false", False),
        ('contains(headers, "nginx")', True),
    ])
    def test_expressions(self, expr, expected):
        assert _eval_dsl(expr, _resp()) is expected

    def test_boolop_returns_bool_not_value(self):
        # _eval_dsl bool()'a sarar; kısa-devre doğru değeri seçse de sonuç bool olmalı.
        assert _eval_dsl('contains(body, "admin") and status_code == 200', _resp()) is True

    def test_syntax_error_is_false(self):
        assert _eval_dsl("status_code ==", _resp()) is False


class TestSandboxEscapesBlocked:
    @pytest.mark.parametrize("expr", [
        "().__class__",
        "().__class__.__bases__[0].__subclasses__()",
        'body.__class__.__mro__',
        '__import__("os")',
        '__import__("os").system("echo hi")',
        'open("/etc/passwd")',
        "len.__globals__",
        "(lambda: 1)()",
        "body[0]",
        "[c for c in body]",
        'getattr(body, "upper")()',
        "eval('1')",
    ])
    def test_escape_attempts_return_false(self, expr):
        # _eval_dsl bunların hiçbirini çalıştırmamalı; güvenli şekilde False döner.
        assert _eval_dsl(expr, _resp()) is False

    @pytest.mark.parametrize("expr", [
        "().__class__",
        "body.upper()",
        "body[0]",
        '__import__("os")',
        "(lambda: 1)()",
    ])
    def test_node_walker_raises_on_disallowed(self, expr):
        # Reddin gerçekten ayrıştırma düzeyinde olduğunu kanıtla (sessiz True değil).
        tree = ast.parse(expr, mode="eval")
        with pytest.raises((ValueError, TypeError)):
            _dsl_eval_node(tree, {"body": BODY})

    def test_attribute_access_never_reaches_object(self):
        # Zararlı bir ortam değişkeni olsa bile öznitelik erişimi engellenir.
        tree = ast.parse("x.__class__", mode="eval")
        with pytest.raises(ValueError):
            _dsl_eval_node(tree, {"x": object()})
