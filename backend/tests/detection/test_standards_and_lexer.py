"""Tests for CWE/OWASP standards mapping and lightweight lexer."""

from __future__ import annotations

from app.services.detection.lexer import line_number_at, strip_c_style_comments
from app.services.detection.standards import CATALOG, get_standards_mapping, normalize_vuln_type


EXPECTED_CWES = {
    "sql_injection": "CWE-89",
    "xss": "CWE-79",
    "command_injection": "CWE-78",
    "path_traversal": "CWE-22",
    "hardcoded_secret": "CWE-798",
    "weak_crypto": "CWE-327",
    "insecure_deserialization": "CWE-502",
    "ssrf": "CWE-918",
}


def test_all_eight_categories_have_cwe_and_owasp():
    assert set(EXPECTED_CWES.keys()).issubset(CATALOG.keys())
    for key, cwe in EXPECTED_CWES.items():
        mapping = get_standards_mapping(key)
        assert mapping["cwe"] == cwe
        assert "2025" in mapping["owasp"]
        assert mapping["cert_in"]["provisional"] is True


def test_normalize_vuln_type_aliases():
    assert normalize_vuln_type("CWE-89") == "sql_injection"
    assert normalize_vuln_type("sqli") == "sql_injection"
    assert normalize_vuln_type("cross-site-scripting") == "xss"
    assert normalize_vuln_type("cmd_injection") == "command_injection"
    assert normalize_vuln_type("directory_traversal") == "path_traversal"
    assert normalize_vuln_type("hardcoded_secrets") == "hardcoded_secret"
    assert normalize_vuln_type("weak_cryptography") == "weak_crypto"
    assert normalize_vuln_type("deserialization") == "insecure_deserialization"
    assert normalize_vuln_type("server_side_request_forgery") == "ssrf"
    assert normalize_vuln_type("totally_unknown_bug") is None


def test_strip_c_style_comments_preserves_lines_and_checks_delimiters():
    src = "line1();\n// secret comment\n/* multi\nline */\nconst x = { a: 1 };\n"
    res = strip_c_style_comments(src)
    assert res.delimiter_balanced is True
    assert "secret comment" not in res.code_no_comments
    assert "multi" not in res.code_no_comments
    assert res.code_no_comments.count("\n") == src.count("\n")
    assert line_number_at(res.code_no_comments, res.code_no_comments.index("const x")) == 5

    broken = "function f() {\n  return (1 + 2;\n}\n"
    broken_res = strip_c_style_comments(broken)
    assert broken_res.delimiter_balanced is False
    assert broken_res.unbalanced_detail is not None
