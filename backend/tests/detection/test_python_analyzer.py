"""Tests for Python AST vulnerability detection, secret rules, and safe examples."""

from __future__ import annotations

from app.services.detection import SourceFile, correlate, run_detection
from app.services.detection.python_analyzer import analyze_python
from app.services.detection.secret_rules import scan_secrets


def _types(findings) -> set[str]:
    return {f.vuln_type for f in findings}


def _run_py(code: str, path: str = "app.py"):
    src = SourceFile(path, "python", code)
    res = run_detection([src], use_semgrep=False)
    return correlate(res.findings, {path: code})


# ---------------------------------------------------------------- SQL Injection
def test_sql_injection_vulnerable():
    code = """
import sqlite3

def get_user(user_id):
    conn = sqlite3.connect("app.db")
    cur = conn.cursor()
    query = f"SELECT * FROM users WHERE id = {user_id}"
    cur.execute(query)
    return cur.fetchall()
"""
    findings = _run_py(code)
    sqli = [f for f in findings if f.vuln_type == "sql_injection"]
    assert sqli, "Expected SQL injection finding"
    assert sqli[0].line_start == 8
    assert sqli[0].detection_source == "AST"
    assert sqli[0].severity in {"High", "Critical"}


def test_sql_injection_safe():
    code = """
import sqlite3

def get_user(user_id):
    conn = sqlite3.connect("app.db")
    cur = conn.cursor()
    cur.execute("SELECT * FROM users WHERE id = ?", (user_id,))
    return cur.fetchall()
"""
    findings = _run_py(code)
    assert "sql_injection" not in _types(findings)


# ---------------------------------------------------------------- XSS
def test_xss_vulnerable():
    code = """
from flask import request, render_template_string

def greet():
    name = request.args.get("name", "")
    return render_template_string(f"<h1>Hello {name}</h1>")
"""
    findings = _run_py(code)
    xss = [f for f in findings if f.vuln_type == "xss"]
    assert xss, "Expected XSS finding"
    assert xss[0].line_start == 6


def test_xss_safe():
    code = """
from markupsafe import escape
from flask import request

def greet():
    name = escape(request.args.get("name", ""))
    return f"<h1>Hello {name}</h1>"
"""
    findings = _run_py(code)
    assert "xss" not in _types(findings)


# ---------------------------------------------------------------- Command Injection
def test_command_injection_vulnerable():
    code = """
import os
import subprocess

def ping(host):
    os.system(f"ping -c 1 {host}")
    subprocess.run("echo " + host, shell=True)
"""
    src = SourceFile("ops.py", "python", code)
    raw = analyze_python(src)
    cmdi = [f for f in raw if f.vuln_type == "command_injection"]
    assert len(cmdi) == 2
    assert {f.line_start for f in cmdi} == {6, 7}


def test_command_injection_safe():
    code = """
import subprocess

def ping(host):
    subprocess.run(["ping", "-c", "1", host], shell=False, check=True)
"""
    findings = _run_py(code)
    assert "command_injection" not in _types(findings)


# ---------------------------------------------------------------- Path Traversal
def test_path_traversal_vulnerable():
    code = """
def read_report(filename):
    with open("/var/reports/" + filename, "r") as fh:
        return fh.read()
"""
    findings = _run_py(code)
    pt = [f for f in findings if f.vuln_type == "path_traversal"]
    assert pt, "Expected path traversal finding"
    assert pt[0].line_start == 3


def test_path_traversal_safe_with_guard():
    code = """
from pathlib import Path

BASE = Path("/var/reports").resolve()

def read_report(filename):
    target = (BASE / filename).resolve()
    if not target.is_relative_to(BASE):
        raise ValueError("Invalid path")
    return target.read_text()
"""
    findings = _run_py(code)
    assert "path_traversal" not in _types(findings)


# ---------------------------------------------------------------- Hardcoded Secrets
def test_hardcoded_secrets_vulnerable():
    code = (
        'AWS_KEY = "' + "AKIA" + "IOSFODNN7EXAMPLE" + '"\n'
        'API_TOKEN = "ghp_' + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8" + '"\n'
        'DATABASE_URL = "postgresql://admin:Sup3rS3cret!@db.internal:5432/app"\n'
    )
    src = SourceFile("config.py", "python", code)
    findings = scan_secrets(src)
    assert len(findings) >= 3
    assert all(f.vuln_type == "hardcoded_secret" for f in findings)
    # Never leak raw secret material inside messages or evidence
    for f in findings:
        assert "Sup3rS3cret!" not in f.message
        assert "IOSFODNN7EXAMPLE" not in f.message


def test_hardcoded_secrets_safe():
    code = """
import os

API_KEY = os.environ.get("API_KEY", "")
DB_PASSWORD = os.getenv("DB_PASSWORD")
EXAMPLE_TOKEN = "your_api_key_placeholder"
REDACTED = "[REDACTED_API_KEY]"
"""
    src = SourceFile("config.py", "python", code)
    assert scan_secrets(src) == []


# ---------------------------------------------------------------- Weak Cryptography
def test_weak_crypto_vulnerable():
    code = """
import hashlib
from Crypto.Cipher import AES

digest = hashlib.md5(b"data").hexdigest()
cipher = AES.new(b"0123456789abcdef", AES.MODE_ECB)
"""
    findings = _run_py(code)
    weak = [f for f in findings if f.vuln_type == "weak_crypto"]
    assert len(weak) == 2
    assert {f.line_start for f in weak} == {5, 6}


def test_weak_crypto_safe():
    code = """
import hashlib
import secrets

digest = hashlib.sha256(b"data").hexdigest()
token = secrets.token_urlsafe(32)
"""
    findings = _run_py(code)
    assert "weak_crypto" not in _types(findings)


# ---------------------------------------------------------------- Insecure Deserialization
def test_insecure_deserialization_vulnerable():
    code = """
import pickle
import yaml

def load_data(payload):
    obj = pickle.loads(payload)
    cfg = yaml.load(payload)
    return obj, cfg
"""
    findings = _run_py(code)
    deser = [f for f in findings if f.vuln_type == "insecure_deserialization"]
    assert len(deser) == 2
    assert {f.line_start for f in deser} == {6, 7}


def test_insecure_deserialization_safe():
    code = """
import json
import yaml

def load_data(payload):
    obj = json.loads(payload)
    cfg = yaml.load(payload, Loader=yaml.SafeLoader)
    return obj, cfg
"""
    findings = _run_py(code)
    assert "insecure_deserialization" not in _types(findings)


# ---------------------------------------------------------------- SSRF
def test_ssrf_vulnerable():
    code = """
import requests

def fetch(url):
    return requests.get(url, timeout=5)
"""
    findings = _run_py(code)
    ssrf = [f for f in findings if f.vuln_type == "ssrf"]
    assert ssrf, "Expected SSRF finding"
    assert ssrf[0].line_start == 5


def test_ssrf_safe_constant_url_and_allowlist():
    code = """
import requests
from urllib.parse import urlparse

ALLOWED_HOSTS = {"api.example.com"}

def fetch_safe(url):
    parsed = urlparse(url)
    if parsed.hostname not in ALLOWED_HOSTS:
        raise ValueError("Host not allowed")
    return requests.get(url, timeout=5)

def health():
    return requests.get("https://status.example.com/health", timeout=5)
"""
    findings = _run_py(code)
    assert "ssrf" not in _types(findings)


def test_syntax_error_does_not_crash_python_analyzer():
    src = SourceFile("broken.py", "python", "def oops(:\n    pass\n")
    assert analyze_python(src) == []
