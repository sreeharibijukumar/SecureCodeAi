"""Tests for Java and JavaScript pattern-based vulnerability detection."""

from __future__ import annotations

from app.services.detection import SourceFile
from app.services.detection.pattern_rules import analyze_patterns


def _vuln_types(lang: str, code: str, path: str = "Sample.ext") -> set[str]:
    findings, _ = analyze_patterns(SourceFile(path, lang, code))
    return {f.vuln_type for f in findings}


def test_java_sql_injection_vulnerable_and_safe():
    vuln = """
    String q = "SELECT * FROM users WHERE name = '" + username + "'";
    stmt.executeQuery("SELECT * FROM users WHERE id = " + id);
    """
    safe = """
    PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE id = ?");
    ps.setString(1, id);
    ps.executeQuery();
    """
    assert "sql_injection" in _vuln_types("java", vuln, "UserDao.java")
    assert "sql_injection" not in _vuln_types("java", safe, "SafeDao.java")


def test_java_xss_command_path_crypto_deser_ssrf():
    code = """
    response.getWriter().println("<h1>" + request.getParameter("name"));
    Runtime.getRuntime().exec(cmd);
    new File("/data/" + userPath);
    MessageDigest.getInstance("MD5");
    Cipher.getInstance("AES/ECB/PKCS5Padding");
    ObjectInputStream ois = new ObjectInputStream(in);
    Object obj = ois.readObject();
    new URL(request.getParameter("target")).openConnection();
    """
    found = _vuln_types("java", code, "VulnServlet.java")
    assert {
        "xss",
        "command_injection",
        "path_traversal",
        "weak_crypto",
        "insecure_deserialization",
        "ssrf",
    }.issubset(found)


def test_java_comments_ignored():
    code = """
    // stmt.executeQuery("SELECT * FROM users WHERE id = " + id);
    /* MessageDigest.getInstance("MD5"); */
    PreparedStatement ps = conn.prepareStatement("SELECT 1");
    """
    assert _vuln_types("java", code, "Comments.java") == set()


def test_js_vulnerabilities_detected():
    code = """
    db.query(`SELECT * FROM users WHERE id = ${req.params.id}`);
    el.innerHTML = userHtml;
    child_process.exec(`ls ${folder}`);
    fs.readFile(req.query.file, cb);
    crypto.createHash("sha1");
    yaml.load(input);
    fetch(req.query.url);
    """
    found = _vuln_types("javascript", code, "server.js")
    assert {
        "sql_injection",
        "xss",
        "command_injection",
        "path_traversal",
        "weak_crypto",
        "insecure_deserialization",
        "ssrf",
    }.issubset(found)


def test_js_safe_patterns():
    code = """
    db.query("SELECT * FROM users WHERE id = $1", [userId]);
    el.textContent = userText;
    crypto.createHash("sha256");
    JSON.parse(input);
    """
    assert _vuln_types("javascript", code, "safe.js") == set()
