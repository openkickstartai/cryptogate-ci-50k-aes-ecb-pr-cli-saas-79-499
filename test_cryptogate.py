"""Tests for CryptoGate cryptographic misuse detection engine."""
import json
from cryptogate import scan_content, to_sarif, compliance_report, format_text, RULES


def test_ecb_mode_detection():
    code = 'cipher = AES.new(key, AES.MODE_ECB)'
    findings = scan_content(code, "crypto.py")
    assert len(findings) >= 1
    assert findings[0]["rule_id"] == "CG001"
    assert findings[0]["severity"] == "critical"
    assert findings[0]["cwe"] == "CWE-327"


def test_ecb_java_detection():
    code = 'Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding");'
    findings = scan_content(code, "Crypto.java")
    assert any(f["rule_id"] == "CG001" for f in findings)


def test_md5_detection():
    code = 'digest = hashlib.md5(password.encode()).hexdigest()'
    findings = scan_content(code, "auth.py")
    assert len(findings) >= 1
    assert findings[0]["rule_id"] == "CG002"
    assert findings[0]["severity"] == "high"


def test_sha1_detection():
    code = 'h = hashlib.sha1(data).digest()'
    findings = scan_content(code, "hash.py")
    assert any(f["rule_id"] == "CG003" for f in findings)


def test_hardcoded_key_detection():
    code = 'secret_key = "my_super_secret_key_12345678"'
    findings = scan_content(code, "config.py")
    assert any(f["rule_id"] == "CG004" for f in findings)
    assert any(f["severity"] == "critical" for f in findings)


def test_private_key_pem():
    code = 'key = "-----BEGIN RSA PRIVATE KEY-----"'
    findings = scan_content(code, "deploy.py")
    assert any(f["rule_id"] == "CG004" for f in findings)


def test_insecure_random_detection():
    code = 'token = random.random()'
    findings = scan_content(code, "auth.py")
    assert any(f["rule_id"] == "CG005" for f in findings)


def test_math_random_js():
    code = 'const id = Math.random().toString(36);'
    findings = scan_content(code, "utils.js")
    assert any(f["rule_id"] == "CG005" for f in findings)


def test_weak_rsa_key():
    code = 'key = RSA.generate(1024)'
    findings = scan_content(code, "keys.py")
    assert any(f["rule_id"] == "CG006" for f in findings)


def test_des_detection():
    code = 'cipher = DES.new(key, DES.MODE_CBC)'
    findings = scan_content(code, "legacy.py")
    assert any(f["rule_id"] == "CG007" for f in findings)


def test_hardcoded_iv():
    code = 'iv = b"0000000000000000"'
    findings = scan_content(code, "enc.py")
    assert any(f["rule_id"] == "CG008" for f in findings)


def test_jwt_none_algorithm():
    code = 'data = jwt.decode(token, algorithms=["none"])'
    findings = scan_content(code, "auth.py")
    assert any(f["rule_id"] == "CG009" for f in findings)


def test_tls_verify_disabled():
    code = 'resp = requests.get(url, verify=False)'
    findings = scan_content(code, "api.py")
    assert any(f["rule_id"] == "CG010" for f in findings)


def test_go_tls_skip_verify():
    code = 'TLSClientConfig: &tls.Config{InsecureSkipVerify: true}'
    findings = scan_content(code, "client.go")
    assert any(f["rule_id"] == "CG010" for f in findings)


def test_clean_code_no_findings():
    code = 'result = hashlib.sha256(data).hexdigest()\nkey = os.environ["SECRET_KEY"]\ntoken = secrets.token_hex(32)'
    findings = scan_content(code, "safe.py")
    assert len(findings) == 0


def test_comment_lines_skipped():
    code = '# hashlib.md5(data)\n// random.random()\n/* verify=False */'
    findings = scan_content(code, "commented.py")
    assert len(findings) == 0


def test_multiple_issues_single_file():
    code = 'h = hashlib.md5(x)\ncipher = AES.new(k, AES.MODE_ECB)\nr = random.random()'
    findings = scan_content(code, "bad.py")
    rule_ids = {f["rule_id"] for f in findings}
    assert "CG001" in rule_ids
    assert "CG002" in rule_ids
    assert "CG005" in rule_ids


def test_sarif_output_structure():
    findings = scan_content('h = hashlib.md5(x)', "t.py")
    sarif = to_sarif(findings)
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"]) == 1
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "CryptoGate"
    assert len(sarif["runs"][0]["results"]) >= 1
    result = sarif["runs"][0]["results"][0]
    assert "ruleId" in result
    assert "locations" in result


def test_compliance_report_pass():
    findings = scan_content('x = hashlib.sha256(d).hexdigest()', "ok.py")
    report = compliance_report(findings, "ok.py")
    assert report["pass"] is True
    assert report["total"] == 0


def test_compliance_report_fail():
    findings = scan_content('c = AES.new(k, AES.MODE_ECB)', "bad.py")
    report = compliance_report(findings, "bad.py")
    assert report["pass"] is False
    assert report["total"] >= 1
    assert report["by_severity"]["critical"] >= 1


def test_format_text_clean():
    output = format_text([])
    assert "No cryptographic issues" in output


def test_format_text_with_findings():
    findings = scan_content('r = random.random()', "t.py")
    output = format_text(findings)
    assert "CG005" in output
    assert "issue(s) found" in output


def test_line_numbers_correct():
    code = 'safe_line = 1\nh = hashlib.md5(x)\nanother = 3'
    findings = scan_content(code, "t.py")
    assert findings[0]["line"] == 2


def test_all_rules_have_required_fields():
    required = {"id", "name", "sev", "cwe", "desc", "pat", "fix"}
    for rule in RULES:
        for field in required:
            assert field in rule, f"Rule {rule.get('id', '?')} missing {field}"
        assert len(rule["pat"]) >= 1
        assert rule["sev"] in ("critical", "high", "medium", "low")
