from scanner import headers, cms
from scanner.grader import grade


def fake_resp(hdrs, body=""):
    return {"url": "https://example.test", "headers": hdrs, "body": body}


def test_all_headers_present_scores_high():
    r = fake_resp(
        {
            "Content-Security-Policy": "x",
            "X-Frame-Options": "DENY",
            "Strict-Transport-Security": "max-age=1",
        }
    )
    assert all(c.passed for c in headers.run(r))


def test_missing_headers_fail():
    checks = headers.run(fake_resp({}))
    assert all(not c.passed for c in checks)
    assert all(c.fix for c in checks)


def test_outdated_wordpress_detected():
    body = (
        '<meta name="generator" content="WordPress 5.8"><link href="/wp-content/a.css">'
    )
    failed = [c.name for c in cms.run(fake_resp({}, body)) if not c.passed]
    assert "cms_up_to_date" in failed


def test_grade_is_bounded():
    result = grade(headers.run(fake_resp({})))
    assert 0 <= result["score"] <= 100
