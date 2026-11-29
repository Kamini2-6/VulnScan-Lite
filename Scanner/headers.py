from .models import Check

# header -> (what it protects against, how to fix)
RULES = {
    "content-security-policy": (
        "Mitigates XSS and data injection.",
        "# Nginx\n"
        "add_header Content-Security-Policy \"default-src 'self'\" always;\n\n"
        "# Apache\n"
        "Header always set Content-Security-Policy \"default-src 'self'\"",
    ),
    "x-frame-options": (
        "Prevents clickjacking via iframes.",
        "# Nginx\n"
        "add_header X-Frame-Options \"DENY\" always;\n\n"
        "# Apache\n"
        "Header always set X-Frame-Options \"DENY\"",
    ),
    "strict-transport-security": (
        "Forces HTTPS and blocks protocol downgrade attacks.",
        "# Nginx\n"
        "add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains\" always;\n\n"
        "# Apache\n"
        "Header always set Strict-Transport-Security \"max-age=31536000; includeSubDomains\"",
    ),
}


def run(resp: dict) -> list[Check]:
    present = {k.lower() for k in resp["headers"]}
    out = []
    for name, (why, fix) in RULES.items():
        ok = name in present
        out.append(Check(
            "headers", name, ok,
            10 if ok else -10,
            why if ok else f"Missing. {why}",
            "" if ok else fix,
        ))
    return out