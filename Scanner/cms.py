import re
from bs4 import BeautifulSoup
from .models import Check

# Minimum versions treated as "supported". Review and update periodically.
MIN_SUPPORTED = {"WordPress": (6, 4), "Drupal": (10, 2), "Joomla": (5, 0)}

HTML_HINTS = {
    "WordPress": ("/wp-content/", "/wp-includes/"),
    "Drupal": ("/sites/default/files", "Drupal.settings"),
    "Joomla": ("/media/jui/", "/components/com_"),
}


def _version(text):
    m = re.search(r"(\d+)\.(\d+)", text or "")
    return (int(m.group(1)), int(m.group(2))) if m else None


def run(resp: dict) -> list[Check]:
    soup = BeautifulSoup(resp["body"], "html.parser")
    gen = soup.find("meta", attrs={"name": re.compile("^generator$", re.I)})
    gen_text = gen.get("content", "") if gen else ""
    powered = next((v for k, v in resp["headers"].items()
                    if k.lower() == "x-powered-by"), "")

    cms = next((n for n in MIN_SUPPORTED if n.lower() in gen_text.lower()), None)
    if not cms:
        cms = next((n for n, hints in HTML_HINTS.items()
                    if any(h in resp["body"] for h in hints)), None)

    out = []
    if not cms:
        out.append(Check("cms", "cms_detected", True, 0,
                         "No known CMS fingerprint found."))
    else:
        v = _version(gen_text)
        if v is None:
            out.append(Check("cms", "cms_version_hidden", True, 5,
                             f"{cms} detected; version not disclosed."))
        else:
            outdated = v < MIN_SUPPORTED[cms]
            out.append(Check(
                "cms", "cms_up_to_date", not outdated, -15 if outdated else 5,
                f"{cms} {v[0]}.{v[1]} detected.",
                f"Update {cms} core, plugins and themes to the latest release."
                if outdated else ""))
            out.append(Check(
                "cms", "cms_version_disclosed", False, -5,
                "Generator meta tag reveals the exact version.",
                "WordPress: add to functions.php\n"
                "remove_action('wp_head', 'wp_generator');"))

    if powered:
        out.append(Check(
            "cms", "x_powered_by", False, -5,
            f"X-Powered-By header leaks stack info: {powered}.",
            "# Nginx\nproxy_hide_header X-Powered-By;\n\n# PHP (php.ini)\nexpose_php = Off"))
    return out