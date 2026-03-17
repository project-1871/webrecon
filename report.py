"""
report.py — WebRecon report generator
Produces an HTML report (via Jinja2) and optionally a PDF (via WeasyPrint).
"""

import os
from datetime import datetime
from urllib.parse import urlparse

from jinja2 import Template


TEMPLATE_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "template.html")


def generate_report(results: dict, output_dir: str) -> tuple:
    """
    Generate HTML + PDF report.
    Returns (html_path, pdf_path)  — pdf_path is None if WeasyPrint is unavailable.
    """
    os.makedirs(output_dir, exist_ok=True)

    with open(TEMPLATE_PATH) as f:
        tmpl = Template(f.read())

    # ── Summary stats ──────────────────────────────────────────────────────
    cves_all    = [c for lst in results.get("cves", {}).values()
                       if isinstance(lst, list) for c in lst]
    total_cves  = len(cves_all)
    critical_c  = sum(1 for c in cves_all if _score(c) >= 9.0)
    high_c      = sum(1 for c in cves_all if 7.0 <= _score(c) < 9.0)
    medium_c    = sum(1 for c in cves_all if 4.0 <= _score(c) < 7.0)
    missing_h   = sum(1 for h in results.get("security_headers", {}).get("checks", [])
                       if not h["present"])

    # ── Google Dorks ───────────────────────────────────────────────────────
    tech_names  = [t["name"].lower() for t in results.get("techs", [])]
    target_host = urlparse(results["url"]).netloc
    dorks       = _build_dorks(target_host, tech_names)

    html = tmpl.render(
        results     = results,
        total_cves  = total_cves,
        critical_c  = critical_c,
        high_c      = high_c,
        medium_c    = medium_c,
        missing_h   = missing_h,
        gen_time    = datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        target_host = target_host,
        dorks       = dorks,
    )

    # ── Output file names ──────────────────────────────────────────────────
    safe_host  = target_host.replace(":", "_").replace("/", "_")
    timestamp  = datetime.now().strftime("%Y%m%d_%H%M%S")
    base       = f"report_{safe_host}_{timestamp}"
    html_path  = os.path.join(output_dir, base + ".html")
    pdf_path   = os.path.join(output_dir, base + ".pdf")

    with open(html_path, "w", encoding="utf-8") as f:
        f.write(html)

    # ── PDF via WeasyPrint (optional) ──────────────────────────────────────
    try:
        from weasyprint import HTML as WP_HTML
        WP_HTML(filename=html_path).write_pdf(pdf_path)
    except Exception:
        pdf_path = None

    return html_path, pdf_path


# ── Helpers ────────────────────────────────────────────────────────────────

def _score(cve: dict) -> float:
    s = cve.get("score")
    try:
        return float(s) if s is not None else 0.0
    except (TypeError, ValueError):
        return 0.0


def _build_dorks(host: str, tech_names: list) -> list:
    dorks = [
        {"desc": "Exposed directory listings",    "dork": f'site:{host} "index of"'},
        {"desc": "PHP source files",              "dork": f'site:{host} filetype:php'},
        {"desc": "Log files",                     "dork": f'site:{host} filetype:log'},
        {"desc": "Config / env files",            "dork": f'site:{host} filetype:env OR filetype:conf'},
        {"desc": "SQL/database dumps",            "dork": f'site:{host} filetype:sql'},
        {"desc": "Backup files",                  "dork": f'site:{host} filetype:bak OR filetype:backup'},
    ]

    if any("wordpress" in n for n in tech_names):
        dorks += [
            {"desc": "WordPress admin panel",    "dork": f'site:{host} inurl:wp-admin'},
            {"desc": "WordPress login",          "dork": f'site:{host} inurl:wp-login'},
            {"desc": "WP content directory",     "dork": f'site:{host} inurl:wp-content'},
            {"desc": "WP plugin directory",      "dork": f'site:{host} "index of" "wp-content/plugins"'},
        ]
    if any("drupal" in n for n in tech_names):
        dorks += [
            {"desc": "Drupal admin",             "dork": f'site:{host} inurl:/admin'},
            {"desc": "Drupal files directory",   "dork": f'site:{host} inurl:/sites/default/files'},
        ]
    if any("joomla" in n for n in tech_names):
        dorks += [
            {"desc": "Joomla administrator",     "dork": f'site:{host} inurl:/administrator'},
        ]

    return dorks
