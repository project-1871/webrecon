# WebRecon

**Automated web reconnaissance and vulnerability reporting tool with a GTK4 GUI.**

WebRecon automates the full technology fingerprinting and CVE lookup workflow from a single GUI window. Enter a URL, hit Scan — it handles everything and generates a clean HTML + PDF report.

---

## What It Does

| Phase | Action |
|---|---|
| 1 | Fetches HTTP response headers — reads `Server`, `X-Powered-By`, `X-Generator`, CDN signals |
| 2 | Runs `whatweb` + deep header/body analysis — detects CMS, frameworks, languages, CDNs |
| 3 | Queries the [NVD API](https://nvd.nist.gov) for CVEs on every detected technology |
| 4 | Runs CMS-specific probes (WordPress user enumeration, xmlrpc.php, Drupal CHANGELOG, etc.) |
| 5 | Audits security headers — CSP, HSTS, X-Frame-Options, and more |
| 6 | Generates an HTML report (opens in Firefox) + PDF |

---

## Requirements

- **OS:** Linux (tested on Arch Linux)
- **Python:** 3.10+
- **System packages:** `whatweb`, `firefox`
- **Python packages:** see `requirements.txt`

---

## Install

**1. Install system dependencies (Arch Linux):**
```bash
sudo pacman -S whatweb firefox
```

For Debian/Ubuntu:
```bash
sudo apt install whatweb firefox
```

**2. Clone the repo:**
```bash
git clone https://github.com/YOUR_USERNAME/webrecon.git
cd webrecon
```

**3. Run the installer:**
```bash
bash install.sh
```

This installs all Python dependencies automatically.

---

## Usage

```bash
python3 webrecon.py
```

1. Enter a target URL in the input box
2. Press **Enter** or click **Scan**
3. Watch the 6 phase indicators and live log
4. When complete, click **Open Report in Firefox**

Reports are saved to `reports/` as `report_<domain>_<timestamp>.html` and `.pdf`.

---

## Speed Up CVE Lookup (Recommended)

Without an API key, NVD rate-limits to ~6.5s per technology lookup.
With a free key it drops to ~1-2s per tech.

**Get a free key:** https://nvd.nist.gov/developers/request-an-api-key

**Set it permanently:**
```bash
echo 'export NVD_API_KEY=your-key-here' >> ~/.bashrc
source ~/.bashrc
```

---

## What Gets Detected

**Technologies:**
- CMS: WordPress, Drupal, Joomla, Magento, Shopify
- Web Servers: Apache, Nginx, IIS, LiteSpeed
- Languages: PHP, Python, Ruby, Java, ASP.NET, Node.js
- Frameworks: React, Vue, Angular, Next.js, jQuery, Bootstrap, Laravel, Django
- CDN: Cloudflare, Fastly, Akamai, AWS CloudFront

**CMS Probes (if CMS detected):**

WordPress:
- `/wp-json/wp/v2/users` — user enumeration (extracts usernames if exposed)
- `/xmlrpc.php` — XML-RPC brute-force vector
- `/wp-login.php`, `/wp-content/plugins/`, `/wp-content/uploads/`

Drupal:
- `/CHANGELOG.txt` — version disclosure
- `/user/login`, `/admin/`

Joomla:
- `/administrator/` — admin panel
- `/README.txt` — version disclosure

**Security Headers Checked:**

| Header | Risk if Missing |
|---|---|
| `Strict-Transport-Security` | HIGH — HTTP downgrade attacks |
| `Content-Security-Policy` | HIGH — XSS unrestricted |
| `X-Frame-Options` | MEDIUM — Clickjacking |
| `X-Content-Type-Options` | LOW — MIME confusion |
| `Referrer-Policy` | LOW — URL leakage |
| `Permissions-Policy` | LOW — Full browser feature access |

---

## Report Contents

The generated report includes 8 sections:

1. **Technology Stack** — full table with CVE counts per tech
2. **CVE Findings** — grouped by technology, with CVSS score, severity, description, NVD link
3. **Security Headers Audit** — present/missing with risk level and current values
4. **CMS-Specific Findings** — endpoint probes with severity and extracted details
5. **Raw HTTP Headers** — complete response headers
6. **Attack Surface Summary** — per-technology next steps and Exploit-DB links
7. **Google Dorks** — auto-generated for the target, clickable to search
8. **Reference Databases** — NVD, Exploit-DB, WPScan, Shodan, SecurityTrails

---

## File Structure

```
webrecon/
├── webrecon.py      GTK4 GUI — entry point
├── scanner.py       Scanning backend (5 phases)
├── report.py        HTML + PDF report generator
├── template.html    Jinja2 report template (dark theme)
├── requirements.txt Python dependencies
├── install.sh       One-time installer
├── LICENSE
└── README.md
```

---

## Legal Notice

**Only use this tool against targets you own or have explicit written permission to test.**

Technology fingerprinting by visiting a public website is legal. Actively exploiting vulnerabilities without permission is illegal under the Computer Fraud and Abuse Act (US), Computer Misuse Act (UK), and equivalent laws worldwide.

For safe practice environments: [DVWA](https://github.com/digininja/DVWA) · [Juice Shop](https://github.com/juice-shop/juice-shop) · [TryHackMe](https://tryhackme.com) · [HackTheBox](https://hackthebox.com) · [PortSwigger Web Academy](https://portswigger.net/web-security)

---

## License

MIT — see [LICENSE](LICENSE)
