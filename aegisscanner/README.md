<<<<<<< HEAD
# aegisscanner
=======
# AegisScanner

AegisScanner is a professional Python-based Automated Web Application Vulnerability Scanner with a cyber-security theme. It performs reconnaissance, technology and WAF detection, vulnerability scanning (OWASP Top 10 and custom checks), severity classification, and generates formal HTML reports.

## Features
- Reconnaissance (IP, server, directories, ports)
- Technology & WAF detection (builtwith, whatweb, wafw00f)
- OWASP Top 10 vulnerability checks (automatable)
- Custom vulnerability checks (XSS, SQLi, CSRF, etc.)
- Severity classification (CVSS-like)
- Evidence logging and HTML reporting
- Flask web dashboard

## Usage
1. Install dependencies:
   - `pip install -r requirements.txt`
   - Install external tools: `nmap`, `whatweb`, `wafw00f`, `builtwith`
2. Run the app:
   - `python app.py`
3. Open your browser at `http://localhost:5000`

## Folder Structure
```
app.py
core/
    __init__.py
    recon.py
    tech_detect.py
    waf_detect.py
    vuln_scanner.py
    severity.py
logs/
reports/
static/
    styles.css
templates/
    index.html
    report.html
    results.html
```

## Legal Notice
AegisScanner is for educational and authorized security testing only. Do not use against systems without explicit permission.
>>>>>>> 468a986 (Initial commit)
