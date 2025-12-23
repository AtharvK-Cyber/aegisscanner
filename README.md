<div align="center">
  <h1>🛡️ AegisScanner</h1>
  <p><b>Professional Web Application Vulnerability Scanner & Dashboard</b></p>
  <p><i>Automated Security Intelligence for DevSecOps and Penetration Testers</i></p>
</div>

---

### 🚀 Overview
<p>
  <strong>AegisScanner</strong> is a professional, modern web application vulnerability scanner. It enables users to launch automated security scans, monitor real-time dashboards, analyze grouped findings, and generate executive-grade HTML reports mapped to the <strong>XSS, CSRF, SQLI, OWASP Top 10</strong>.
</p>



### ✨ Core Features
<table>
  <tr>
    <td><b>🔍 Automated Scanning</b></td>
    <td>Recon, technology detection, WAF detection, and vulnerability checks.</td>
  </tr>
  <tr>
    <td><b>📊 Modern Dashboard</b></td>
    <td>Real-time stats, global threat maps, and attack vector breakdowns.</td>
  </tr>
  <tr>
    <td><b>🛡️ OWASP Mapping</b></td>
    <td>Findings are automatically mapped to the latest OWASP Top 10 categories.</td>
  </tr>
  <tr>
    <td><b>📄 Professional Reports</b></td>
    <td>Exportable HTML reports with executive summaries and technical details.</td>
  </tr>
</table>

---

### 🔄 Workflow
<ol>
  <li><strong>Start a Scan:</strong> Launch a new scan from the central dashboard.</li>
  <li><strong>Scan Process:</strong> Engine performs recon, tech detection, and vulnerability checks.</li>
  <li><strong>View Results:</strong> Findings are categorized and mapped to security frameworks.</li>
  <li><strong>Reporting:</strong> Monitor real-time stats and export executive-grade reports.</li>
</ol>

---

### 📂 Project Structure
<pre>
[app.py]
[requirements.txt]
core/
    recon.py
    tech_detect.py
    waf_detect.py
    vuln_scanner.py
logs/
reports/
static/
    [styles.css]
templates/
    [dashboard.html]
    [report.html]
    index.html
    results.html
    landing.html
</pre>

---


<b>Dashboard View</b>


<img width="1898" height="966" alt="image" src="https://github.com/user-attachments/assets/6fdad387-fccc-4108-a9ce-80666f82afa9" />

### 💻 Installation
```bash
# 1. Clone the repository
git clone https://github.com/AtharvK-Cyber/aegisscanner.git

# 2. Enter directory and install
cd aegisscanner
pip install -r requirements.txt

# 3. Run
python3 app.py



