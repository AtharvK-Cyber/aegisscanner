
# --- All imports and app initialization at the top ---
import os
import logging
import glob
import json
from datetime import datetime, datetime as dt
from flask import Flask, render_template, request, send_file, redirect, url_for
from flask_wtf import FlaskForm, CSRFProtect
from wtforms import StringField
from wtforms.validators import DataRequired, URL
from core.recon import recon_summary
from core.tech_detect import detect_technologies
from core.waf_detect import detect_waf
from core.vuln_scanner import scan_vulnerabilities
from collections import defaultdict, Counter

# Ensure logs and reports directories exist
os.makedirs('logs', exist_ok=True)
os.makedirs('reports', exist_ok=True)

# Logging setup
logging.basicConfig(filename='logs/scan.log', level=logging.INFO, format='%(asctime)s %(levelname)s %(message)s')

app = Flask(__name__)
app.config['SECRET_KEY'] = os.environ.get('AEGIS_SECRET_KEY', 'change-this-key')
csrf = CSRFProtect(app)

SCAN_RESULTS = {}

# --- Helper Functions ---
OWASP_TOP_10_2021 = [
	{"id": "A01", "category": "Broken Access Control"},
	{"id": "A02", "category": "Cryptographic Failures"},
	{"id": "A03", "category": "Injection"},
	{"id": "A04", "category": "Insecure Design"},
	{"id": "A05", "category": "Security Misconfiguration"},
	{"id": "A06", "category": "Vulnerable and Outdated Components"},
	{"id": "A07", "category": "Identification and Authentication Failures"},
	{"id": "A08", "category": "Software and Data Integrity Failures"},
	{"id": "A09", "category": "Security Logging and Monitoring Failures"},
	{"id": "A10", "category": "Server-Side Request Forgery (SSRF)"},
]

def load_all_scans():
	scan_files = sorted(glob.glob('reports/raw_results_*.json'), reverse=True)
	scans = []
	for f in scan_files:
		try:
			with open(f) as jf:
				data = json.load(jf)
			scan_id = f.split('_')[-1].split('.')[0]
			sev_counts = count_severity(data.get('vulnerabilities', []))
			scans.append({
				'id': scan_id,
				'target': data.get('target_url', ''),
				'date': data.get('scan_time', '')[:19].replace('T', ' '),
				'critical': sev_counts.get('Critical', 0),
				'high': sev_counts.get('High', 0),
				'medium': sev_counts.get('Medium', 0),
				'low': sev_counts.get('Low', 0),
				'raw': data
			})
		except Exception:
			continue
	return scans

def group_vulnerabilities(vulns):
	grouped = {}
	for v in vulns:
		key = (v.get('name'), v.get('owasp_id'), v.get('severity'), v.get('remediation'))
		if key not in grouped:
			grouped[key] = {
				'name': v.get('name'),
				'severity': v.get('severity'),
				'owasp_category': v.get('owasp_id', 'Informational'),
				'description': v.get('description', ''),
				'impact': '',
				'recommendation': v.get('remediation', ''),
				'affected_urls': set(),
				'affected_service': v.get('service', ''),
				'evidence': [],
			}
		grouped[key]['affected_urls'].add(v.get('url', ''))
		ev = v.get('evidence')
		if isinstance(ev, list):
			grouped[key]['evidence'].extend(ev)
		elif ev:
			grouped[key]['evidence'].append(ev)
		if v.get('payload') and v.get('payload') not in grouped[key]['evidence']:
			grouped[key]['evidence'].append(v.get('payload'))
	for g in grouped.values():
		g['affected_urls'] = list(g['affected_urls'])
	return list(grouped.values())

def build_owasp_matrix(vulns):
	found = set(v.get('owasp_id') for v in vulns if v.get('owasp_id'))
	matrix = []
	for item in OWASP_TOP_10_2021:
		status = 'Detected' if item['id'] in found else 'Not Detected'
		matrix.append({
			'owasp_id': item['id'],
			'category': item['category'],
			'status': status
		})
	return matrix

def count_severity(vulns):
	sev_counter = Counter(v.get('severity', 'Informational') for v in vulns)
	return {
		'Critical': sev_counter.get('Critical', 0),
		'High': sev_counter.get('High', 0),
		'Medium': sev_counter.get('Medium', 0),
		'Low': sev_counter.get('Low', 0)
	}

def get_risk_posture(sev_counts):
	if sev_counts['Critical'] > 0:
		return 'Critical'
	elif sev_counts['High'] > 0:
		return 'High'
	elif sev_counts['Medium'] > 0:
		return 'Medium'
	elif sev_counts['Low'] > 0:
		return 'Low'
	else:
		return 'No significant risks detected'

def get_exec_summary(target_url, sev_counts):
	total = sum(sev_counts.values())
	if total == 0:
		return f"AegisScanner performed an automated security assessment of {target_url}. No significant vulnerabilities were detected. The application appears to have a strong security posture."
	return (
		f"AegisScanner performed an automated security assessment of {target_url}. "
		f"A total of {total} vulnerabilities were identified: "
		f"{sev_counts['Critical']} Critical, {sev_counts['High']} High, {sev_counts['Medium']} Medium, and {sev_counts['Low']} Low. "
		"Immediate attention is recommended for Critical and High findings."
	)

def get_general_recommendations():
	return [
		"Implement a secure SDLC and regular code reviews.",
		"Keep all software and dependencies up to date.",
		"Enforce strong authentication and session management.",
		"Apply least privilege and proper access controls.",
		"Enable and configure all relevant security headers.",
		"Use HTTPS and enable HSTS.",
		"Monitor logs and set up alerting for suspicious activity.",
		"Perform regular vulnerability assessments and penetration tests."
	]

def build_report_context(result):
	vulns = result.get('vulnerabilities', [])
	grouped = group_vulnerabilities(vulns)
	sev_counts = count_severity(vulns)
	owasp_matrix = build_owasp_matrix(vulns)
	risk_posture = get_risk_posture(sev_counts)
	exec_summary = get_exec_summary(result.get('target_url'), sev_counts)
	general_recommendations = get_general_recommendations()
	for finding in grouped:
		if 'SQL Injection' in finding['name']:
			finding['impact'] = 'Allows attackers to execute arbitrary SQL queries, potentially leading to data breach or full system compromise.'
			finding['description'] = 'SQL injection occurs when user input is unsafely included in SQL queries.'
		elif 'XSS' in finding['name']:
			finding['impact'] = 'May allow attackers to execute scripts in the victim’s browser, leading to session hijacking or defacement.'
			finding['description'] = 'Reflected XSS occurs when user input is immediately returned by the application without proper sanitization.'
		elif 'Insecure Transport' in finding['name']:
			finding['impact'] = 'Sensitive data can be intercepted by attackers over unencrypted channels.'
			finding['description'] = 'The application does not enforce HTTPS, exposing data in transit.'
		elif 'Missing HSTS' in finding['name']:
			finding['impact'] = 'Users may be vulnerable to SSL stripping attacks.'
			finding['description'] = 'HSTS header is not set, allowing downgrade attacks.'
		elif 'Missing Security Header' in finding['name']:
			finding['impact'] = 'Lack of security headers increases exposure to clickjacking, MIME sniffing, and XSS.'
			finding['description'] = 'One or more recommended HTTP security headers are missing.'
		elif 'Forced Browsing' in finding['name']:
			finding['impact'] = 'Attackers may access sensitive admin panels or resources.'
			finding['description'] = 'Sensitive directories or admin panels are accessible without authentication.'
		elif 'Exposed Sensitive File' in finding['name']:
			finding['impact'] = 'Sensitive files may leak credentials or internal configuration.'
			finding['description'] = 'Backup or config files are accessible from the web root.'
		elif 'Weak Session Cookie' in finding['name']:
			finding['impact'] = 'Session hijacking is possible if cookies lack Secure/HttpOnly flags.'
			finding['description'] = 'Session cookies are missing recommended security flags.'
		elif 'Directory Listing' in finding['name']:
			finding['impact'] = 'Attackers can enumerate files and directories, aiding further attacks.'
			finding['description'] = 'Directory listing is enabled on the web server.'
		elif 'IDOR' in finding['name']:
			finding['impact'] = 'Attackers may access or modify data belonging to other users.'
			finding['description'] = 'Insecure Direct Object Reference allows unauthorized access to objects.'
		else:
			finding['impact'] = 'Potential security risk.'
			finding['description'] = finding.get('description', 'Potential security issue.')
	return {
		'target_url': result.get('target_url'),
		'scan_time': result.get('scan_time'),
		'exec_summary': exec_summary,
		'risk_posture': risk_posture,
		'severity_counts': sev_counts,
		'risk_summary': sev_counts,  # alias for template compatibility
		'owasp_matrix': owasp_matrix,
		'grouped_findings': grouped,
		'findings': grouped,  # alias for template compatibility
		'general_recommendations': general_recommendations
	}

# --- Flask-WTF form for CSRF protection ---
class ScanForm(FlaskForm):
	target_url = StringField('Target URL', validators=[DataRequired(), URL(require_tld=True, message='Invalid URL')])

# --- ROUTES ---
@app.route('/')
def landing():
	return render_template('landing.html')

@app.route('/scan', methods=['GET', 'POST'])
def scan():
	form = ScanForm()
	if form.validate_on_submit():
		target_url = form.target_url.data
		scan_id = datetime.utcnow().strftime('%Y%m%d%H%M%S')
		recon = recon_summary(target_url)
		tech = detect_technologies(target_url)
		waf = detect_waf(target_url)
		vulns = scan_vulnerabilities(target_url)
		result = {
			'tool_name': 'AegisScanner',
			'target_url': target_url,
			'scan_time': recon['timestamp'],
			'recon': recon,
			'technologies': tech,
			'waf': waf,
			'vulnerabilities': vulns
		}
		with open(f'reports/raw_results_{scan_id}.json', 'w') as f:
			json.dump(result, f, indent=2)
		SCAN_RESULTS[scan_id] = result
		return redirect(url_for('results', scan_id=scan_id))
	return render_template('index.html', form=form)

@app.route('/results/<scan_id>')
def results(scan_id):
	result = SCAN_RESULTS.get(scan_id)
	if not result:
		try:
			with open(f'reports/raw_results_{scan_id}.json') as f:
				result = json.load(f)
		except Exception:
			return 'Scan results not found', 404
	return render_template('results.html', result=result)

@app.route('/dashboard')
def dashboard():
	scans = load_all_scans()
	stats = {
		'total_scans': len(scans),
		'unique_targets': len(set(s['target'] for s in scans)),
		'critical_findings': sum(s['critical'] for s in scans),
		'last_scan': scans[0]['date'] if scans else 'N/A',
	}
	recent_scans = scans[:10]
	return render_template('dashboard.html', stats=stats, recent_scans=recent_scans, active='dashboard')

@app.route('/scans')
def scans_history():
	all_scans = load_all_scans()
	return render_template('dashboard.html', stats={}, recent_scans=all_scans, active='scans')

@app.route('/targets')
def targets_list():
	all_scans = load_all_scans()
	targets_list = list(sorted(set(s['target'] for s in all_scans)))
	return render_template('dashboard.html', stats={}, recent_scans=[], active='targets', targets=targets_list)

@app.route('/reports')
def all_reports():
	all_scans = load_all_scans()
	return render_template('reports.html', scans=all_scans)

@app.route('/report/<scan_id>')
def report_view(scan_id):
	try:
		with open(f'reports/raw_results_{scan_id}.json') as f:
			result = json.load(f)
	except Exception:
		return 'Report not found', 404
	report_ctx = build_report_context(result)
	return render_template('report.html', report=report_ctx)

@app.route('/download/<scan_id>')
def download_report(scan_id):
	html_path = f'reports/report_{scan_id}.html'
	result = SCAN_RESULTS.get(scan_id)
	if not result:
		try:
			with open(f'reports/raw_results_{scan_id}.json') as f:
				result = json.load(f)
		except Exception:
			return 'Report not found', 404
	report_ctx = build_report_context(result)
	html = render_template('report.html', report=report_ctx)
	with open(html_path, 'w', encoding='utf-8') as f:
		f.write(html)
	return send_file(html_path, as_attachment=True)

if __name__ == '__main__':
	app.run(debug=True)
