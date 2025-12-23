# CSRF detection logic
def check_csrf(url):
	findings = []
	try:
		resp = requests.get(url, timeout=10, verify=False)
		soup = BeautifulSoup(resp.text, 'lxml')
		forms = soup.find_all('form')
		for form in forms:
			method = form.get('method', 'get').lower()
			# Only check POST forms (GET forms are not CSRF-relevant)
			if method == 'post':
				inputs = form.find_all('input')
				has_token = False
				for i in inputs:
					name = i.get('name', '').lower()
					if 'csrf' in name or 'token' in name:
						has_token = True
						break
				if not has_token:
					findings.append({
						'name': 'Missing CSRF Protection',
						'owasp_id': 'A01',
						'severity': 'High',
						'url': url,
						'parameter': '',
						'payload': '',
						'evidence': 'POST form without CSRF token',
						'remediation': 'Implement CSRF tokens in all state-changing POST forms.'
					})
	except Exception:
		pass
	return findings

# vuln_scanner.py - Advanced vulnerability scanning for AegisScanner
import requests
import re
import logging
from bs4 import BeautifulSoup
from urllib.parse import urlparse, urljoin, parse_qs
from core.severity import classify_severity

SQLI_ERRORS = [
	'you have an error in your sql syntax', 'warning: mysql', 'unclosed quotation mark',
	'quoted string not properly terminated', 'mysql_fetch', 'syntax error', 'odbc', 'sqlstate',
	'pg_query', 'mysql_num_rows', 'sql syntax', 'ORA-01756', 'SQLite3::SQLException', 'MySQL server version'
]

XSS_PAYLOADS = [
	'<script>alert(1)</script>',
	'"<svg/onload=alert(1)>',
	"'><svg/onload=alert(1)>"
]

SEC_HEADERS = [
	'Content-Security-Policy', 'X-Frame-Options', 'X-Content-Type-Options'
]

def clean_response(text):
	return re.sub(r'\x1b\[[0-9;]*m', '', text)

def get_params_from_url(url):
	parsed = urlparse(url)
	return list(parse_qs(parsed.query).keys())

def get_forms(url):
	try:
		resp = requests.get(url, timeout=10, verify=False)
		soup = BeautifulSoup(resp.text, 'lxml')
		return soup.find_all('form')
	except Exception:
		return []

def test_sql_injection(url):
	findings = []
	params = get_params_from_url(url)
	payloads = ["' OR 1=1--", '" OR 1=1--', "' OR 'a'='a", '" OR "a"="a']
	for param in params:
		for payload in payloads:
			test_params = {p: payload if p == param else '1' for p in params}
			try:
				resp = requests.get(url, params=test_params, timeout=7, verify=False)
				body = resp.text.lower()
				for err in SQLI_ERRORS:
					if err in body:
						findings.append({
							'name': 'SQL Injection',
							'owasp_id': 'A03',
							'severity': 'High',
							'url': resp.url,
							'parameter': param,
							'payload': payload,
							'evidence': err,
							'remediation': 'Use parameterized queries and input validation.'
						})
						break
				# Boolean-based: compare response length
				true_resp = requests.get(url, params={p: '1' for p in params}, timeout=7, verify=False)
				if abs(len(resp.text) - len(true_resp.text)) > 100:
					findings.append({
						'name': 'SQL Injection',
						'owasp_id': 'A03',
						'severity': 'High',
						'url': resp.url,
						'parameter': param,
						'payload': payload,
						'evidence': 'Response length difference',
						'remediation': 'Use parameterized queries and input validation.'
					})
			except Exception:
				continue
	# POST forms
	forms = get_forms(url)
	for form in forms:
		action = form.get('action')
		method = form.get('method', 'get').lower()
		inputs = form.find_all(['input', 'textarea'])
		form_url = urljoin(url, action) if action else url
		for payload in payloads:
			data = {i.get('name'): payload for i in inputs if i.get('name')}
			try:
				if method == 'post':
					resp = requests.post(form_url, data=data, timeout=7, verify=False)
				else:
					resp = requests.get(form_url, params=data, timeout=7, verify=False)
				body = resp.text.lower()
				for err in SQLI_ERRORS:
					if err in body:
						findings.append({
							'name': 'SQL Injection',
							'owasp_id': 'A03',
							'severity': 'High',
							'url': resp.url,
							'parameter': ','.join(data.keys()),
							'payload': payload,
							'evidence': err,
							'remediation': 'Use parameterized queries and input validation.'
						})
						break
			except Exception:
				continue
	return findings

def test_xss(url):
	findings = []
	params = get_params_from_url(url)
	for param in params:
		for payload in XSS_PAYLOADS:
			test_params = {p: payload if p == param else 'test' for p in params}
			try:
				resp = requests.get(url, params=test_params, timeout=7, verify=False)
				if payload in resp.text:
					findings.append({
						'name': 'Reflected XSS',
						'owasp_id': 'A03',
						'severity': 'Medium',
						'url': resp.url,
						'parameter': param,
						'payload': payload,
						'evidence': payload,
						'remediation': 'Sanitize user input and use proper output encoding.'
					})
			except Exception:
				continue
	# Forms
	forms = get_forms(url)
	for form in forms:
		action = form.get('action')
		method = form.get('method', 'get').lower()
		inputs = form.find_all(['input', 'textarea'])
		form_url = urljoin(url, action) if action else url
		for payload in XSS_PAYLOADS:
			data = {i.get('name'): payload for i in inputs if i.get('name')}
			try:
				if method == 'post':
					resp = requests.post(form_url, data=data, timeout=7, verify=False)
				else:
					resp = requests.get(form_url, params=data, timeout=7, verify=False)
				if payload in resp.text:
					findings.append({
						'name': 'Reflected XSS',
						'owasp_id': 'A03',
						'severity': 'Medium',
						'url': resp.url,
						'parameter': ','.join(data.keys()),
						'payload': payload,
						'evidence': payload,
						'remediation': 'Sanitize user input and use proper output encoding.'
					})
			except Exception:
				continue
	return findings

def check_forced_browsing(url):
	findings = []
	admin_paths = ['admin', 'login', 'dashboard', 'manage', 'cpanel']
	for path in admin_paths:
		test_url = url.rstrip('/') + '/' + path
		try:
			resp = requests.get(test_url, timeout=7, verify=False)
			if resp.status_code == 200 and 'login' in resp.text.lower():
				findings.append({
					'name': 'Forced Browsing',
					'owasp_id': 'A01',
					'severity': 'Medium',
					'url': test_url,
					'parameter': path,
					'payload': '',
					'evidence': 'Accessible admin page',
					'remediation': 'Restrict access to admin panels.'
				})
		except Exception:
			continue
	return findings

def check_idor(url):
	findings = []
	params = get_params_from_url(url)
	for param in params:
		try:
			resp1 = requests.get(url, params={param: '1'}, timeout=7, verify=False)
			resp2 = requests.get(url, params={param: '2'}, timeout=7, verify=False)
			if resp1.text != resp2.text and len(resp1.text) > 0 and len(resp2.text) > 0:
				findings.append({
					'name': 'Potential IDOR',
					'owasp_id': 'A01',
					'severity': 'Medium',
					'url': url,
					'parameter': param,
					'payload': '1/2',
					'evidence': 'Different responses for sequential IDs',
					'remediation': 'Implement proper access controls.'
				})
		except Exception:
			continue
	return findings

def check_crypto_failures(url):
	findings = []
	if url.startswith('http://'):
		findings.append({
			'name': 'Insecure Transport (HTTP)',
			'owasp_id': 'A02',
			'severity': 'High',
			'url': url,
			'parameter': '',
			'payload': '',
			'evidence': 'HTTP used instead of HTTPS',
			'remediation': 'Enforce HTTPS with valid certificates.'
		})
	try:
		resp = requests.get(url, timeout=7, verify=False)
		if 'strict-transport-security' not in resp.headers:
			findings.append({
				'name': 'Missing HSTS',
				'owasp_id': 'A02',
				'severity': 'Medium',
				'url': url,
				'parameter': '',
				'payload': '',
				'evidence': 'Strict-Transport-Security header missing',
				'remediation': 'Set HSTS header for HTTPS.'
			})
	except Exception:
		pass
	return findings

def check_dir_listing(url):
	findings = []
	try:
		resp = requests.get(url, timeout=7, verify=False)
		if re.search(r'Index of /', resp.text):
			findings.append({
				'name': 'Directory Listing',
				'owasp_id': 'A05',
				'severity': 'Medium',
				'url': url,
				'parameter': '',
				'payload': '',
				'evidence': 'Directory index found',
				'remediation': 'Disable directory listing on the server.'
			})
	except Exception:
		pass
	return findings

def check_exposed_files(url):
	findings = []
	files = ['.env', '.git/config', 'backup.zip', 'db.sql', 'config.php~']
	for f in files:
		test_url = url.rstrip('/') + '/' + f
		try:
			resp = requests.get(test_url, timeout=7, verify=False)
			if resp.status_code == 200 and len(resp.text) > 10:
				findings.append({
					'name': 'Exposed Sensitive File',
					'owasp_id': 'A05',
					'severity': 'High',
					'url': test_url,
					'parameter': f,
					'payload': '',
					'evidence': f'Accessible file: {f}',
					'remediation': 'Remove or restrict access to sensitive files.'
				})
		except Exception:
			continue
	return findings

def check_cookie_flags(url):
	findings = []
	try:
		resp = requests.get(url, timeout=7, verify=False)
		cookies = resp.cookies
		for c in cookies:
			if not c.secure or not c.has_nonstandard_attr('httponly'):
				findings.append({
					'name': 'Weak Session Cookie Flags',
					'owasp_id': 'A07',
					'severity': 'Medium',
					'url': url,
					'parameter': c.name,
					'payload': '',
					'evidence': f'Cookie missing Secure/HttpOnly: {c.name}',
					'remediation': 'Set Secure and HttpOnly flags on session cookies.'
				})
	except Exception:
		pass
	return findings

def check_security_headers(url):
	findings = []
	try:
		resp = requests.get(url, timeout=7, verify=False)
		for h in SEC_HEADERS:
			if h not in resp.headers:
				findings.append({
					'name': 'Missing Security Header',
					'owasp_id': 'A09',
					'severity': 'Low',
					'url': url,
					'parameter': h,
					'payload': '',
					'evidence': f'{h} header missing',
					'remediation': f'Add {h} header to HTTP responses.'
				})
	except Exception:
		pass
	return findings

def scan_vulnerabilities(url):
	results = []
	try:
		results.extend(test_sql_injection(url))
		results.extend(test_xss(url))
		results.extend(check_forced_browsing(url))
		results.extend(check_idor(url))
		results.extend(check_crypto_failures(url))
		results.extend(check_dir_listing(url))
		results.extend(check_exposed_files(url))
		results.extend(check_cookie_flags(url))
		results.extend(check_security_headers(url))
		results.extend(check_csrf(url))
	except Exception as e:
		logging.error(f"[VulnScanner] Error: {e}")
	return results
