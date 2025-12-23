# recon.py - Reconnaissance module for AegisScanner
# Performs initial information gathering on the target URL
# Author: AegisScanner Team

import socket
import requests
from urllib.parse import urlparse
import subprocess
import re
import logging
from bs4 import BeautifulSoup
from datetime import datetime

def resolve_ip(target_url):
	"""Resolve the IP address of the target URL."""
	try:
		hostname = urlparse(target_url).hostname
		ip = socket.gethostbyname(hostname)
		return ip
	except Exception as e:
		logging.error(f"[Recon] Failed to resolve IP: {e}")
		return None

def get_server_headers(target_url):
	"""Get server and framework info from HTTP headers."""
	try:
		resp = requests.get(target_url, timeout=10, verify=False)
		server = resp.headers.get('Server', 'Unknown')
		powered_by = resp.headers.get('X-Powered-By', 'Unknown')
		return {'server': server, 'powered_by': powered_by}
	except Exception as e:
		logging.error(f"[Recon] Failed to get headers: {e}")
		return {'server': 'Unknown', 'powered_by': 'Unknown'}

def enumerate_directories(target_url, wordlist=None):
	"""Brute-force common directories using a wordlist."""
	found = []
	if wordlist is None:
		# Minimal built-in wordlist for demonstration
		wordlist = ['admin', 'login', 'backup', 'test', 'uploads', 'config']
	for word in wordlist:
		url = target_url.rstrip('/') + '/' + word
		try:
			resp = requests.get(url, timeout=5, verify=False)
			if resp.status_code in [200, 301, 302]:
				found.append(url)
		except Exception:
			continue
	return found

def run_nmap_scan(ip):
	"""Run nmap to detect open ports and services."""
	try:
		result = subprocess.check_output(['nmap', '-Pn', '-T4', '-F', ip], stderr=subprocess.STDOUT, universal_newlines=True, timeout=30)
		return result
	except Exception as e:
		logging.error(f"[Recon] Nmap scan failed: {e}")
		return "Nmap scan failed"

def recon_summary(target_url):
	"""Aggregate all recon data for the target."""
	ip = resolve_ip(target_url)
	headers = get_server_headers(target_url)
	dirs = enumerate_directories(target_url)
	nmap_result = run_nmap_scan(ip) if ip else "N/A"
	return {
		'ip': ip,
		'headers': headers,
		'directories': dirs,
		'nmap': nmap_result,
		'timestamp': datetime.utcnow().isoformat() + 'Z'
	}
