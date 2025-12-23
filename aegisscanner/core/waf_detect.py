# waf_detect.py - WAF detection for AegisScanner
# Uses wafw00f to detect Web Application Firewalls
import subprocess
import logging

def detect_waf(url):
	try:
		result = subprocess.check_output(['wafw00f', url], stderr=subprocess.STDOUT, universal_newlines=True, timeout=30)
		return result
	except Exception as e:
		logging.error(f"[WAFDetect] wafw00f error: {e}")
		return "WAF detection failed"
