# tech_detect.py - Technology detection for AegisScanner
# Uses builtwith and whatweb to identify tech stack
import subprocess
import logging
try:
	import builtwith
except ImportError:
	builtwith = None

def detect_with_builtwith(url):
	if builtwith:
		try:
			return builtwith.parse(url)
		except Exception as e:
			logging.error(f"[TechDetect] builtwith error: {e}")
			return {}
	else:
		logging.warning("[TechDetect] builtwith not installed.")
		return {}

def detect_with_whatweb(url):
	try:
		result = subprocess.check_output(['whatweb', url], stderr=subprocess.STDOUT, universal_newlines=True, timeout=30)
		return result
	except Exception as e:
		logging.error(f"[TechDetect] whatweb error: {e}")
		return "WhatWeb scan failed"

def detect_technologies(url):
	builtwith_data = detect_with_builtwith(url)
	whatweb_data = detect_with_whatweb(url)
	return {
		'builtwith': builtwith_data,
		'whatweb': whatweb_data
	}
