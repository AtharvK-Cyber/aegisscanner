# severity.py - Severity classification for AegisScanner
# Assigns severity based on impact, exploitability, and data exposure

def classify_severity(impact, exploitability, data_exposure):
	score = impact * 0.5 + exploitability * 0.3 + data_exposure * 0.2
	if score >= 8:
		return 'Critical'
	elif score >= 6:
		return 'High'
	elif score >= 3:
		return 'Medium'
	else:
		return 'Low'
