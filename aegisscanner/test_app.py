#!/usr/bin/env python3
"""Quick test to verify Flask app initializes correctly"""
import sys
try:
    from app import app
    print("✓ Flask app imported successfully")
    print(f"✓ Routes registered: {[rule.rule for rule in app.url_map.iter_rules()]}")
    print("✓ All checks passed! App is ready to run.")
    print("\nTo start the app, run: python app.py")
except Exception as e:
    print(f"✗ Error: {e}")
    import traceback
    traceback.print_exc()
    sys.exit(1)
