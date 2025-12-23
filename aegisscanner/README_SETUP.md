# AegisScanner - Enterprise Vulnerability Scanner

A professional, web-based automated vulnerability scanner for web applications with a modern, industrial-grade dashboard and reporting interface.

## Features

- 🛡️ **Professional Dashboard** - Real-time metrics, scan history, and vulnerability tracking
- 📊 **Advanced Reporting** - Executive summaries, OWASP mapping, and severity analysis
- 🎯 **Multi-target Support** - Track and manage multiple scan targets
- 🔍 **OWASP Top 10 Coverage** - Automated detection of common vulnerabilities
- 📋 **Scan History** - Complete audit trail of all security assessments
- 📄 **Downloadable Reports** - Export vulnerability reports as HTML files
- 🔐 **CSRF Protection** - Built-in security for all forms

## Installation

### 1. Install Python Dependencies

```bash
pip install -r requirements.txt
```

### 2. Install System Dependencies (Optional, for full scanning capabilities)

```bash
sudo apt install nmap wafw00f whatweb dirsearch
```

## Running the Application

### Quick Start

```bash
python app.py
```

The application will start on `http://127.0.0.1:5000/` or `http://localhost:5000/`

### With Python 3 Explicit

```bash
python3 app.py
```

## Accessing the Application

Once running, navigate to your browser and visit:

- **Home**: `http://localhost:5000/`
- **New Scan**: `http://localhost:5000/scan`
- **Dashboard**: `http://localhost:5000/dashboard`
- **Scan History**: `http://localhost:5000/scans`
- **Targets**: `http://localhost:5000/targets`
- **Reports**: `http://localhost:5000/reports`

## Application Routes

| Route | Method | Description |
|-------|--------|-------------|
| `/` | GET | Landing page with navigation |
| `/scan` | GET, POST | Scan form to start new vulnerability assessment |
| `/dashboard` | GET | Main security dashboard with metrics |
| `/scans` | GET | View all scan history |
| `/targets` | GET | View all scanned targets |
| `/reports` | GET | Browse and download reports |
| `/report/<scan_id>` | GET | View detailed report for a specific scan |
| `/download/<scan_id>` | GET | Download report as HTML file |

## Project Structure

```
aegisscanner/
├── app.py                      # Main Flask application
├── requirements.txt            # Python dependencies
├── README.md                   # This file
├── core/                       # Core scanning modules
│   ├── recon.py               # Reconnaissance module
│   ├── tech_detect.py         # Technology detection
│   ├── waf_detect.py          # WAF detection
│   ├── vuln_scanner.py        # Vulnerability scanning
│   └── severity.py            # Severity assessment
├── templates/                  # HTML templates
│   ├── landing.html           # Landing page
│   ├── index.html             # Scan form
│   ├── dashboard.html         # Dashboard view
│   ├── report.html            # Detailed report
│   ├── reports.html           # Reports listing
│   └── results.html           # Scan results
├── static/                     # Static assets
│   └── styles.css             # CSS styles
├── reports/                    # Generated reports and scan results
└── logs/                       # Application logs
```

## Design Highlights

### Color Scheme

- **Dashboard**: Professional blue/teal (#001f3f, #00a8e8) - Modern analytics interface
- **Scan Page**: Fresh teal (#009688) - Clean, inviting form interface
- **Reports**: Professional blue/gray (#003566, #00b4d8) - Executive-grade reports

### Typography

- **Font**: Inter (Google Fonts) - Modern, readable sans-serif
- **Sizing**: Responsive design for desktop, tablet, and mobile

### Components

- **Navigation Bar**: Consistent top navigation with branding
- **Sidebar**: Left-side menu for dashboard navigation
- **Cards**: Metric cards with hover effects and color-coding
- **Tables**: Professional data tables with sorting and highlighting
- **Buttons**: Consistent styling across all pages

## Troubleshooting

### "Not Found" Error

If you receive a 404 error:
1. Ensure the URL is correct (check the Routes table above)
2. Make sure the Flask app is running (`python app.py`)
3. Verify templates exist in the `templates/` directory
4. Check Flask console for error messages

### Import Errors

If you see `ModuleNotFoundError`:
```bash
pip install -r requirements.txt
```

### Port Already in Use

If port 5000 is in use, modify the last line of `app.py`:
```python
if __name__ == '__main__':
    app.run(debug=True, port=5001)  # Change port here
```

## Security Features

- ✅ CSRF protection via Flask-WTF
- ✅ Input validation for URLs
- ✅ Secure error handling
- ✅ Secret key for session management

## Development

To modify templates or styling:
1. Edit files in `templates/` directory
2. No restart needed - Flask auto-reloads templates
3. For Python code changes, restart the app

## License

Professional open-source vulnerability scanner - 2025

## Support

For issues or feature requests, check the application logs in `logs/scan.log`
