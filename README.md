# Appliance KEV Sentry

## Overview
Appliance KEV Sentry is a SOC-focused utility designed to detect indicators of exploitation (IoE) and exposure for legacy or unpatched appliances listed in the CISA Known Exploited Vulnerabilities (KEV) catalog. It specifically targets high-risk devices like Zyxel firewalls and Zoho ManageEngine servers.

## Features
- **Log Correlation**: Analyzes syslog for Zyxel hard-coded credential attempts (CVE-2020-29583).
- **Web Log Triage**: Scans Zoho ManageEngine access logs for unauthorized file upload attempts (CVE-2019-8394).
- **Exposure Scanner**: Identifies management interfaces exposed to unauthorized subnets.
- **Rich Reporting**: Generates interactive CLI tables and JSON reports for SIEM ingestion.

## Setup
```bash
pip install -r requirements.txt
cp config.example.yaml config.yaml
python src/cli.py scan --targets 192.168.1.0/24
```

## Usage
- **Analyze Logs**: `python src/cli.py analyze --type zyxel --file /var/log/syslog`
- **Check Exposure**: `python src/cli.py scan --targets config.yaml`