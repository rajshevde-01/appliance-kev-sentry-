import re
import os

class KEVAnalyzer:
    def __init__(self):
        # CVE-2020-29583: Zyxel hardcoded user 'zyfwp'
        self.zyxel_pattern = re.compile(r'login failed for user "zyfwp"', re.IGNORECASE)
        # CVE-2019-8394: Zoho ManageEngine file upload to /servlets/UploadServlet
        self.zoho_pattern = re.compile(r'POST .*/servlets/UploadServlet', re.IGNORECASE)

    def process_logs(self, app_type, file_path):
        findings = []
        with open(file_path, 'r') as f:
            for line_no, line in enumerate(f, 1):
                if app_type == 'zyxel' and self.zyxel_pattern.search(line):
                    findings.append({"line": line_no, "event": "Hardcoded Credential Attempt (CVE-2020-29583)", "raw": line.strip()})
                elif app_type == 'zoho' and self.zoho_pattern.search(line):
                    findings.append({"line": line_no, "event": "Unauth File Upload Attempt (CVE-2019-8394)", "raw": line.strip()})
        return findings

class ExposureScanner:
    def run(self, target_spec):
        # Mock scanning logic for demonstration
        return [
            {"ip": "10.0.0.5", "port": 443, "service": "Zyxel Web Configurator", "status": "EXPOSED"},
            {"ip": "10.0.0.12", "port": 8080, "service": "ManageEngine SDP", "status": "EXPOSED"}
        ]