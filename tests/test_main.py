import pytest
from src.core import KEVAnalyzer
import tempfile
import os

def test_zyxel_detection():
    analyzer = KEVAnalyzer()
    with tempfile.NamedTemporaryFile(mode='w', delete=False) as tmp:
        tmp.write('Jan 1 10:00:00 zyxel_fw: login failed for user "zyfwp" from 1.2.3.4\n')
        tmp_path = tmp.name
    
    try:
        results = analyzer.process_logs('zyxel', tmp_path)
        assert len(results) == 1
        assert "CVE-2020-29583" in results[0]['event']
    finally:
        os.remove(tmp_path)

def test_zoho_detection():
    analyzer = KEVAnalyzer()
    with tempfile.NamedTemporaryFile(mode='w', delete=False) as tmp:
        tmp.write('192.168.1.5 - - [01/Jan/2024] "POST /servlets/UploadServlet HTTP/1.1" 200 1024\n')
        tmp_path = tmp.name
    
    try:
        results = analyzer.process_logs('zoho', tmp_path)
        assert len(results) == 1
        assert "CVE-2019-8394" in results[0]['event']
    finally:
        os.remove(tmp_path)