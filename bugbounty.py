#!/usr/bin/env python3
# WHORMX BUG BOUNTY SCANNER v2.0
# by BAYU

import requests
import sys
import json
import re
import time
from urllib.parse import urljoin, urlparse
from bs4 import BeautifulSoup

# Warna terminal
RED = '\033[91m'
GREEN = '\033[92m'
YELLOW = '\033[93m'
BLUE = '\033[94m'
MAGENTA = '\033[95m'
CYAN = '\033[96m'
WHITE = '\033[97m'
RESET = '\033[0m'

class BugBountyScanner:
    def __init__(self, target_url):
        self.target = target_url
        self.session = requests.Session()
        self.session.headers = {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
        }
        self.found_vulns = []
        self.endpoints = set()
        self.forms = []
        self.inputs = []
        
    def banner(self):
        print(f"""{CYAN}
╔══════════════════════════════════════════════════════════════════╗
║           🐛 WHORMX BUG BOUNTY SCANNER v2.0 🐛                   ║
║                    by BAYU                                       ║
╠══════════════════════════════════════════════════════════════════╣
║  Target: {self.target:<50} ║
╚══════════════════════════════════════════════════════════════════╝{RESET}
""")
    
    def scan_target(self):
        """Scan utama target"""
        print(f"{YELLOW}[+] Memulai scan...{RESET}")
        
        try:
            response = self.session.get(self.target, timeout=10)
            soup = BeautifulSoup(response.content, 'html.parser')
            
            # 1. Cari semua endpoint/link
            self.find_endpoints(soup, response.text)
            
            # 2. Cari form & input
            self.find_forms(soup)
            
            # 3. Cek kerentanan umum
            self.check_sqli()
            self.check_xss()
            self.check_open_redirect()
            self.check_sensitive_files()
            self.check_security_headers(response)
            
        except Exception as e:
            print(f"{RED}[!] Error: {e}{RESET}")
    
    def find_endpoints(self, soup, html):
        """Cari semua link & endpoint"""
        print(f"{BLUE}[*] Mencari endpoint...{RESET}")
        
        # Dari tag <a>
        for link in soup.find_all('a', href=True):
            url = urljoin(self.target, link['href'])
            self.endpoints.add(url)
        
        # Dari tag <form>
        for form in soup.find_all('form', action=True):
            url = urljoin(self.target, form['action'])
            self.endpoints.add(url)
        
        # Dari JavaScript (regex sederhana)
        js_patterns = re.findall(r'["\'](\/[a-zA-Z0-9_\-\/\.]+)["\']', html)
        for path in js_patterns:
            url = urljoin(self.target, path)
            self.endpoints.add(url)
        
        print(f"{GREEN}[✓] Ditemukan {len(self.endpoints)} endpoint{RESET}")
    
    def find_forms(self, soup):
        """Cari form & input field"""
        print(f"{BLUE}[*] Mencari form...{RESET}")
        
        for form in soup.find_all('form'):
            form_data = {
                'action': form.get('action', ''),
                'method': form.get('method', 'get').upper(),
                'inputs': []
            }
            
            for inp in form.find_all(['input', 'textarea', 'select']):
                input_data = {
                    'name': inp.get('name', ''),
                    'type': inp.get('type', 'text'),
                    'id': inp.get('id', '')
                }
                form_data['inputs'].append(input_data)
                self.inputs.append(input_data)
            
            self.forms.append(form_data)
        
        print(f"{GREEN}[✓] Ditemukan {len(self.forms)} form, {len(self.inputs)} input{RESET}")
    
    def check_sqli(self):
        """Cek SQL Injection sederhana"""
        print(f"{BLUE}[*] Cek SQL Injection...{RESET}")
        
        sqli_payloads = ["'", "\"", "1' OR '1'='1", "1\" OR \"1\"=\"1"]
        
        for form in self.forms:
            if form['method'] == 'POST':
                for payload in sqli_payloads:
                    test_data = {}
                    for inp in form['inputs']:
                        if inp['name']:
                            test_data[inp['name']] = payload
                    
                    try:
                        url = urljoin(self.target, form['action'])
                        resp = self.session.post(url, data=test_data, timeout=5)
                        
                        # Deteksi error SQL
                        sql_errors = ['sql', 'mysql', 'sqlite', 'postgresql', 'oracle', 'error']
                        if any(err in resp.text.lower() for err in sql_errors):
                            vuln = {
                                'type': 'SQL Injection',
                                'url': url,
                                'payload': payload,
                                'severity': 'CRITICAL'
                            }
                            self.found_vulns.append(vuln)
                            print(f"{RED}[!] SQLi ditemukan: {url}{RESET}")
                            
                    except:
                        pass
    
    def check_xss(self):
        """Cek XSS (Cross-Site Scripting)"""
        print(f"{BLUE}[*] Cek XSS...{RESET}")
        
        xss_payloads = [
            "<script>alert('XSS')</script>",
            "\"><script>alert('XSS')</script>",
            "<img src=x onerror=alert('XSS')>"
        ]
        
        for form in self.forms:
            for payload in xss_payloads:
                test_data = {}
                for inp in form['inputs']:
                    if inp['name']:
                        test_data[inp['name']] = payload
                
                try:
                    url = urljoin(self.target, form['action'])
                    method = form['method']
                    
                    if method == 'POST':
                        resp = self.session.post(url, data=test_data, timeout=5)
                    else:
                        resp = self.session.get(url, params=test_data, timeout=5)
                    
                    # Cek jika payload terefleksi
                    if payload in resp.text:
                        vuln = {
                            'type': 'XSS',
                            'url': url,
                            'payload': payload,
                            'severity': 'HIGH'
                        }
                        self.found_vulns.append(vuln)
                        print(f"{RED}[!] XSS ditemukan: {url}{RESET}")
                        
                except:
                    pass
    
    def check_open_redirect(self):
        """Cek Open Redirect"""
        print(f"{BLUE}[*] Cek Open Redirect...{RESET}")
        
        redirect_payloads = [
            "//evil.com",
            "https://evil.com",
            "/\\evil.com"
        ]
        
        for payload in redirect_payloads:
            test_url = f"{self.target}?redirect={payload}&url={payload}&next={payload}"
            try:
                resp = self.session.get(test_url, allow_redirects=False, timeout=5)
                if resp.status_code in [301, 302, 307, 308]:
                    if 'evil.com' in resp.headers.get('Location', ''):
                        vuln = {
                            'type': 'Open Redirect',
                            'url': test_url,
                            'payload': payload,
                            'severity': 'MEDIUM'
                        }
                        self.found_vulns.append(vuln)
                        print(f"{RED}[!] Open Redirect ditemukan{RESET}")
            except:
                pass
    
    def check_sensitive_files(self):
        """Cek file sensitif"""
        print(f"{BLUE}[*] Cek file sensitif...{RESET}")
        
        sensitive_paths = [
            '/.env', '/.git/', '/config.php', '/admin/', 
            '/phpinfo.php', '/.htaccess', '/robots.txt',
            '/api/', '/swagger.json', '/.DS_Store'
        ]
        
        for path in sensitive_paths:
            try:
                url = urljoin(self.target, path)
                resp = self.session.get(url, timeout=5)
                
                if resp.status_code == 200:
                    vuln = {
                        'type': 'Sensitive File Exposure',
                        'url': url,
                        'payload': path,
                        'severity': 'MEDIUM'
                    }
                    self.found_vulns.append(vuln)
                    print(f"{YELLOW}[!] File sensitif: {url}{RESET}")
                    
            except:
                pass
    
    def check_security_headers(self, response):
        """Cek security headers"""
        print(f"{BLUE}[*] Cek security headers...{RESET}")
        
        headers = response.headers
        missing = []
        
        security_headers = [
            'X-Frame-Options',
            'X-XSS-Protection',
            'Content-Security-Policy',
            'Strict-Transport-Security',
            'X-Content-Type-Options'
        ]
        
        for header in security_headers:
            if header not in headers:
                missing.append(header)
        
        if missing:
            print(f"{YELLOW}[!] Missing headers: {', '.join(missing)}{RESET}")
    
    def generate_report(self):
        """Generate laporan"""
        print(f"\n{MAGENTA}")
        print("╔══════════════════════════════════════════════════════════════════╗")
        print("║                     📊 LAPORAN SCAN 📊                          ║")
        print("╠══════════════════════════════════════════════════════════════════╣")
        
        if not self.found_vulns:
            print("║  ✅ Tidak ditemukan kerentanan yang jelas                        ║")
        else:
            print(f"║  ⚠️  Ditemukan {len(self.found_vulns)} kerentanan:              ║")
            print("╠══════════════════════════════════════════════════════════════════╣")
            
            for i, vuln in enumerate(self.found_vulns, 1):
                severity_color = RED if vuln['severity'] == 'CRITICAL' else YELLOW
                print(f"║  {severity_color}[{vuln['severity']}] {vuln['type']}{RESET:<45} ║")
                print(f"║      URL: {vuln['url'][:50]:<50} ║")
        
        print("╠══════════════════════════════════════════════════════════════════╣")
        print(f"║  Total Endpoint: {len(self.endpoints):<3}                                          ║")
        print(f"║  Total Form: {len(self.forms):<3}                                              ║")
        print("╚══════════════════════════════════════════════════════════════════╝")
        print(f"{RESET}\n")
        
        # Save ke file
        report_file = f"bugbounty_report_{int(time.time())}.json"
        with open(report_file, 'w') as f:
            json.dump({
                'target': self.target,
                'timestamp': time.strftime('%Y-%m-%d %H:%M:%S'),
                'vulnerabilities': self.found_vulns,
                'endpoints': list(self.endpoints),
                'forms': self.forms
            }, f, indent=2)
        
        print(f"{GREEN}[✓] Laporan tersimpan: {report_file}{RESET}")

def main():
    if len(sys.argv) != 2:
        print(f"{YELLOW}Usage: python3 {sys.argv[0]} <target_url>{RESET}")
        print(f"Contoh: python3 {sys.argv[0]} https://example.com")
        sys.exit(1)
    
    target = sys.argv[1]
    
    if not target.startswith('http'):
        target = 'https://' + target
    
    scanner = BugBountyScanner(target)
    scanner.banner()
    scanner.scan_target()
    scanner.generate_report()

if __name__ == '__main__':
    main()
