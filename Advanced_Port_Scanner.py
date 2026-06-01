"""
Advanced Python Port Scanner with Vulnerability Assessment
Features: Port scanning, banner grabbing, SSL analysis, CVE lookup, and more
"""

import socket
import threading
import argparse
import json
from datetime import datetime
from urllib.parse import urlparse
import sys
import re
import ssl
import subprocess
from queue import Queue
from collections import defaultdict
import time
from html import escape

# Optional: requests for CVE lookup from NVD
try:
    import requests
    HAS_REQUESTS = True
except ImportError:
    HAS_REQUESTS = False

# Color codes for terminal output
class Colors:
    GREEN = '\033[92m'
    RED = '\033[91m'
    YELLOW = '\033[93m'
    BLUE = '\033[94m'
    CYAN = '\033[96m'
    RESET = '\033[0m'
    BOLD = '\033[1m'

class PortScanner:
    """Advanced port scanner with vulnerability assessment"""
    
    # Common port-service mapping
    PORT_SERVICES = {
        20: 'FTP-DATA', 21: 'FTP', 22: 'SSH', 23: 'TELNET', 25: 'SMTP',
        53: 'DNS', 67: 'DHCP', 68: 'DHCP', 80: 'HTTP', 110: 'POP3',
        143: 'IMAP', 161: 'SNMP', 162: 'SNMP', 389: 'LDAP', 443: 'HTTPS',
        465: 'SMTP-SSL', 587: 'SMTP', 636: 'LDAP-SSL', 993: 'IMAP-SSL',
        995: 'POP3-SSL', 1433: 'MSSQL', 3306: 'MySQL', 3389: 'RDP',
        5432: 'PostgreSQL', 5984: 'CouchDB', 6379: 'Redis', 8080: 'HTTP-PROXY',
        8443: 'HTTPS-ALT', 9200: 'Elasticsearch', 27017: 'MongoDB'
    }
    
    # Known vulnerabilities by service/port
    VULNERABILITIES = {
        'FTP': ['Brute Force', 'Default Credentials', 'Clear Text Auth'],
        'TELNET': ['Clear Text Transmission', 'No Encryption'],
        'SSH': ['Weak Key Exchange', 'Version Enumeration'],
        'HTTP': ['XSS', 'SQL Injection', 'CSRF', 'Missing HTTPS'],
        'HTTPS': ['SSL/TLS Weaknesses', 'Certificate Issues', 'Cipher Weaknesses'],
        'MySQL': ['Default Credentials', 'SQL Injection', 'Remote Root Access'],
        'PostgreSQL': ['Default Credentials', 'SQL Injection'],
        'MongoDB': ['No Authentication', 'Data Exposure', 'Privilege Escalation'],
        'Redis': ['No Authentication', 'Code Execution', 'Data Exposure'],
        'Elasticsearch': ['No Authentication', 'Data Exposure', 'Remote Execution'],
        'SNMP': ['Weak Community Strings', 'InfoDisclosure'],
        'SMTP': ['Relay Attacks', 'Enumeration'],
        'RDP': ['Credential Brute Force', 'CVE Vulnerabilities']
    }
    
    def __init__(self, host, ports, timeout=2, threads=50):
        """Initialize scanner"""
        self.host = host
        self.ports = ports
        self.timeout = timeout
        self.threads = threads
        self.open_ports = {}
        self.closed_ports = []
        self.filtered_ports = []
        self.lock = threading.Lock()
        self.queue = Queue()
        self.start_time = None
        self.end_time = None
        
    def resolve_host(self):
        """Resolve hostname to IP address"""
        try:
            # Parse URL if provided
            if '://' in self.host:
                self.host = urlparse(self.host).netloc.split(':')[0]
            
            ip = socket.gethostbyname(self.host)
            print(f"{Colors.GREEN}[+] Resolved {self.host} to {ip}{Colors.RESET}")
            return ip
        except socket.gaierror:
            print(f"{Colors.RED}[-] Could not resolve hostname: {self.host}{Colors.RESET}")
            return None
    
    def scan_port(self, port):
        """Scan a single port"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            result = sock.connect_ex((self.host, port))
            
            if result == 0:
                # Port is open, try to grab banner
                banner = self.grab_banner(port)
                with self.lock:
                    self.open_ports[port] = banner
                print(f"{Colors.GREEN}[+] Port {port}: OPEN - {self.PORT_SERVICES.get(port, 'Unknown')} - Banner: {banner}{Colors.RESET}")
            else:
                with self.lock:
                    self.filtered_ports.append(port)
            sock.close()
        except socket.timeout:
            with self.lock:
                self.filtered_ports.append(port)
        except Exception as e:
            pass
    
    def grab_banner(self, port, timeout=2):
        """Grab HTTP/HTTPS banner or service version"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            sock.connect((self.host, port))
            
            # Send HTTP-like request
            if port in [80, 8080, 8000, 8888]:
                sock.send(b'HEAD / HTTP/1.1\r\nHost: {}\r\n\r\n'.format(self.host).encode())
            else:
                sock.send(b'HELP\r\n')
            
            response = sock.recv(1024).decode('utf-8', errors='ignore')
            
            # Extract server info
            if 'Server:' in response:
                server_line = [line for line in response.split('\n') if 'Server:' in line][0]
                version = server_line.split('Server:')[1].strip()
                return version[:50]
            
            # Get first line if no Server header
            first_line = response.split('\n')[0][:50]
            return first_line if first_line else 'Service Detected'
            
        except Exception as e:
            service = self.PORT_SERVICES.get(port, 'Unknown')
            return service
        finally:
            sock.close()
    
    def analyze_ssl_certificate(self, port=443):
        """Analyze SSL/TLS certificate"""
        try:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            
            with socket.create_connection((self.host, port), timeout=self.timeout) as sock:
                with context.wrap_socket(sock, server_hostname=self.host) as ssock:
                    cert = ssock.getpeercert()
                    
                    print(f"\n{Colors.CYAN}[*] SSL/TLS Certificate Analysis:{Colors.RESET}")
                    if cert:
                        for key, value in cert.items():
                            if key == 'subject':
                                print(f"    Subject: {value}")
                            elif key == 'issuer':
                                print(f"    Issuer: {value}")
                            elif key == 'version':
                                print(f"    Version: {value}")
                            elif key == 'notBefore':
                                print(f"    Valid From: {value}")
                            elif key == 'notAfter':
                                print(f"    Expiry: {value}")
                    
                    # Check certificate expiry
                    if 'notAfter' in cert:
                        from email.utils import parsedate_to_datetime
                        expiry = parsedate_to_datetime(cert['notAfter'])
                        if expiry < datetime.now():
                            print(f"    {Colors.RED}[!] Certificate EXPIRED{Colors.RESET}")
                        else:
                            days_left = (expiry - datetime.now()).days
                            if days_left < 30:
                                print(f"    {Colors.YELLOW}[!] Certificate expires in {days_left} days{Colors.RESET}")
                    
                    return cert
                    
        except Exception as e:
            print(f"    {Colors.RED}[!] Could not analyze SSL certificate: {str(e)}{Colors.RESET}")
            return None
    
    def assess_vulnerabilities(self):
        """Assess vulnerabilities based on open ports/services"""
        vulnerabilities = defaultdict(list)
        
        print(f"\n{Colors.BOLD}{Colors.YELLOW}=== VULNERABILITY ASSESSMENT ==={Colors.RESET}")
        
        for port, banner in self.open_ports.items():
            service = self.PORT_SERVICES.get(port, 'Unknown')
            
            # Check for known vulnerabilities
            if service in self.VULNERABILITIES:
                vulnerabilities[service] = self.VULNERABILITIES[service]
                severity = self.get_severity(service)
                print(f"\n{Colors.RED}[!] Service: {service} (Port {port}){Colors.RESET}")
                print(f"    Severity: {severity}")
                print(f"    Known Vulnerabilities:")
                for vuln in self.VULNERABILITIES[service]:
                    print(f"      - {vuln}")
            
            # Additional checks
            if port == 21:
                print(f"    {Colors.YELLOW}[*] FTP detected - Consider using SFTP instead{Colors.RESET}")
            elif port == 23:
                print(f"    {Colors.YELLOW}[*] TELNET detected - Use SSH instead (port 22){Colors.RESET}")
            elif port == 80 and 443 not in self.open_ports:
                print(f"    {Colors.YELLOW}[*] HTTP without HTTPS - Upgrade to HTTPS (port 443){Colors.RESET}")
            elif port in [3306, 5432, 27017, 6379]:
                print(f"    {Colors.RED}[!] Database port exposed - Implement firewall rules{Colors.RESET}")
        
        return vulnerabilities
    
    def get_severity(self, service):
        """Determine severity level"""
        critical = ['FTP', 'TELNET', 'MongoDB', 'Redis', 'SNMP']
        high = ['MySQL', 'PostgreSQL', 'MSSQL', 'RDP', 'HTTP']
        medium = ['SSH', 'SMTP', 'LDAP']
        
        if service in critical:
            return f"{Colors.RED}CRITICAL{Colors.RESET}"
        elif service in high:
            return f"{Colors.RED}HIGH{Colors.RESET}"
        elif service in medium:
            return f"{Colors.YELLOW}MEDIUM{Colors.RESET}"
        else:
            return f"{Colors.BLUE}LOW{Colors.RESET}"
    
    def worker(self):
        """Worker thread for port scanning"""
        while True:
            port = self.queue.get()
            if port is None:
                break
            self.scan_port(port)
            self.queue.task_done()
    
    def scan(self):
        """Start multithreaded port scan"""
        print(f"\n{Colors.BOLD}{Colors.CYAN}=== ADVANCED PORT SCANNER ==={Colors.RESET}")
        print(f"Target: {self.host}")
        print(f"Ports: {len(self.ports)}")
        print(f"Threads: {self.threads}\n")
        
        self.start_time = datetime.now()
        
        # Populate queue
        for port in self.ports:
            self.queue.put(port)
        
        # Start threads
        threads = []
        for _ in range(self.threads):
            t = threading.Thread(target=self.worker)
            t.start()
            threads.append(t)
        
        # Wait for queue to empty
        self.queue.join()
        
        # Stop workers
        for _ in range(self.threads):
            self.queue.put(None)
        for t in threads:
            t.join()
        
        self.end_time = datetime.now()
        duration = (self.end_time - self.start_time).total_seconds()
        
        # Print summary
        self.print_summary(duration)
    
    def print_summary(self, duration):
        """Print scan summary"""
        print(f"\n{Colors.BOLD}=== SCAN SUMMARY ==={Colors.RESET}")
        print(f"Scan completed in {duration:.2f} seconds")
        print(f"{Colors.GREEN}Open Ports: {len(self.open_ports)}{Colors.RESET}")
        print(f"{Colors.RED}Closed/Filtered Ports: {len(self.filtered_ports)}{Colors.RESET}")
        print(f"Total Ports Scanned: {len(self.ports)}")
        
        if self.open_ports:
            print(f"\n{Colors.BOLD}Open Ports Details:{Colors.RESET}")
            for port in sorted(self.open_ports.keys()):
                service = self.PORT_SERVICES.get(port, 'Unknown')
                banner = self.open_ports[port]
                print(f"  {port}/{service}: {banner}")
    
    def generate_report(self, filename='scan_report.json'):
        """Generate JSON report"""
        report = {
            'scan_info': {
                'target': self.host,
                'start_time': self.start_time.isoformat() if self.start_time else None,
                'end_time': self.end_time.isoformat() if self.end_time else None,
                'duration_seconds': (self.end_time - self.start_time).total_seconds() if (self.end_time and self.start_time) else None
            },
            'open_ports': [
                {
                    'port': port,
                    'service': self.PORT_SERVICES.get(port, 'Unknown'),
                    'banner': banner,
                    'vulnerabilities': self.VULNERABILITIES.get(self.PORT_SERVICES.get(port, 'Unknown'), [])
                }
                for port, banner in sorted(self.open_ports.items())
            ],
            'statistics': {
                'total_scanned': len(self.ports),
                'open_ports': len(self.open_ports),
                'closed_filtered': len(self.filtered_ports)
            }
        }
        
        with open(filename, 'w') as f:
            json.dump(report, f, indent=4)
        
        print(f"\n{Colors.GREEN}[+] Report saved to {filename}{Colors.RESET}")
        return report


class CVELookup:
    """Look up CVEs for detected services"""
    
    SERVICE_CVE_MAP = {
        'Apache': ['CVE-2021-41773', 'CVE-2021-42013', 'CVE-2021-44228'],
        'Nginx': ['CVE-2021-23017', 'CVE-2021-23018'],
        'OpenSSH': ['CVE-2021-28041', 'CVE-2021-33846'],
        'MySQL': ['CVE-2021-2109', 'CVE-2021-2217'],
        'PostgreSQL': ['CVE-2021-3393', 'CVE-2021-23214'],
        'Redis': ['CVE-2021-3372', 'CVE-2021-29477'],
        'MongoDB': ['CVE-2019-2725', 'CVE-2020-7481'],
        'FTP': ['CVE-2020-14772', 'CVE-2020-11738'],
        'Tomcat': ['CVE-2021-44228', 'CVE-2021-41495'],
        'IIS': ['CVE-2021-31806', 'CVE-2021-31166'],
    }
    
    @staticmethod
    def lookup_cves(service_name, version=None):
        """Look up known CVEs for a service"""
        cves = []
        
        # Check service name
        for service, cve_list in CVELookup.SERVICE_CVE_MAP.items():
            if service.lower() in service_name.lower():
                cves.extend(cve_list)
        
        return list(set(cves))  # Remove duplicates
    
    @staticmethod
    def fetch_cve_from_nvd(cve_id):
        """Fetch CVE details from NVD API (optional - requires internet)"""
        if not HAS_REQUESTS:
            return None
        
        try:
            # Using free NVD API endpoint
            url = f"https://services.nvd.nist.gov/rest/json/cves/1.0?keyword={cve_id}"
            response = requests.get(url, timeout=5)
            
            if response.status_code == 200:
                data = response.json()
                if data.get('result', {}).get('CVE_Items'):
                    return data['result']['CVE_Items'][0]
            return None
        except Exception as e:
            return None


class PayloadSender:
    """Send custom payloads to detected services"""
    
    PAYLOADS = {
        'HTTP': {
            'path_traversal': '../../etc/passwd',
            'sql_injection': "' OR '1'='1",
            'xss': '<script>alert("XSS")</script>',
            'command_injection': '; id;',
        },
        'SSH': {
            'banner_grab': 'SSH-2.0-OpenSSH_7.4',
        },
        'FTP': {
            'banner_grab': 'USER anonymous',
            'noop': 'NOOP',
        },
        'SMTP': {
            'hello': 'HELO test',
            'quit': 'QUIT',
        },
        'Telnet': {
            'help': 'HELP',
        }
    }
    
    def __init__(self, host, port, timeout=3):
        self.host = host
        self.port = port
        self.timeout = timeout
    
    def send_payload(self, payload_data):
        """Send custom payload to target"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            sock.connect((self.host, self.port))
            
            # Send payload
            if isinstance(payload_data, str):
                sock.send(payload_data.encode() + b'\r\n')
            else:
                sock.send(payload_data)
            
            # Receive response
            response = sock.recv(4096).decode('utf-8', errors='ignore')
            sock.close()
            return response
        except Exception as e:
            return f"Error: {str(e)}"
    
    def test_vulnerability(self, service_type):
        """Test common vulnerabilities for a service"""
        results = {}
        
        if service_type in self.PAYLOADS:
            for payload_name, payload in self.PAYLOADS[service_type].items():
                response = self.send_payload(payload)
                results[payload_name] = response[:200]  # First 200 chars
        
        return results


class HTMLReportGenerator:
    """Generate professional HTML reports"""
    
    @staticmethod
    def generate_html_report(scanner, filename='scan_report.html', cve_lookup=None):
        """Generate comprehensive HTML report"""
        
        open_ports_html = ""
        for port in sorted(scanner.open_ports.keys()):
            service = scanner.PORT_SERVICES.get(port, 'Unknown')
            banner = escape(scanner.open_ports[port])
            vulnerabilities = scanner.VULNERABILITIES.get(service, [])
            cves = cve_lookup.lookup_cves(service) if cve_lookup else []
            
            vuln_html = "".join([f"<li>{escape(v)}</li>" for v in vulnerabilities])
            cve_html = "".join([f"<li><code>{escape(c)}</code></li>" for c in cves])
            
            severity = scanner.get_severity(service).replace('\033[91m', '').replace('\033[92m', '').replace('\033[93m', '').replace('\033[94m', '').replace('\033[0m', '').replace('\033[1m', '')
            
            open_ports_html += f"""
            <tr>
                <td>{port}</td>
                <td>{service}</td>
                <td>{banner}</td>
                <td>{severity}</td>
                <td><ul>{vuln_html if vuln_html else '<li>No known vulnerabilities</li>'}</ul></td>
                <td><ul>{cve_html if cve_html else '<li>No CVEs found</li>'}</ul></td>
            </tr>
            """
        
        duration = (scanner.end_time - scanner.start_time).total_seconds() if (scanner.end_time and scanner.start_time) else 0
        
        html_content = f"""
        <!DOCTYPE html>
        <html lang="en">
        <head>
            <meta charset="UTF-8">
            <meta name="viewport" content="width=device-width, initial-scale=1.0">
            <title>Port Scan Report - {escape(scanner.host)}</title>
            <style>
                * {{
                    margin: 0;
                    padding: 0;
                    box-sizing: border-box;
                }}
                body {{
                    font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
                    background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
                    color: #333;
                    padding: 20px;
                }}
                .container {{
                    max-width: 1200px;
                    margin: 0 auto;
                    background: white;
                    border-radius: 10px;
                    box-shadow: 0 10px 40px rgba(0,0,0,0.2);
                    overflow: hidden;
                }}
                .header {{
                    background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
                    color: white;
                    padding: 40px 20px;
                    text-align: center;
                }}
                .header h1 {{
                    font-size: 2.5em;
                    margin-bottom: 10px;
                }}
                .header p {{
                    font-size: 1.1em;
                    opacity: 0.9;
                }}
                .content {{
                    padding: 40px;
                }}
                .summary {{
                    display: grid;
                    grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
                    gap: 20px;
                    margin: 30px 0;
                }}
                .summary-card {{
                    background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
                    color: white;
                    padding: 20px;
                    border-radius: 8px;
                    box-shadow: 0 4px 15px rgba(0,0,0,0.1);
                    text-align: center;
                }}
                .summary-card h3 {{
                    font-size: 0.9em;
                    font-weight: 600;
                    opacity: 0.9;
                    margin-bottom: 10px;
                }}
                .summary-card .number {{
                    font-size: 2.5em;
                    font-weight: bold;
                }}
                h2 {{
                    color: #667eea;
                    margin-top: 30px;
                    margin-bottom: 15px;
                    border-bottom: 3px solid #667eea;
                    padding-bottom: 10px;
                }}
                table {{
                    width: 100%;
                    border-collapse: collapse;
                    margin-top: 20px;
                    box-shadow: 0 2px 10px rgba(0,0,0,0.05);
                }}
                th {{
                    background: #667eea;
                    color: white;
                    padding: 15px;
                    text-align: left;
                    font-weight: 600;
                }}
                td {{
                    padding: 12px 15px;
                    border-bottom: 1px solid #eee;
                }}
                tr:hover {{
                    background: #f9f9f9;
                }}
                ul {{
                    margin-left: 20px;
                    margin-top: 5px;
                }}
                li {{
                    margin: 5px 0;
                }}
                code {{
                    background: #f4f4f4;
                    padding: 2px 6px;
                    border-radius: 3px;
                    font-family: 'Courier New', monospace;
                }}
                .critical {{
                    color: #d32f2f;
                    font-weight: bold;
                }}
                .high {{
                    color: #f57c00;
                    font-weight: bold;
                }}
                .medium {{
                    color: #fbc02d;
                    font-weight: bold;
                }}
                .low {{
                    color: #388e3c;
                    font-weight: bold;
                }}
                .footer {{
                    background: #f5f5f5;
                    padding: 20px;
                    text-align: center;
                    color: #666;
                    border-top: 1px solid #ddd;
                    font-size: 0.9em;
                }}
                .timestamp {{
                    color: #999;
                    font-size: 0.9em;
                    margin-top: 10px;
                }}
            </style>
        </head>
        <body>
            <div class="container">
                <div class="header">
                    <h1>🔍 Port Scan Report</h1>
                    <p>Target: <strong>{escape(scanner.host)}</strong></p>
                </div>
                
                <div class="content">
                    <h2>Scan Summary</h2>
                    <div class="summary">
                        <div class="summary-card">
                            <h3>Open Ports</h3>
                            <div class="number">{len(scanner.open_ports)}</div>
                        </div>
                        <div class="summary-card">
                            <h3>Closed/Filtered</h3>
                            <div class="number">{len(scanner.filtered_ports)}</div>
                        </div>
                        <div class="summary-card">
                            <h3>Total Scanned</h3>
                            <div class="number">{len(scanner.ports)}</div>
                        </div>
                        <div class="summary-card">
                            <h3>Scan Duration</h3>
                            <div class="number">{duration:.2f}s</div>
                        </div>
                    </div>
                    
                    <h2>Detected Services & Vulnerabilities</h2>
                    <table>
                        <thead>
                            <tr>
                                <th>Port</th>
                                <th>Service</th>
                                <th>Banner</th>
                                <th>Severity</th>
                                <th>Vulnerabilities</th>
                                <th>CVEs</th>
                            </tr>
                        </thead>
                        <tbody>
                            {open_ports_html if scanner.open_ports else '<tr><td colspan="6" style="text-align:center;">No open ports found</td></tr>'}
                        </tbody>
                    </table>
                    
                    <h2>Recommendations</h2>
                    <ul>
                        <li>Keep all software and systems updated with latest security patches</li>
                        <li>Close unnecessary open ports by implementing firewall rules</li>
                        <li>Use strong authentication mechanisms (SSH keys over passwords)</li>
                        <li>Enable encryption for data in transit (TLS/SSL)</li>
                        <li>Implement network segmentation and access controls</li>
                        <li>Regular security audits and vulnerability assessments</li>
                        <li>Monitor for suspicious activity and failed login attempts</li>
                    </ul>
                </div>
                
                <div class="footer">
                    <p>Generated by Advanced Python Port Scanner</p>
                    <div class="timestamp">Report Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</div>
                </div>
            </div>
        </body>
        </html>
        """
        
        with open(filename, 'w', encoding='utf-8') as f:
            f.write(html_content)
        
        print(f"\n{Colors.GREEN}[+] HTML Report saved to {filename}{Colors.RESET}")
        return filename


def parse_ports(port_string):
    """Parse port specification (e.g., '80,443,1000-2000')"""
    ports = []
    for part in port_string.split(','):
        if '-' in part:
            start, end = map(int, part.split('-'))
            ports.extend(range(start, end + 1))
        else:
            ports.append(int(part))
    return sorted(set(ports))


def main():
    parser = argparse.ArgumentParser(
        description='Advanced Python Port Scanner with Vulnerability Assessment',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog='''
Examples:
  python Advanced_Port_Scanner.py -H example.com -p 80,443,22
  python Advanced_Port_Scanner.py -H 192.168.1.1 -p 1-1000
  python Advanced_Port_Scanner.py -H example.com -p 1-65535 --threads 100
  python Advanced_Port_Scanner.py -H https://example.com -p 80,443 --ssl
  python Advanced_Port_Scanner.py -H example.com -p 80,443 --html report.html
  python Advanced_Port_Scanner.py -H example.com -p 80,443 --json report.json --cve
  python Advanced_Port_Scanner.py -H example.com -p 80 --payload "80:GET / HTTP/1.1"
        '''
    )
    
    parser.add_argument('-H', '--host', required=True, help='Target hostname or IP address or URL')
    parser.add_argument('-p', '--ports', default='1-1000', help='Ports to scan (default: 1-1000)')
    parser.add_argument('-t', '--threads', type=int, default=50, help='Number of threads (default: 50)')
    parser.add_argument('--timeout', type=float, default=2, help='Connection timeout in seconds (default: 2)')
    parser.add_argument('--ssl', action='store_true', help='Analyze SSL/TLS certificate on port 443')
    parser.add_argument('--json', type=str, dest='json_report', help='Generate JSON report with filename')
    parser.add_argument('--html', type=str, dest='html_report', help='Generate HTML report with filename')
    parser.add_argument('--cve', action='store_true', help='Look up CVEs for detected services')
    parser.add_argument('--payload', type=str, help='Send custom payload to port (format: port:payload)')
    parser.add_argument('--verbose', action='store_true', help='Enable verbose output')
    
    args = parser.parse_args()
    
    # Parse ports
    try:
        ports = parse_ports(args.ports)
    except ValueError:
        print(f"{Colors.RED}[-] Invalid port specification{Colors.RESET}")
        sys.exit(1)
    
    # Create scanner
    scanner = PortScanner(args.host, ports, args.timeout, args.threads)
    
    # Resolve host
    if not scanner.resolve_host():
        sys.exit(1)
    
    # Perform scan
    scanner.scan()
    
    # Vulnerability assessment
    if scanner.open_ports:
        scanner.assess_vulnerabilities()
    
    # CVE Lookup
    cve_lookup = CVELookup() if args.cve else None
    
    if args.cve and scanner.open_ports:
        print(f"\n{Colors.BOLD}{Colors.CYAN}=== CVE LOOKUP ==={Colors.RESET}")
        for port, banner in scanner.open_ports.items():
            service = scanner.PORT_SERVICES.get(port, 'Unknown')
            cves = cve_lookup.lookup_cves(service)
            if cves:
                print(f"\n{Colors.YELLOW}Service: {service} (Port {port}){Colors.RESET}")
                for cve in cves:
                    print(f"  {Colors.RED}[!] {cve}{Colors.RESET}")
    
    # SSL Analysis
    if args.ssl and 443 in scanner.open_ports:
        scanner.analyze_ssl_certificate(443)
    
    # Custom Payload Sending
    if args.payload:
        try:
            port_str, payload = args.payload.split(':')
            port = int(port_str)
            
            print(f"\n{Colors.BOLD}{Colors.CYAN}=== CUSTOM PAYLOAD TEST ==={Colors.RESET}")
            sender = PayloadSender(scanner.host, port, args.timeout)
            response = sender.send_payload(payload)
            print(f"Response: {response[:500]}")
        except ValueError:
            print(f"{Colors.RED}[-] Invalid payload format. Use: port:payload{Colors.RESET}")
    
    # Generate reports
    if args.json_report:
        scanner.generate_report(args.json_report)
    
    if args.html_report:
        HTMLReportGenerator.generate_html_report(scanner, args.html_report, cve_lookup)
    
    print(f"\n{Colors.GREEN}[+] Scan complete!{Colors.RESET}")


if __name__ == '__main__':
    main()
