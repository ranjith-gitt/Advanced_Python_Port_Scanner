# Advanced Python Port Scanner

A comprehensive port scanning tool with vulnerability assessment, CVE lookup, and advanced reporting features - designed to go beyond nmap's capabilities with specialized security features.

## 🎯 Features

### Core Scanning Features
- ✅ **Multi-threaded port scanning** - Fast scanning with configurable thread count (up to 100+ threads)
- ✅ **Service identification** - Automatic detection of 20+ common services (SSH, HTTP, MySQL, etc.)
- ✅ **Banner grabbing** - Extract service version information and HTTP headers
- ✅ **URL support** - Works with full URLs (http://example.com, https://example.com:8080)
- ✅ **Flexible port specification** - Support for individual ports and ranges (e.g., `80,443,1000-2000`)

### Advanced Security Features (Beyond nmap)

#### 1. **Vulnerability Assessment** 🔒
- Maps detected services to known vulnerabilities
- Service-specific vulnerability database
- Provides remediation recommendations
- Examples:
  - FTP → Brute Force, Default Credentials, Clear Text Auth
  - MongoDB → No Authentication, Data Exposure
  - MySQL → SQL Injection, Remote Root Access
  - SSH → Weak Key Exchange, Version Enumeration

#### 2. **CVE Database Integration** 🐛
- Lookup known CVEs for detected services
- Links to CVSS severity ratings
- Covers major databases like:
  - Apache (CVE-2021-41773, CVE-2021-42013)
  - Nginx (CVE-2021-23017)
  - OpenSSH (CVE-2021-28041)
  - MySQL, PostgreSQL, MongoDB, FTP, Tomcat, IIS

#### 3. **SSL/TLS Certificate Analysis** 🔐
- Extract certificate details (Subject, Issuer, Validity)
- Check certificate expiration
- Warn about expired or soon-to-expire certificates
- Detect SSL/TLS weaknesses

#### 4. **Custom Payload Sending** 🚀
- Send custom payloads to detected services
- Test common vulnerabilities:
  - Path traversal attacks
  - SQL injection patterns
  - XSS payloads
  - Command injection
- Banner grabbing for service fingerprinting

#### 5. **Professional Report Generation** 📊

**JSON Reports:**
- Machine-readable format for CI/CD integration
- Includes all scan metadata
- Perfect for automation

**HTML Reports:**
- Beautiful, professional formatting
- Color-coded severity levels
- Interactive tables
- Print-friendly design
- Includes recommendations

### Severity Classification
- 🔴 **CRITICAL**: FTP, TELNET, MongoDB, Redis, SNMP
- 🔴 **HIGH**: MySQL, PostgreSQL, MSSQL, RDP, HTTP
- 🟡 **MEDIUM**: SSH, SMTP, LDAP
- 🔵 **LOW**: Other services

## 📦 Installation

### Requirements
- Python 3.6+
- Standard library only (optional `requests` for enhanced CVE lookup)

### Install (Optional for CVE lookup)
```bash
pip install requests
```

## 🚀 Usage

### Basic Scanning
```bash
# Scan top 1000 ports
python Advanced_Port_Scanner.py -H example.com

# Scan specific ports
python Advanced_Port_Scanner.py -H example.com -p 80,443,22

# Scan port range
python Advanced_Port_Scanner.py -H example.com -p 1-1000
```

### Port Range Examples
```bash
# Scan single port
-p 80

# Multiple ports
-p 80,443,22,3306

# Port range
-p 1000-2000

# Combined
-p 80,443,1000-2000,3306,5432
```

### Advanced Scanning
```bash
# With more threads (faster)
python Advanced_Port_Scanner.py -H example.com -p 1-10000 -t 100

# Custom timeout
python Advanced_Port_Scanner.py -H example.com -p 80,443 --timeout 5

# From URL
python Advanced_Port_Scanner.py -H https://example.com -p 1-1000
```

### Vulnerability Assessment
```bash
# Enable CVE lookup
python Advanced_Port_Scanner.py -H example.com -p 80,443 --cve

# Analyze SSL/TLS
python Advanced_Port_Scanner.py -H example.com -p 443 --ssl
```

### Report Generation
```bash
# Generate JSON report
python Advanced_Port_Scanner.py -H example.com -p 1-1000 --json report.json

# Generate HTML report
python Advanced_Port_Scanner.py -H example.com -p 1-1000 --html report.html

# Both reports
python Advanced_Port_Scanner.py -H example.com --html scan.html --json scan.json --cve
```

### Custom Payload Testing
```bash
# Test for XSS vulnerability on port 80
python Advanced_Port_Scanner.py -H example.com -p 80 --payload "80:<script>alert('XSS')</script>"

# Test for path traversal
python Advanced_Port_Scanner.py -H example.com -p 80 --payload "80:../../etc/passwd"

# Custom HTTP request
python Advanced_Port_Scanner.py -H example.com -p 80 --payload "80:GET /admin HTTP/1.1"
```

### Complete Example
```bash
# Full security assessment with all features
python Advanced_Port_Scanner.py \
  -H example.com \
  -p 1-10000 \
  -t 100 \
  --ssl \
  --cve \
  --html security_report.html \
  --json vulnerabilities.json
```

## 📊 Output Examples

### Console Output
```
[+] Resolved example.com to 93.184.216.34

=== ADVANCED PORT SCANNER ===
Target: example.com
Ports: 3
Threads: 50

[+] Port 80: OPEN - HTTP - Banner: HTTP/1.1 200 OK
[+] Port 443: OPEN - HTTPS - Banner: HTTP/1.1 301 Moved Permanently
[+] Port 22: CLOSED/FILTERED

=== VULNERABILITY ASSESSMENT ===

[!] Service: HTTP (Port 80)
    Severity: HIGH
    Known Vulnerabilities:
      - XSS
      - SQL Injection
      - CSRF
      - Missing HTTPS
```

### HTML Report Features
- Summary statistics with open/closed port counts
- Detailed service information
- Vulnerability mapping
- CVE references
- Professional styling with color-coded severity

### JSON Report Structure
```json
{
  "scan_info": {
    "target": "example.com",
    "start_time": "2026-05-30T10:30:00",
    "end_time": "2026-05-30T10:30:15",
    "duration_seconds": 15
  },
  "open_ports": [
    {
      "port": 80,
      "service": "HTTP",
      "banner": "Apache/2.4.41",
      "vulnerabilities": ["XSS", "SQL Injection", "CSRF"]
    }
  ],
  "statistics": {
    "total_scanned": 1000,
    "open_ports": 2,
    "closed_filtered": 998
  }
}
```

## 🔍 Feature Comparison with nmap

| Feature | nmap | Advanced Scanner |
|---------|------|-----------------|
| Port Scanning | ✅ | ✅ |
| Service Detection | ✅ | ✅ |
| Banner Grabbing | ✅ | ✅ |
| SSL Analysis | ✅ (with --sC) | ✅ Built-in |
| Vulnerability Assessment | ❌ | ✅ |
| CVE Lookup | ❌ | ✅ |
| Severity Scoring | ❌ | ✅ |
| HTML Reports | ❌ | ✅ |
| Custom Payloads | ❌ | ✅ |
| Easy to Use | ⚠️ | ✅ |

## ⚠️ Important Notes

### Legal Disclaimer
- Only scan networks/systems you own or have explicit permission to scan
- Unauthorized port scanning may be illegal in your jurisdiction
- Use for legitimate security testing and vulnerability assessment only

### Performance Tips
- Increase `--threads` for faster scanning (default 50)
- Reduce `--timeout` for faster scanning (default 2 seconds)
- Scan specific ports instead of large ranges when possible

### Best Practices
1. Always get written permission before scanning
2. Start with small port ranges for testing
3. Review HTML reports carefully
4. Compare results with other tools
5. Document all findings
6. Keep reports for compliance records

## 🛠️ Troubleshooting

### "Could not resolve hostname"
```bash
# Check if hostname is valid
# Try with IP address instead
python Advanced_Port_Scanner.py -H 93.184.216.34 -p 80,443
```

### Slow Scanning
```bash
# Increase thread count and reduce timeout
python Advanced_Port_Scanner.py -H example.com -p 1-10000 -t 200 --timeout 1
```

### No Open Ports Found
```bash
# Might be firewall blocking - try common ports
python Advanced_Port_Scanner.py -H example.com -p 80,443,22,25,3306
```

### Permission Issues
- On some systems, might need elevated privileges for low-numbered ports
- Try running as administrator if needed

## 📚 API Classes

### PortScanner
Main scanning class with multi-threading support

```python
scanner = PortScanner(host, ports, timeout=2, threads=50)
scanner.resolve_host()
scanner.scan()
scanner.assess_vulnerabilities()
scanner.generate_report('report.json')
```

### CVELookup
CVE database integration

```python
cve_lookup = CVELookup()
cves = cve_lookup.lookup_cves('Apache')
```

### PayloadSender
Custom payload testing

```python
sender = PayloadSender(host, port, timeout=3)
response = sender.send_payload('GET / HTTP/1.1')
```

### HTMLReportGenerator
Professional report generation

```python
HTMLReportGenerator.generate_html_report(scanner, 'report.html', cve_lookup)
```

## 🚀 Advanced Usage Examples

### Scan Web Server for Common Vulnerabilities
```bash
python Advanced_Port_Scanner.py -H example.com -p 80,443,8080,8443 \
  --ssl --cve --html web_scan.html \
  --payload "80:../../../etc/passwd"
```

### Comprehensive Network Assessment
```bash
python Advanced_Port_Scanner.py -H example.com -p 1-65535 \
  -t 200 --ssl --cve \
  --html full_assessment.html --json findings.json
```

### Database Security Audit
```bash
python Advanced_Port_Scanner.py -H db.example.com \
  -p 3306,5432,27017,6379 --cve --html db_audit.html
```

## 🤝 Contributing

Feel free to extend this scanner with:
- More vulnerability signatures
- Additional report formats
- Enhanced banner grabbing
- WAF detection
- Custom scanning modules

## 📄 License

This tool is provided as-is for security testing purposes. Always use responsibly and legally.

---

**Created**: May 2026  
**Language**: Python 3.6+  
**Dependencies**: Standard library + optional requests module
