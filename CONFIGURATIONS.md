# Advanced Port Scanner - Configuration Templates
# Copy and modify these commands for your specific use cases

## 🏢 Enterprise Network Scanning

# Comprehensive internal network assessment
python Advanced_Port_Scanner.py -H 192.168.1.1 -p 1-10000 -t 200 ^ --html internal_network.html --json internal_network.json --cve

# DMZ security assessment
python Advanced_Port_Scanner.py -H dmz.company.com -p 80,443,25,53,110,143 --ssl --cve --html dmz_assessment.html

# Web server cluster audit
python Advanced_Port_Scanner.py -H web1.company.com -p 80,443,22 --ssl --html web_cluster.html
python Advanced_Port_Scanner.py -H web2.company.com -p 80,443,22 --ssl --html web_cluster2.html

## 🏦 Payment Card Industry (PCI) Compliance

# Database server scan (PCI DSS requirement)
python Advanced_Port_Scanner.py -H database.company.com -p 3306,5432,1433 --cve --html pci_db_scan.html

# Application server assessment
python Advanced_Port_Scanner.py -H app.company.com -p 1-10000 --ssl --cve --html pci_app_scan.html

## 🔐 Security Vulnerability Assessment

# Critical vulnerability detection
python Advanced_Port_Scanner.py -H target.com -p 21,23,3306,27017,6379 --cve --html critical_vulns.html

# New server vulnerability baseline
python Advanced_Port_Scanner.py -H newserver.com -p 1-5000 -t 100 --html baseline.html --json baseline.json

## 🚀 CI/CD Integration Scans

# Pre-production security gate
python Advanced_Port_Scanner.py -H staging.company.com -p 80,443,22,3306 ^ --json staging_report.json --cve

# Production monitoring
python Advanced_Port_Scanner.py -H prod.company.com -p 80,443 --ssl --json prod_monitoring.json

## 🎯 Specific Service Audits

# SSH Security Audit
python Advanced_Port_Scanner.py -H linux.company.com -p 22 --cve --html ssh_audit.html

# Web Application Firewall Testing
python Advanced_Port_Scanner.py -H protected-app.com -p 80,443 ^ --payload "80:../../../etc/passwd" --html waf_test.html

# API Security Assessment
python Advanced_Port_Scanner.py -H api.company.com -p 8080,8443,8888 --ssl --cve --html api_audit.html

## 📊 Reporting and Documentation

# Executive summary report
python Advanced_Port_Scanner.py -H company.com -p 1-5000 -t 100 ^ --html executive_summary.html --json findings.json --cve

# Compliance audit trail
python Advanced_Port_Scanner.py -H company.com -p 1-65535 -t 200 ^ --html %date%_audit.html --json %date%_audit.json

## 🔍 Incident Response

# Compromised server investigation
python Advanced_Port_Scanner.py -H compromised.com -p 1-65535 --html incident_response.html --json incident_response.json

# Port number enumeration for suspicious activity
python Advanced_Port_Scanner.py -H suspicious.com -p 1-10000 --cve --html suspicious_activity.html

## 🏃 Fast Scans (Less Thorough, Faster Results)

# Quick vulnerability check - high risk ports only
python Advanced_Port_Scanner.py -H example.com -p 21,23,3306,5432,27017,6379,9200 --cve --html quick_check.html

# Lightning-fast full network scan
python Advanced_Port_Scanner.py -H example.com -p 1-65535 -t 300 --timeout 0.5 --html lightning_scan.html

## 🔬 Thorough Analysis (More Thorough, Slower)

# Comprehensive deep-dive assessment
python Advanced_Port_Scanner.py -H example.com -p 1-65535 -t 50 --timeout 5 ^ --ssl --cve --html deep_dive.html --json deep_dive.json

# SSL/TLS deep analysis
python Advanced_Port_Scanner.py -H secure.example.com -p 443,8443,465,587,636,989,990,995 ^ --ssl --cve --html ssl_analysis.html

## 🌐 Multi-Target Scanning

# Scan multiple domains (use script or batch file)
FOR %%i IN (site1.com site2.com site3.com) DO (
  python Advanced_Port_Scanner.py -H %%i -p 80,443 --html %%i_scan.html
)

## 🔌 IoT Device Scanning

# IoT device security assessment
python Advanced_Port_Scanner.py -H iot-device.local -p 1-10000 --html iot_assessment.html

# Smart device audit
python Advanced_Port_Scanner.py -H 192.168.1.100 -p 1-5000 --cve --html smart_device.html

## 🛡️ Post-Incident Verification

# Verify security patches applied
python Advanced_Port_Scanner.py -H patched-server.com -p 1-1000 ^ --cve --json verification.json

# Confirm vulnerability remediation
python Advanced_Port_Scanner.py -H remediated.com -p 3306,6379 --html remediation_check.html

## ⚡ Performance Testing Configurations

# Balanced performance
-p 1-10000 -t 100 --timeout 1.5

# Fast (minimum accuracy)
-p 1-65535 -t 300 --timeout 0.5

# Thorough (maximum accuracy)
-p 1-65535 -t 30 --timeout 5

# Medium
-p 1-30000 -t 150 --timeout 1

## 📌 Best Practices

# 1. Always get written permission before scanning
# 2. Start with smaller ranges and adjust based on results
# 3. Review reports carefully - look for unexpected open ports
# 4. Compare results with baseline scans
# 5. Document all findings with timestamps
# 6. Follow responsible disclosure if vulnerabilities found
# 7. Schedule regular scans (quarterly/monthly)
# 8. Archive reports for compliance

## 🚨 Important Notes

# - Replace "example.com" with your actual target
# - Use IP addresses if hostname resolution issues occur
# - Increase thread count (-t) for faster results on fast networks
# - Some firewalls may block aggressive scanning parameters
# - Always verify permissions before running any scans
# - Results should be reviewed by security professionals

## 🎓 Learning Examples

# Basic scan
python Advanced_Port_Scanner.py -H scanme.nmap.org -p 80,443

# Understanding output
python Advanced_Port_Scanner.py -H localhost -p 22,80,443 --html localhost_scan.html

# Report generation
python Advanced_Port_Scanner.py -H example.com -p 1-1000 --json report.json --html report.html

# Testing payloads
python Advanced_Port_Scanner.py -H example.com -p 80 ^ --payload "80:GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
