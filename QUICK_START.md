# Advanced Port Scanner - Quick Start Guide

## ⚡ 5-Minute Setup

### Step 1: Verify Python Installation
```powershell
python --version
# or
C:\Users\jayak\AppData\Local\Python\pythoncore-3.14-64\python.exe --version
```

### Step 2: Run Your First Scan
```powershell
# Basic scan on google.com
python Advanced_Port_Scanner.py -H google.com

# With port specification
python Advanced_Port_Scanner.py -H google.com -p 80,443

# With HTML report
python Advanced_Port_Scanner.py -H google.com -p 80,443 --html report.html
```

### Step 3: View Results
- **Console output**: Real-time scanning progress
- **HTML report**: Open `report.html` in a browser
- **JSON report**: Use `--json report.json` for automation

---

## 🎯 Common Use Cases

### Use Case 1: Quick Website Security Check
```powershell
python Advanced_Port_Scanner.py -H example.com -p 80,443,22 --ssl --html security_check.html
```
**What it does**: Scans web ports, analyzes SSL, generates pretty report

### Use Case 2: Find All Open Ports (Standard Range)
```powershell
python Advanced_Port_Scanner.py -H example.com -p 1-1000
```
**What it does**: Scans 1000 most common ports

### Use Case 3: Complete Network Assessment
```powershell
python Advanced_Port_Scanner.py -H example.com -p 1-10000 -t 100 --cve --html full_scan.html
```
**What it does**: Scans 10,000 ports, gets CVEs, creates report

### Use Case 4: Database Security Audit
```powershell
python Advanced_Port_Scanner.py -H dbserver.com -p 3306,5432,27017 --cve --html db_audit.html
```
**What it does**: Scans common database ports, checks for vulnerabilities

### Use Case 5: Vulnerability Assessment with CVE Lookup
```powershell
python Advanced_Port_Scanner.py -H example.com --cve --html vulnerability_report.html
```
**What it does**: Identifies services and looks up known CVEs

---

## 📊 Understanding the Output

### Console Output Example
```
[+] Resolved example.com to 93.184.216.34

=== ADVANCED PORT SCANNER ===
Target: example.com
Ports: 2
Threads: 50

[+] Port 80: OPEN - HTTP - Banner: HTTP
[+] Port 443: OPEN - HTTPS - Banner: Server

=== SCAN SUMMARY ===
Scan completed in 0.45 seconds
Open Ports: 2
Closed/Filtered Ports: 0
Total Ports Scanned: 2

=== VULNERABILITY ASSESSMENT ===
[!] Service: HTTP (Port 80)
    Severity: HIGH
    Known Vulnerabilities:
      - XSS
      - SQL Injection
      - CSRF
      - Missing HTTPS
```

### Key Information
- **[+] Port XX: OPEN** → Port is accessible
- **Port XX: CLOSED/FILTERED** → Port is not accessible
- **Severity: HIGH/MEDIUM/LOW/CRITICAL** → Risk level
- **Known Vulnerabilities** → Security issues associated with the service

### HTML/JSON Reports
- **HTML**: Visual report with tables, colors, recommendations
- **JSON**: Machine-readable for automation/scripts

---

## 🔄 Typical Workflow

### Step 1: Initial Assessment
```powershell
# Quick scan to see what's open
python Advanced_Port_Scanner.py -H target.com -p 80,443,22
```

### Step 2: Expanded Scanning
```powershell
# Scan more ports based on results
python Advanced_Port_Scanner.py -H target.com -p 1-10000 -t 100 --html initial_report.html
```

### Step 3: Vulnerability Analysis
```powershell
# Check for known CVEs
python Advanced_Port_Scanner.py -H target.com -p 1-10000 --cve --html vulnerability_report.html
```

### Step 4: Deep Dive (If Needed)
```powershell
# Full port range with SSL analysis
python Advanced_Port_Scanner.py -H target.com -p 1-65535 --ssl --cve --html complete_audit.html
```

### Step 5: Documentation
```powershell
# Generate final reports
python Advanced_Port_Scanner.py -H target.com -p 1-10000 ^ 
  --html final_report.html ^ 
  --json findings.json ^ 
  --cve
```

---

## 💡 Tips & Tricks

### Tip 1: Faster Scanning
```powershell
# Increase threads and reduce timeout
python Advanced_Port_Scanner.py -H example.com -p 1-10000 -t 200 --timeout 0.5
```

### Tip 2: Scanning from URL
```powershell
# Automatically extracts hostname
python Advanced_Port_Scanner.py -H https://example.com:8443 -p 80,443
```

### Tip 3: Multiple Port Ranges
```powershell
# Combine different port ranges
python Advanced_Port_Scanner.py -H example.com -p 20-25,53,80,443,1000-3000,3306,5432
```

### Tip 4: Custom Timeouts for Slow Networks
```powershell
# Increase timeout for unreliable connections
python Advanced_Port_Scanner.py -H example.com -p 1-1000 --timeout 5
```

### Tip 5: Testing Specific Services
```powershell
# Scan only database ports
python Advanced_Port_Scanner.py -H example.com -p 3306,5432,1433,27017 --cve --html databases.html
```

---

## ⚙️ Parameter Guide

| Parameter | Purpose | Default | Example |
|-----------|---------|---------|---------|
| `-H` | Target host | Required | `-H example.com` |
| `-p` | Ports to scan | `1-1000` | `-p 80,443,1000-2000` |
| `-t` | Thread count | `50` | `-t 100` |
| `--timeout` | Connection timeout (seconds) | `2` | `--timeout 5` |
| `--ssl` | Analyze SSL/TLS certificates | Off | `--ssl` |
| `--cve` | Look up CVEs | Off | `--cve` |
| `--html` | Generate HTML report | Off | `--html report.html` |
| `--json` | Generate JSON report | Off | `--json report.json` |
| `--payload` | Send custom payload | Off | `--payload "80:test"` |
| `--verbose` | Verbose output | Off | `--verbose` |

---

## 🚨 Common Issues & Fixes

### Issue: "Python not found"
**Fix**: Use full Python path:
```powershell
C:\Users\jayak\AppData\Local\Python\pythoncore-3.14-64\python.exe Advanced_Port_Scanner.py -H example.com
```

### Issue: "Could not resolve hostname"
**Fix**: Use IP address instead:
```powershell
python Advanced_Port_Scanner.py -H 93.184.216.34 -p 80,443
```

### Issue: "No open ports found"
**Possible reasons**:
- Firewall blocking the scan
- Target not reachable (check internet connection)
- All ports are filtered

**Try**:
```powershell
# Test with known open ports
python Advanced_Port_Scanner.py -H example.com -p 80,443,22,25
```

### Issue: "Scan too slow"
**Fix**: Increase threads and reduce timeout:
```powershell
python Advanced_Port_Scanner.py -H example.com -p 1-10000 -t 200 --timeout 0.5
```

### Issue: "False positives (ports showing as open)"
**Fix**: Increase timeout:
```powershell
python Advanced_Port_Scanner.py -H example.com -p 1-1000 --timeout 5
```

---

## ✅ Checklist for First Scan

- [ ] Verify target (do you have permission?)
- [ ] Python installed and working
- [ ] Advanced_Port_Scanner.py in current directory
- [ ] Choose port range (start small)
- [ ] Set appropriate thread count
- [ ] Specify output format (--html, --json, or both)
- [ ] Run the scan
- [ ] Review results
- [ ] Document findings

---

## 📞 Getting Help

### View Help Documentation
```powershell
python Advanced_Port_Scanner.py --help
```

### Review Examples
```powershell
python examples.py
```

### Check Configuration Templates
See `CONFIGURATIONS.md` for common scenarios

---

## 🎓 Learning Path

1. **Beginner**: Basic port scanning
   ```powershell
   python Advanced_Port_Scanner.py -H example.com
   ```

2. **Intermediate**: Custom ports and reports
   ```powershell
   python Advanced_Port_Scanner.py -H example.com -p 1-5000 --html report.html
   ```

3. **Advanced**: CVE lookup and vulnerability assessment
   ```powershell
   python Advanced_Port_Scanner.py -H example.com --cve --ssl --html vuln_report.html
   ```

4. **Expert**: Custom payloads and automation
   ```powershell
   python Advanced_Port_Scanner.py -H example.com -p 1-10000 --cve ^ 
     --payload "80:GET /admin HTTP/1.1" --html expert_scan.html
   ```

---

## 🔐 Security Best Practices

✅ **DO**:
- Get written approval before scanning
- Start with small port ranges
- Document all activities
- Review reports carefully
- Keep scans confidential
- Use for legitimate purposes

❌ **DON'T**:
- Scan without permission (illegal)
- Target systems you don't own
- Share results publicly
- Use for malicious purposes
- Ignore warnings in reports
- Use on critical systems without proper approval

---

**Happy Scanning! 🚀**

For detailed documentation, see `README.md`  
For configuration examples, see `CONFIGURATIONS.md`
