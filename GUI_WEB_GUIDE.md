# Advanced Port Scanner - GUI & Web Interfaces

## Two New Interfaces Available

Your Advanced Port Scanner now has **2 new user-friendly interfaces** besides the command-line:

### 1. **GUI Application** (Python Tkinter)
- Desktop application
- No web server needed
- Works completely offline
- Native Windows/Linux/Mac interface

### 2. **Web Application** (Flask)
- Access from any browser
- Beautiful responsive design
- Real-time scanning feedback
- Can be accessed from another computer

---

## 🖥️ Option 1: Graphical User Interface (GUI)

### Installation
```powershell
# No additional packages needed - uses built-in tkinter
```

### Running the GUI
```powershell
python GUI_Scanner.py
```

Or with full path:
```powershell
& "C:/Users/jayak/AppData/Local/Python/pythoncore-3.14-64/python.exe" "d:\Python\GUI_Scanner.py"
```

### GUI Features

✅ **Input Fields**
- Target Host/URL entry
- Port specification (single, comma-separated, ranges)
- Thread count slider (1-500)
- Timeout configuration

✅ **Scan Options (Checkboxes)**
- Analyze SSL/TLS certificates
- Look up CVEs for services
- Generate HTML reports
- Generate JSON reports

✅ **Real-time Output**
- Live scanning progress
- Color-coded results
  - 🟢 Green = Open ports
  - 🔴 Red = Closed/Filtered ports
  - 🔵 Blue = Info messages
- Auto-scrolling results window

✅ **Advanced Features**
- Start/Stop buttons
- Progress indicator
- Status updates
- Open report folder button

### GUI Screenshot Layout
```
┌──────────────────────────────────────────────┐
│  Advanced Port Scanner                       │
├──────────────────────────────────────────────┤
│                                              │
│  [Scan Configuration]                        │
│  Target: google.com                          │
│  Ports: 80,443,22,3306,5432                  │
│  Threads: 50        Timeout: 2               │
│                                              │
│  ☑ SSL Analysis  ☑ CVE Lookup                │
│  ☑ HTML Report   ☐ JSON Report               │
│                                              │
│  [▶ Start Scan] [⏹ Stop] [📁 Reports]        │
│                                              │
│  ┌─────────────────────────────────────────┐ │
│  │ Status: Ready                           │ │
│  │ ▓▓▓▓▓▓▓░░░░░░░ Scanning...             │ │
│  │ Results:                                │ │
│  │ [+] Port 80: OPEN - HTTP                │ │
│  │ [+] Port 443: OPEN - HTTPS              │ │
│  │ [!] Vulnerability Found: XSS            │ │
│  │ [+] Report saved: scan_report.html      │ │
│  └─────────────────────────────────────────┘ │
│                                              │
└──────────────────────────────────────────────┘
```

### GUI Usage Examples

**Example 1: Basic Website Scan**
1. Enter Host: `example.com`
2. Enter Ports: `80,443`
3. Check: SSL Analysis, CVE Lookup, HTML Report
4. Click: **Start Scan**
5. View results in real-time
6. Click: **Open Report Folder** to see HTML

**Example 2: Database Security Audit**
1. Enter Host: `db.company.com`
2. Enter Ports: `3306,5432,27017,6379`
3. Set Threads: `100`
4. Check all options
5. Click: **Start Scan**

**Example 3: Full Network Assessment**
1. Enter Host: `192.168.1.1`
2. Enter Ports: `1-10000`
3. Set Threads: `200`
4. Reduce Timeout: `1`
5. Click: **Start Scan**

---

## 🌐 Option 2: Web Application (Flask)

### Installation
```powershell
# First, install Flask
pip install flask flask-cors
```

If pip doesn't work, use the Python executable directly:
```powershell
& "C:/Users/jayak/AppData/Local/Python/pythoncore-3.14-64/python.exe" -m pip install flask flask-cors
```

### Running the Web Server
```powershell
python Web_Scanner.py
```

Or with full path:
```powershell
& "C:/Users/jayak/AppData/Local/Python/pythoncore-3.14-64/python.exe" "d:\Python\Web_Scanner.py"
```

### Expected Output
```
╔════════════════════════════════════════════════════════════╗
║      Advanced Port Scanner - Web Application               ║
║                                                            ║
║  Starting web server on http://localhost:5000             ║
║  Open your browser and navigate to this address           ║
║                                                            ║
║  Press Ctrl+C to stop the server                          ║
╚════════════════════════════════════════════════════════════╝
```

### Accessing the Web Interface

1. **Open Browser**
   - Chrome, Firefox, Safari, Edge, etc.

2. **Navigate to**
   ```
   http://localhost:5000
   ```

3. **You'll see**
   - Beautiful purple/blue gradient interface
   - Input fields for scan configuration
   - Real-time results display
   - Summary cards with statistics

### Web Interface Features

✅ **Modern Design**
- Responsive layout (works on mobile too)
- Color-coded severity levels
- Beautiful gradient background
- Professional styling

✅ **Configuration Options**
- Target host/URL input
- Port specification field
- Thread count selector
- Timeout configuration
- Checkboxes for options

✅ **Real-time Scanning**
- Live output console (like terminal)
- Progress bar animation
- Status updates
- Results table display

✅ **Results Display**
- Summary cards (open ports, scan time, etc.)
- Detailed results table
- Color-coded severity indicators
- Vulnerability listings

### Web Interface Workflow

```
1. Open http://localhost:5000 in browser
2. Enter target hostname/IP
3. Specify ports to scan
4. Check desired options (SSL, CVE, Reports)
5. Click "▶ Start Scan"
6. Watch real-time output
7. Review summary and detailed results
8. Download/view reports from filesystem
```

### Remote Access (Network Scanning)

**From Same Computer:**
```
http://localhost:5000
```

**From Another Computer (Same Network):**
```
http://YOUR_COMPUTER_IP:5000
```

Find your IP:
```powershell
ipconfig
# Look for "IPv4 Address: 192.168.x.x" or similar
```

**Example:**
```
http://192.168.1.100:5000
```

### Browser Compatibility
- ✅ Chrome / Chromium
- ✅ Firefox
- ✅ Safari
- ✅ Edge
- ✅ Mobile browsers

---

## 📋 Comparison: GUI vs Web

| Feature | GUI | Web |
|---------|-----|-----|
| **Installation** | None (tkinter built-in) | pip install flask |
| **Launch** | `python GUI_Scanner.py` | `python Web_Scanner.py` |
| **Access** | Local desktop only | Browser, any network |
| **Real-time Output** | ✅ Yes | ✅ Yes |
| **Offline** | ✅ Yes | ✅ Yes (local server) |
| **Mobile Access** | ❌ No | ✅ Responsive |
| **Beautiful UI** | ✅ Native | ✅ Modern |
| **Report Download** | ✅ Direct | ✅ Generated |
| **Multiple Users** | ❌ Single | ✅ Multiple (same network) |

---

## 🚀 Quick Start Commands

### GUI (Windows PowerShell)
```powershell
cd d:\Python
python GUI_Scanner.py
```

### Web (Windows PowerShell)
```powershell
cd d:\Python
pip install flask flask-cors  # First time only
python Web_Scanner.py
# Then open: http://localhost:5000
```

### GUI with Full Path
```powershell
& "C:/Users/jayak/AppData/Local/Python/pythoncore-3.14-64/python.exe" "d:\Python\GUI_Scanner.py"
```

### Web with Full Path
```powershell
& "C:/Users/jayak/AppData/Local/Python/pythoncore-3.14-64/python.exe" -m pip install flask flask-cors
& "C:/Users/jayak/AppData/Local/Python/pythoncore-3.14-64/python.exe" "d:\Python\Web_Scanner.py"
```

---

## 🔧 Troubleshooting

### GUI Issues

**Problem:** "ModuleNotFoundError: No module named 'tkinter'"
```
Solution: tkinter should be included with Python
Try reinstalling Python with tkinter support
```

**Problem:** GUI doesn't appear
```
Solution: Try with full Python path
& "C:/Users/jayak/AppData/Local/Python/pythoncore-3.14-64/python.exe" GUI_Scanner.py
```

### Web Issues

**Problem:** "ModuleNotFoundError: No module named 'flask'"
```powershell
# Install Flask
pip install flask flask-cors

# Or with full path
& "C:/Users/jayak/AppData/Local/Python/pythoncore-3.14-64/python.exe" -m pip install flask flask-cors
```

**Problem:** "Address already in use" port 5000
```
Solution: Another app is using port 5000
Either close that app or modify Web_Scanner.py:
Change: app.run(port=5000)
To:     app.run(port=5001)
Then access: http://localhost:5001
```

**Problem:** Can't access from another computer
```
Solution: Modify Web_Scanner.py:
Change: app.run(host='127.0.0.1')
To:     app.run(host='0.0.0.0')
Then use: http://YOUR_IP:5000
```

**Problem:** Port 5000 not working
```powershell
# Check if port is in use
netstat -ano | findstr :5000

# Kill the process
taskkill /PID <PID> /F
```

---

## 📊 Using Generated Reports

### HTML Reports (GUI/Web)
```
1. Reports saved in d:\Python\scan_report_*.html
2. Open in any browser
3. Professional formatting with:
   - Severity color coding
   - Vulnerability tables
   - CVE listings
   - Recommendations
   - Print-friendly design
```

### JSON Reports (CLI/GUI/Web)
```json
{
  "scan_info": {
    "target": "example.com",
    "duration_seconds": 15,
    "timestamp": "2026-05-30T10:30:00"
  },
  "open_ports": [
    {
      "port": 80,
      "service": "HTTP",
      "vulnerabilities": ["XSS", "CSRF"]
    }
  ]
}
```

---

## 🎯 Recommended Use Cases

### Use GUI When:
- You want a simple desktop application
- No network access/isolated machine
- Prefer traditional application interface
- Quick, one-off scans
- Single user

### Use Web When:
- You want a modern interface
- Need access from multiple computers
- Want to run on a server
- Prefer browser-based tools
- Multiple users on network
- Want mobile-friendly interface

---

## 🔐 Security Notes

- Both interfaces use the same secure scanner
- All scanning happens locally
- No data sent to external servers
- Results stored locally in d:\Python\
- Use responsibly - only scan authorized systems
- Get written permission before scanning

---

## 📞 Support

**Both interfaces support:**
- All command-line features
- Real-time progress monitoring
- Professional report generation
- CVE lookup integration
- SSL/TLS analysis
- Vulnerability assessment

**For help:**
1. Check QUICK_START.md
2. Review CONFIGURATIONS.md
3. See README.md for detailed docs
4. Run `python Advanced_Port_Scanner.py --help`

---

## 🎓 Learning Resources

- **Start Simple:** Scan google.com with default settings
- **Explore Features:** Enable SSL, CVE, and reports
- **Review Reports:** Check generated HTML/JSON files
- **Experiment:** Try different port ranges
- **Document:** Keep scan results for comparison

---

**Now Choose Your Interface:**
- 🖥️ **Desktop:** `python GUI_Scanner.py`
- 🌐 **Browser:** `python Web_Scanner.py` → http://localhost:5000

Enjoy secure scanning! 🚀
