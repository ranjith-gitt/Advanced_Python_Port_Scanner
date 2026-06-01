"""
Advanced Port Scanner - Web Application
Flask-based web interface for the port scanner
"""

from flask import Flask, render_template_string, request, jsonify, send_file
from flask_cors import CORS
import threading
import json
import os
from datetime import datetime
from collections import defaultdict
import sys

# Add current directory to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from Advanced_Port_Scanner import PortScanner, CVELookup, HTMLReportGenerator

app = Flask(__name__)
CORS(app)

# Store scan results
scan_results = {}
current_scan = None
scanning = False


# HTML Template
HTML_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Advanced Port Scanner - Web</title>
    <style>
        * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }
        
        body {
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            min-height: 100vh;
            padding: 20px;
        }
        
        .container {
            max-width: 1200px;
            margin: 0 auto;
            background: white;
            border-radius: 12px;
            box-shadow: 0 20px 60px rgba(0,0,0,0.3);
            overflow: hidden;
        }
        
        .header {
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
            padding: 40px 30px;
            text-align: center;
        }
        
        .header h1 {
            font-size: 2.5em;
            margin-bottom: 10px;
        }
        
        .header p {
            font-size: 1.1em;
            opacity: 0.9;
        }
        
        .content {
            padding: 30px;
        }
        
        .section {
            margin-bottom: 30px;
        }
        
        .section h2 {
            color: #667eea;
            border-bottom: 2px solid #667eea;
            padding-bottom: 10px;
            margin-bottom: 20px;
            font-size: 1.3em;
        }
        
        .form-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
            gap: 15px;
            margin-bottom: 20px;
        }
        
        .form-group {
            display: flex;
            flex-direction: column;
        }
        
        .form-group label {
            font-weight: 600;
            color: #333;
            margin-bottom: 8px;
            font-size: 0.95em;
        }
        
        .form-group input[type="text"],
        .form-group input[type="number"],
        .form-group select {
            padding: 12px;
            border: 2px solid #e0e0e0;
            border-radius: 6px;
            font-size: 1em;
            transition: border-color 0.3s;
        }
        
        .form-group input:focus,
        .form-group select:focus {
            outline: none;
            border-color: #667eea;
        }
        
        .form-group.full {
            grid-column: 1 / -1;
        }
        
        .checkbox-group {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 15px;
            margin: 20px 0;
        }
        
        .checkbox-label {
            display: flex;
            align-items: center;
            cursor: pointer;
            user-select: none;
        }
        
        .checkbox-label input[type="checkbox"] {
            width: 18px;
            height: 18px;
            margin-right: 10px;
            cursor: pointer;
        }
        
        .buttons {
            display: flex;
            gap: 10px;
            margin-top: 25px;
            flex-wrap: wrap;
        }
        
        button {
            padding: 14px 28px;
            border: none;
            border-radius: 6px;
            font-size: 1em;
            font-weight: 600;
            cursor: pointer;
            transition: all 0.3s;
            text-transform: uppercase;
            letter-spacing: 0.5px;
        }
        
        .btn-primary {
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
        }
        
        .btn-primary:hover:not(:disabled) {
            transform: translateY(-2px);
            box-shadow: 0 10px 25px rgba(102, 126, 234, 0.4);
        }
        
        .btn-primary:disabled {
            opacity: 0.6;
            cursor: not-allowed;
        }
        
        .btn-danger {
            background: #d32f2f;
            color: white;
        }
        
        .btn-danger:hover:not(:disabled) {
            background: #c62828;
        }
        
        .status-box {
            background: #f5f5f5;
            border-left: 4px solid #667eea;
            padding: 15px;
            border-radius: 4px;
            margin: 20px 0;
            font-weight: 500;
        }
        
        .status-box.success {
            border-left-color: #4caf50;
            color: #2e7d32;
        }
        
        .status-box.error {
            border-left-color: #d32f2f;
            color: #c62828;
        }
        
        .status-box.info {
            border-left-color: #2196f3;
            color: #1565c0;
        }
        
        .progress-bar {
            width: 100%;
            height: 8px;
            background: #e0e0e0;
            border-radius: 10px;
            overflow: hidden;
            margin: 15px 0;
            display: none;
        }
        
        .progress-bar.active {
            display: block;
        }
        
        .progress-fill {
            height: 100%;
            background: linear-gradient(90deg, #667eea 0%, #764ba2 100%);
            animation: pulse 1.5s infinite;
        }
        
        @keyframes pulse {
            0% { width: 0%; }
            50% { width: 100%; }
            100% { width: 0%; }
        }
        
        .results {
            margin-top: 30px;
            display: none;
        }
        
        .results.active {
            display: block;
        }
        
        .results-table {
            width: 100%;
            border-collapse: collapse;
            margin-top: 15px;
            box-shadow: 0 2px 10px rgba(0,0,0,0.05);
        }
        
        .results-table th {
            background: #667eea;
            color: white;
            padding: 15px;
            text-align: left;
            font-weight: 600;
        }
        
        .results-table td {
            padding: 12px 15px;
            border-bottom: 1px solid #e0e0e0;
        }
        
        .results-table tr:hover {
            background: #f9f9f9;
        }
        
        .port-open {
            color: #4caf50;
            font-weight: bold;
        }
        
        .port-closed {
            color: #d32f2f;
        }
        
        .severity-critical {
            color: #d32f2f;
            font-weight: bold;
            padding: 4px 8px;
            background: #ffebee;
            border-radius: 3px;
        }
        
        .severity-high {
            color: #f57c00;
            font-weight: bold;
            padding: 4px 8px;
            background: #fff3e0;
            border-radius: 3px;
        }
        
        .severity-medium {
            color: #fbc02d;
            font-weight: bold;
            padding: 4px 8px;
            background: #fffde7;
            border-radius: 3px;
        }
        
        .severity-low {
            color: #388e3c;
            font-weight: bold;
            padding: 4px 8px;
            background: #e8f5e9;
            border-radius: 3px;
        }
        
        .output-box {
            background: #1e1e1e;
            color: #00ff00;
            padding: 15px;
            border-radius: 6px;
            font-family: 'Courier New', monospace;
            font-size: 0.9em;
            height: 400px;
            overflow-y: auto;
            margin: 20px 0;
            line-height: 1.5;
        }
        
        .output-box .output-line {
            margin-bottom: 5px;
        }
        
        .output-box .open { color: #00ff00; }
        .output-box .closed { color: #ff6b6b; }
        .output-box .header { color: #4da6ff; font-weight: bold; }
        .output-box .info { color: #ffb366; }
        .output-box .vuln { color: #ff4444; font-weight: bold; }
        
        .summary-cards {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
            gap: 15px;
            margin: 20px 0;
        }
        
        .summary-card {
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
            padding: 20px;
            border-radius: 8px;
            text-align: center;
        }
        
        .summary-card .label {
            font-size: 0.85em;
            opacity: 0.9;
            margin-bottom: 10px;
        }
        
        .summary-card .value {
            font-size: 2em;
            font-weight: bold;
        }
        
        .help-text {
            color: #999;
            font-size: 0.85em;
            margin-top: 5px;
        }
        
        .footer {
            background: #f5f5f5;
            padding: 20px;
            text-align: center;
            color: #666;
            border-top: 1px solid #e0e0e0;
            font-size: 0.9em;
        }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🔍 Advanced Port Scanner</h1>
            <p>Web-based Network Security Assessment Tool</p>
        </div>
        
        <div class="content">
            <!-- Configuration Section -->
            <div class="section">
                <h2>Scan Configuration</h2>
                
                <div class="form-grid">
                    <div class="form-group">
                        <label for="host">Target Host/URL:</label>
                        <input type="text" id="host" value="google.com" placeholder="example.com or 192.168.1.1">
                        <div class="help-text">Hostname, domain, or IP address</div>
                    </div>
                    
                    <div class="form-group">
                        <label for="ports">Ports:</label>
                        <input type="text" id="ports" value="80,443,22" placeholder="80 or 80,443 or 1-1000">
                        <div class="help-text">Single, comma-separated, or ranges</div>
                    </div>
                    
                    <div class="form-group">
                        <label for="threads">Threads:</label>
                        <input type="number" id="threads" value="50" min="1" max="500">
                        <div class="help-text">Higher = faster but more resource intensive</div>
                    </div>
                    
                    <div class="form-group">
                        <label for="timeout">Timeout (seconds):</label>
                        <input type="number" id="timeout" value="2" min="0.5" max="10" step="0.5">
                        <div class="help-text">Connection timeout per port</div>
                    </div>
                </div>
                
                <div class="checkbox-group">
                    <label class="checkbox-label">
                        <input type="checkbox" id="ssl" checked>
                        Analyze SSL/TLS
                    </label>
                    <label class="checkbox-label">
                        <input type="checkbox" id="cve" checked>
                        Look up CVEs
                    </label>
                    <label class="checkbox-label">
                        <input type="checkbox" id="html-report">
                        Generate HTML
                    </label>
                    <label class="checkbox-label">
                        <input type="checkbox" id="json-report">
                        Generate JSON
                    </label>
                </div>
                
                <div class="buttons">
                    <button class="btn-primary" id="startBtn" onclick="startScan()">▶ Start Scan</button>
                    <button class="btn-danger" id="stopBtn" onclick="stopScan()" disabled>⏹ Stop Scan</button>
                </div>
            </div>
            
            <!-- Status Section -->
            <div class="section">
                <div id="statusBox" class="status-box" style="display: none;"></div>
                <div class="progress-bar" id="progressBar">
                    <div class="progress-fill"></div>
                </div>
            </div>
            
            <!-- Output Section -->
            <div class="section">
                <h2>Scan Results</h2>
                <div id="outputBox" class="output-box" style="display: none;"></div>
                
                <div id="resultsSection" class="results">
                    <h2>Summary</h2>
                    <div class="summary-cards" id="summaryCards"></div>
                    
                    <h2>Open Ports</h2>
                    <table class="results-table" id="resultsTable">
                        <thead>
                            <tr>
                                <th>Port</th>
                                <th>Service</th>
                                <th>Banner</th>
                                <th>Severity</th>
                                <th>Vulnerabilities</th>
                            </tr>
                        </thead>
                        <tbody id="resultsBody">
                        </tbody>
                    </table>
                </div>
            </div>
        </div>
        
        <div class="footer">
            <p>Advanced Port Scanner • Python Port Security Assessment Tool</p>
            <p>For security testing purposes only - Always get proper authorization before scanning</p>
        </div>
    </div>
    
    <script>
        let scanning = false;
        let scanId = null;
        
        function loadExamples() {
            // Load predefined examples on change
            const exampleSelect = document.getElementById('examples');
            if (!exampleSelect) return;
            
            const examples = {
                'quick': { host: 'google.com', ports: '80,443', threads: 50 },
                'web': { host: 'example.com', ports: '80,443,8080,8443', threads: 50 },
                'db': { host: 'localhost', ports: '3306,5432,27017,6379', threads: 50 },
                'full': { host: 'example.com', ports: '1-1000', threads: 100 }
            };
            
            exampleSelect.addEventListener('change', (e) => {
                const example = examples[e.target.value];
                if (example) {
                    document.getElementById('host').value = example.host;
                    document.getElementById('ports').value = example.ports;
                    document.getElementById('threads').value = example.threads;
                }
            });
        }
        
        function startScan() {
            const host = document.getElementById('host').value.trim();
            const ports = document.getElementById('ports').value.trim();
            const threads = parseInt(document.getElementById('threads').value);
            const timeout = parseFloat(document.getElementById('timeout').value);
            
            if (!host || !ports) {
                showStatus('Please fill in all required fields', 'error');
                return;
            }
            
            scanning = true;
            document.getElementById('startBtn').disabled = true;
            document.getElementById('stopBtn').disabled = false;
            document.getElementById('progressBar').classList.add('active');
            document.getElementById('outputBox').style.display = 'block';
            document.getElementById('outputBox').innerHTML = '';
            document.getElementById('resultsSection').classList.remove('active');
            
            showStatus('Starting scan...', 'info');
            
            fetch('/api/scan', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    host: host,
                    ports: ports,
                    threads: threads,
                    timeout: timeout,
                    ssl: document.getElementById('ssl').checked,
                    cve: document.getElementById('cve').checked,
                    html: document.getElementById('html-report').checked,
                    json: document.getElementById('json-report').checked
                })
            })
            .then(r => r.json())
            .then(data => {
                scanId = data.scan_id;
                monitorScan();
            })
            .catch(e => {
                showStatus('Error: ' + e, 'error');
                scanning = false;
                document.getElementById('startBtn').disabled = false;
                document.getElementById('stopBtn').disabled = true;
            });
        }
        
        function monitorScan() {
            if (!scanning || !scanId) return;
            
            fetch(`/api/scan/${scanId}`)
                .then(r => r.json())
                .then(data => {
                    updateOutput(data.output);
                    
                    if (data.status === 'complete') {
                        scanning = false;
                        document.getElementById('startBtn').disabled = false;
                        document.getElementById('stopBtn').disabled = true;
                        document.getElementById('progressBar').classList.remove('active');
                        
                        displayResults(data.results);
                        showStatus('Scan complete!', 'success');
                    } else if (data.status === 'error') {
                        scanning = false;
                        document.getElementById('startBtn').disabled = false;
                        document.getElementById('stopBtn').disabled = true;
                        showStatus('Scan error: ' + data.error, 'error');
                    } else {
                        setTimeout(monitorScan, 500);
                    }
                });
        }
        
        function updateOutput(output) {
            const box = document.getElementById('outputBox');
            box.innerHTML = output.split('\\n').map(line => {
                let className = '';
                if (line.includes('OPEN')) className = 'open';
                else if (line.includes('CLOSED')) className = 'closed';
                else if (line.includes('===')) className = 'header';
                else if (line.includes('[*]')) className = 'info';
                else if (line.includes('[!]')) className = 'vuln';
                
                return `<div class="output-line ${className}">${escapeHtml(line)}</div>`;
            }).join('');
            box.scrollTop = box.scrollHeight;
        }
        
        function displayResults(results) {
            if (!results || !results.open_ports) return;
            
            const summaryHtml = `
                <div class="summary-card">
                    <div class="label">Open Ports</div>
                    <div class="value">${results.open_ports.length}</div>
                </div>
                <div class="summary-card">
                    <div class="label">Closed/Filtered</div>
                    <div class="value">${results.closed_filtered}</div>
                </div>
                <div class="summary-card">
                    <div class="label">Scan Duration</div>
                    <div class="value">${results.duration.toFixed(1)}s</div>
                </div>
            `;
            document.getElementById('summaryCards').innerHTML = summaryHtml;
            
            let tableHtml = '';
            results.open_ports.forEach(port => {
                const severity = getSeverityClass(port.severity);
                const vulnerabilities = (port.vulnerabilities || []).join(', ') || 'None';
                tableHtml += `
                    <tr>
                        <td class="port-open">${port.port}</td>
                        <td>${port.service}</td>
                        <td>${escapeHtml(port.banner || 'N/A')}</td>
                        <td><span class="severity-${severity}">${port.severity}</span></td>
                        <td>${vulnerabilities}</td>
                    </tr>
                `;
            });
            
            document.getElementById('resultsBody').innerHTML = tableHtml;
            document.getElementById('resultsSection').classList.add('active');
        }
        
        function getSeverityClass(severity) {
            return severity.toLowerCase().replace(/\\s+/g, '-').split('-')[0];
        }
        
        function stopScan() {
            scanning = false;
            showStatus('Stopping scan...', 'info');
        }
        
        function showStatus(message, type) {
            const box = document.getElementById('statusBox');
            box.textContent = message;
            box.className = `status-box ${type}`;
            box.style.display = 'block';
        }
        
        function escapeHtml(text) {
            const map = {
                '&': '&amp;',
                '<': '&lt;',
                '>': '&gt;',
                '"': '&quot;',
                "'": '&#039;'
            };
            return text.replace(/[&<>"']/g, m => map[m]);
        }
        
        loadExamples();
    </script>
</body>
</html>
"""


@app.route('/')
def index():
    """Serve the main page"""
    return render_template_string(HTML_TEMPLATE)


@app.route('/api/scan', methods=['POST'])
def start_scan():
    """Start a new scan"""
    global scanning, current_scan
    
    if scanning:
        return jsonify({'error': 'Scan already in progress'}), 400
    
    try:
        data = request.json
        
        # Parse ports
        ports = []
        for part in data['ports'].split(','):
            part = part.strip()
            if '-' in part:
                start, end = map(int, part.split('-'))
                ports.extend(range(start, end + 1))
            else:
                ports.append(int(part))
        ports = sorted(set(ports))
        
        # Create scan result object
        scan_id = datetime.now().strftime("%Y%m%d_%H%M%S")
        scan_results[scan_id] = {
            'status': 'running',
            'output': '',
            'results': None,
            'host': data['host'],
            'ports': ports,
            'threads': data.get('threads', 50),
            'timeout': data.get('timeout', 2),
            'ssl': data.get('ssl', False),
            'cve': data.get('cve', False),
            'html': data.get('html', False),
            'json': data.get('json', False)
        }
        
        # Start scan in background thread
        threading.Thread(target=run_scan_thread, args=(scan_id,), daemon=True).start()
        
        return jsonify({'scan_id': scan_id})
    
    except Exception as e:
        return jsonify({'error': str(e)}), 400


@app.route('/api/scan/<scan_id>')
def get_scan_status(scan_id):
    """Get scan status and results"""
    if scan_id not in scan_results:
        return jsonify({'error': 'Scan not found'}), 404
    
    result = scan_results[scan_id]
    
    response = {
        'status': result['status'],
        'output': result.get('output', ''),
        'results': result.get('results')
    }
    
    if result['status'] == 'error':
        response['error'] = result.get('error')
    
    return jsonify(response)


def run_scan_thread(scan_id):
    """Run the actual scan in a thread"""
    global scanning
    
    try:
        scanning = True
        config = scan_results[scan_id]
        
        # Update output function
        def log_output(text):
            config['output'] += text + '\n'
        
        log_output(f"[*] Starting scan of {config['host']}\n")
        
        # Create scanner
        scanner = PortScanner(config['host'], config['ports'], config['timeout'], config['threads'])
        
        # Resolve host
        log_output(f"[*] Resolving {config['host']}...")
        try:
            import socket
            ip = socket.gethostbyname(scanner.host)
            log_output(f"[+] Resolved to {ip}\n")
        except:
            log_output(f"[!] Could not resolve hostname\n")
            scan_results[scan_id]['status'] = 'error'
            return
        
        # Perform scan
        log_output(f"\n=== ADVANCED PORT SCANNER ===\n")
        log_output(f"Target: {scanner.host}\n")
        log_output(f"Ports: {len(config['ports'])}\n")
        log_output(f"Threads: {config['threads']}\n\n")
        
        scanner.scan()
        
        # Log results
        duration = (scanner.end_time - scanner.start_time).total_seconds()
        log_output(f"\n=== SCAN SUMMARY ===\n")
        log_output(f"Completed in {duration:.2f} seconds\n")
        log_output(f"[+] Open Ports: {len(scanner.open_ports)}\n")
        log_output(f"[!] Closed/Filtered: {len(scanner.filtered_ports)}\n")
        
        if scanner.open_ports:
            log_output(f"\n=== OPEN PORTS ===\n")
            for port in sorted(scanner.open_ports.keys()):
                service = scanner.PORT_SERVICES.get(port, 'Unknown')
                banner = scanner.open_ports[port]
                log_output(f"[+] Port {port}/{service}: {banner}\n")
        
        # Vulnerability assessment
        if scanner.open_ports:
            log_output(f"\n=== VULNERABILITY ASSESSMENT ===\n")
            for port, banner in scanner.open_ports.items():
                service = scanner.PORT_SERVICES.get(port, 'Unknown')
                if service in scanner.VULNERABILITIES:
                    log_output(f"\n[!] {service} (Port {port})\n")
                    log_output(f"    Vulnerabilities:\n")
                    for vuln in scanner.VULNERABILITIES[service]:
                        log_output(f"      - {vuln}\n")
        
        # CVE Lookup
        if config['cve'] and scanner.open_ports:
            log_output(f"\n=== CVE LOOKUP ===\n")
            cve_lookup = CVELookup()
            for port in sorted(scanner.open_ports.keys()):
                service = scanner.PORT_SERVICES.get(port, 'Unknown')
                cves = cve_lookup.lookup_cves(service)
                if cves:
                    log_output(f"\n{service} (Port {port}):\n")
                    for cve in cves:
                        log_output(f"  [!] {cve}\n")
        
        # Generate reports
        if config['html'] or config['json']:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            if config['html']:
                html_file = f"scan_report_{timestamp}.html"
                HTMLReportGenerator.generate_html_report(scanner, html_file, CVELookup() if config['cve'] else None)
                log_output(f"\n[+] HTML Report: {html_file}\n")
            
            if config['json']:
                json_file = f"scan_report_{timestamp}.json"
                scanner.generate_report(json_file)
                log_output(f"[+] JSON Report: {json_file}\n")
        
        # Prepare results object
        results_data = {
            'open_ports': [],
            'closed_filtered': len(scanner.filtered_ports),
            'duration': duration
        }
        
        for port in sorted(scanner.open_ports.keys()):
            service = scanner.PORT_SERVICES.get(port, 'Unknown')
            banner = scanner.open_ports[port]
            vulns = scanner.VULNERABILITIES.get(service, [])
            
            # Determine severity
            if service in ['FTP', 'TELNET', 'MongoDB', 'Redis', 'SNMP']:
                severity = 'CRITICAL'
            elif service in ['MySQL', 'PostgreSQL', 'MSSQL', 'RDP', 'HTTP']:
                severity = 'HIGH'
            elif service in ['SSH', 'SMTP', 'LDAP']:
                severity = 'MEDIUM'
            else:
                severity = 'LOW'
            
            results_data['open_ports'].append({
                'port': port,
                'service': service,
                'banner': banner,
                'severity': severity,
                'vulnerabilities': vulns
            })
        
        scan_results[scan_id]['results'] = results_data
        scan_results[scan_id]['status'] = 'complete'
        log_output(f"\n[+] Scan complete!")
        
    except Exception as e:
        scan_results[scan_id]['status'] = 'error'
        scan_results[scan_id]['error'] = str(e)
    finally:
        scanning = False


if __name__ == '__main__':
    print("""
    ╔════════════════════════════════════════════════════════════╗
    ║      Advanced Port Scanner - Web Application               ║
    ║                                                            ║
    ║  Starting web server on http://localhost:5000             ║
    ║  Open your browser and navigate to this address           ║
    ║                                                            ║
    ║  Press Ctrl+C to stop the server                          ║
    ╚════════════════════════════════════════════════════════════╝
    """)
    
    try:
        app.run(debug=False, host='127.0.0.1', port=5000)
    except KeyboardInterrupt:
        print("\n\nServer stopped.")
