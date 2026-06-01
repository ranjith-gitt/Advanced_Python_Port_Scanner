"""
Advanced Port Scanner - GUI Application
Tkinter-based graphical interface for the port scanner
"""

import tkinter as tk
from tkinter import ttk, messagebox, filedialog, scrolledtext
import threading
import socket
from datetime import datetime
import json
from urllib.parse import urlparse
from collections import defaultdict
import sys
import os

# Add current directory to path to import the scanner
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from Advanced_Port_Scanner import PortScanner, CVELookup, HTMLReportGenerator, PayloadSender


class PortScannerGUI:
    """GUI Application for Advanced Port Scanner"""
    
    def __init__(self, root):
        self.root = root
        self.root.title("Advanced Port Scanner")
        self.root.geometry("900x700")
        self.root.resizable(True, True)
        
        # Configure style
        style = ttk.Style()
        style.theme_use('clam')
        
        # Variables
        self.scanning = False
        self.scanner = None
        
        # Create UI
        self.create_widgets()
        
    def create_widgets(self):
        """Create GUI widgets"""
        
        # Main container
        main_frame = ttk.Frame(self.root, padding="10")
        main_frame.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))
        
        # Configure grid weights for resizing
        self.root.columnconfigure(0, weight=1)
        self.root.rowconfigure(0, weight=1)
        main_frame.columnconfigure(0, weight=1)
        main_frame.rowconfigure(4, weight=1)
        
        # ===== INPUT SECTION =====
        input_frame = ttk.LabelFrame(main_frame, text="Scan Configuration", padding="10")
        input_frame.grid(row=0, column=0, sticky=(tk.W, tk.E), pady=5)
        input_frame.columnconfigure(1, weight=1)
        
        # Host input
        ttk.Label(input_frame, text="Target Host/URL:").grid(row=0, column=0, sticky=tk.W, padx=5, pady=5)
        self.host_var = tk.StringVar(value="google.com")
        ttk.Entry(input_frame, textvariable=self.host_var, width=50).grid(row=0, column=1, sticky=(tk.W, tk.E), padx=5, pady=5)
        
        # Ports input
        ttk.Label(input_frame, text="Ports:").grid(row=1, column=0, sticky=tk.W, padx=5, pady=5)
        self.ports_var = tk.StringVar(value="80,443,22,3306,5432")
        ttk.Entry(input_frame, textvariable=self.ports_var, width=50).grid(row=1, column=1, sticky=(tk.W, tk.E), padx=5, pady=5)
        ttk.Label(input_frame, text="Examples: 80  |  80,443  |  1-1000  |  80,443,1000-2000", font=("Arial", 8), foreground="gray").grid(row=2, column=1, sticky=tk.W, padx=5)
        
        # Threads input
        ttk.Label(input_frame, text="Threads:").grid(row=3, column=0, sticky=tk.W, padx=5, pady=5)
        self.threads_var = tk.StringVar(value="50")
        ttk.Spinbox(input_frame, from_=1, to=500, textvariable=self.threads_var, width=10).grid(row=3, column=1, sticky=tk.W, padx=5, pady=5)
        
        # Timeout input
        ttk.Label(input_frame, text="Timeout (seconds):").grid(row=4, column=0, sticky=tk.W, padx=5, pady=5)
        self.timeout_var = tk.StringVar(value="2")
        ttk.Spinbox(input_frame, from_=0.5, to=10, increment=0.5, textvariable=self.timeout_var, width=10).grid(row=4, column=1, sticky=tk.W, padx=5, pady=5)
        
        # ===== OPTIONS SECTION =====
        options_frame = ttk.LabelFrame(main_frame, text="Scan Options", padding="10")
        options_frame.grid(row=1, column=0, sticky=(tk.W, tk.E), pady=5)
        
        self.ssl_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(options_frame, text="Analyze SSL/TLS Certificate", variable=self.ssl_var).grid(row=0, column=0, sticky=tk.W, padx=5, pady=3)
        
        self.cve_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(options_frame, text="Look up CVEs for Services", variable=self.cve_var).grid(row=0, column=1, sticky=tk.W, padx=5, pady=3)
        
        self.html_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(options_frame, text="Generate HTML Report", variable=self.html_var).grid(row=1, column=0, sticky=tk.W, padx=5, pady=3)
        
        self.json_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(options_frame, text="Generate JSON Report", variable=self.json_var).grid(row=1, column=1, sticky=tk.W, padx=5, pady=3)
        
        # ===== BUTTON SECTION =====
        button_frame = ttk.Frame(main_frame)
        button_frame.grid(row=2, column=0, sticky=(tk.W, tk.E), pady=10)
        button_frame.columnconfigure(1, weight=1)
        
        self.scan_button = ttk.Button(button_frame, text="▶ Start Scan", command=self.start_scan, width=20)
        self.scan_button.grid(row=0, column=0, padx=5)
        
        self.stop_button = ttk.Button(button_frame, text="⏹ Stop Scan", command=self.stop_scan, state=tk.DISABLED, width=20)
        self.stop_button.grid(row=0, column=1, padx=5)
        
        ttk.Button(button_frame, text="📁 Open Report Folder", command=self.open_report_folder, width=20).grid(row=0, column=2, padx=5)
        
        # ===== STATUS SECTION =====
        status_frame = ttk.LabelFrame(main_frame, text="Status", padding="5")
        status_frame.grid(row=3, column=0, sticky=(tk.W, tk.E), pady=5)
        status_frame.columnconfigure(0, weight=1)
        
        self.status_var = tk.StringVar(value="Ready")
        status_label = ttk.Label(status_frame, textvariable=self.status_var, foreground="green", font=("Arial", 10, "bold"))
        status_label.grid(row=0, column=0, sticky=tk.W, padx=5, pady=5)
        
        # Progress bar
        self.progress = ttk.Progressbar(status_frame, mode='indeterminate')
        self.progress.grid(row=1, column=0, sticky=(tk.W, tk.E), padx=5, pady=5)
        
        # ===== OUTPUT SECTION =====
        output_frame = ttk.LabelFrame(main_frame, text="Scan Results", padding="5")
        output_frame.grid(row=4, column=0, sticky=(tk.W, tk.E, tk.N, tk.S), pady=5)
        output_frame.columnconfigure(0, weight=1)
        output_frame.rowconfigure(0, weight=1)
        
        # Text output with scrollbar
        self.output_text = scrolledtext.ScrolledText(output_frame, height=15, width=100, state=tk.DISABLED, font=("Courier", 9))
        self.output_text.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S), padx=5, pady=5)
        
        # Configure text tags for coloring
        self.output_text.tag_configure("open", foreground="green", font=("Courier", 9, "bold"))
        self.output_text.tag_configure("closed", foreground="red")
        self.output_text.tag_configure("vuln", foreground="darkred", font=("Courier", 9, "bold"))
        self.output_text.tag_configure("info", foreground="blue")
        self.output_text.tag_configure("header", foreground="darkblue", font=("Courier", 10, "bold"))
    
    def parse_ports(self, port_string):
        """Parse port specification"""
        try:
            ports = []
            for part in port_string.split(','):
                part = part.strip()
                if '-' in part:
                    start, end = map(int, part.split('-'))
                    ports.extend(range(start, end + 1))
                else:
                    ports.append(int(part))
            return sorted(set(ports))
        except ValueError:
            raise ValueError("Invalid port specification")
    
    def update_output(self, text, tag=""):
        """Update output text box"""
        self.output_text.config(state=tk.NORMAL)
        self.output_text.insert(tk.END, text + "\n", tag)
        self.output_text.see(tk.END)
        self.output_text.config(state=tk.DISABLED)
        self.root.update()
    
    def start_scan(self):
        """Start the scan in a separate thread"""
        
        # Validation
        host = self.host_var.get().strip()
        if not host:
            messagebox.showerror("Error", "Please enter a target host")
            return
        
        try:
            ports = self.parse_ports(self.ports_var.get())
            threads = int(self.threads_var.get())
            timeout = float(self.timeout_var.get())
        except ValueError as e:
            messagebox.showerror("Error", f"Invalid input: {str(e)}")
            return
        
        # Clear output
        self.output_text.config(state=tk.NORMAL)
        self.output_text.delete(1.0, tk.END)
        self.output_text.config(state=tk.DISABLED)
        
        # Disable/Enable buttons
        self.scan_button.config(state=tk.DISABLED)
        self.stop_button.config(state=tk.NORMAL)
        self.scanning = True
        
        # Run scan in separate thread
        scan_thread = threading.Thread(target=self.run_scan, args=(host, ports, threads, timeout))
        scan_thread.daemon = True
        scan_thread.start()
    
    def run_scan(self, host, ports, threads, timeout):
        """Run the actual scan"""
        try:
            self.progress.start()
            self.status_var.set("Resolving host...")
            self.root.update()
            
            # Create scanner
            self.scanner = PortScanner(host, ports, timeout, threads)
            
            # Resolve host
            self.update_output(f"[*] Resolving {host}...", "info")
            if not self.scanner.resolve_host():
                self.update_output("[!] Could not resolve hostname", "vuln")
                self.scanning = False
                return
            
            # Start scan
            self.status_var.set("Scanning...")
            self.update_output(f"\n{'='*70}", "header")
            self.update_output(f"ADVANCED PORT SCANNER", "header")
            self.update_output(f"{'='*70}", "header")
            self.update_output(f"Target: {self.scanner.host}")
            self.update_output(f"Ports: {len(ports)}")
            self.update_output(f"Threads: {threads}\n")
            
            self.scanner.scan()
            
            if not self.scanning:
                self.update_output("\n[!] Scan cancelled by user", "vuln")
                return
            
            # Print summary
            duration = (self.scanner.end_time - self.scanner.start_time).total_seconds()
            self.update_output(f"\n{'='*70}\nSCAN SUMMARY\n{'='*70}")
            self.update_output(f"Completed in {duration:.2f} seconds")
            self.update_output(f"Open Ports: {len(self.scanner.open_ports)}", "open")
            self.update_output(f"Closed/Filtered: {len(self.scanner.filtered_ports)}", "closed")
            
            if self.scanner.open_ports:
                self.update_output(f"\n{'='*70}\nOPEN PORTS DETAILS\n{'='*70}")
                for port in sorted(self.scanner.open_ports.keys()):
                    service = self.scanner.PORT_SERVICES.get(port, 'Unknown')
                    banner = self.scanner.open_ports[port]
                    self.update_output(f"Port {port}/{service}: {banner}", "open")
            
            # Vulnerability assessment
            if self.scanner.open_ports:
                self.update_output(f"\n{'='*70}\nVULNERABILITY ASSESSMENT\n{'='*70}\n")
                from collections import defaultdict
                
                for port, banner in self.scanner.open_ports.items():
                    service = self.scanner.PORT_SERVICES.get(port, 'Unknown')
                    if service in self.scanner.VULNERABILITIES:
                        severity = self.scanner.get_severity(service).split('\033')[0]
                        self.update_output(f"\n[!] {service} (Port {port})", "vuln")
                        self.update_output(f"    Vulnerabilities:")
                        for vuln in self.scanner.VULNERABILITIES[service]:
                            self.update_output(f"      - {vuln}")
            
            # CVE Lookup
            if self.cve_var.get() and self.scanner.open_ports:
                self.update_output(f"\n{'='*70}\nCVE LOOKUP\n{'='*70}\n")
                cve_lookup = CVELookup()
                for port in sorted(self.scanner.open_ports.keys()):
                    service = self.scanner.PORT_SERVICES.get(port, 'Unknown')
                    cves = cve_lookup.lookup_cves(service)
                    if cves:
                        self.update_output(f"\nService: {service} (Port {port})", "vuln")
                        for cve in cves:
                            self.update_output(f"  [!] {cve}")
            
            # Generate reports
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            
            if self.html_var.get():
                html_file = f"scan_report_{timestamp}.html"
                HTMLReportGenerator.generate_html_report(
                    self.scanner, 
                    html_file, 
                    CVELookup() if self.cve_var.get() else None
                )
                self.update_output(f"\n[+] HTML Report saved: {html_file}", "open")
            
            if self.json_var.get():
                json_file = f"scan_report_{timestamp}.json"
                self.scanner.generate_report(json_file)
                self.update_output(f"[+] JSON Report saved: {json_file}", "open")
            
            self.update_output("\n[+] Scan complete!", "open")
            self.status_var.set("Scan Complete")
            
        except Exception as e:
            self.update_output(f"\n[!] Error: {str(e)}", "vuln")
            self.status_var.set(f"Error: {str(e)}")
        finally:
            self.progress.stop()
            self.scanning = False
            self.scan_button.config(state=tk.NORMAL)
            self.stop_button.config(state=tk.DISABLED)
    
    def stop_scan(self):
        """Stop the scan"""
        self.scanning = False
        self.update_output("\n[*] Stopping scan...", "info")
        self.status_var.set("Scan stopped")
    
    def open_report_folder(self):
        """Open the report folder"""
        try:
            import subprocess
            subprocess.Popen(f'explorer "{os.getcwd()}"')
        except Exception as e:
            messagebox.showerror("Error", f"Could not open folder: {str(e)}")


def main():
    """Main entry point"""
    root = tk.Tk()
    app = PortScannerGUI(root)
    root.mainloop()


if __name__ == '__main__':
    main()
