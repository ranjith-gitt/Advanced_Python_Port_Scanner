#!/usr/bin/env python3
"""
Advanced Port Scanner - Practical Examples and Use Cases
Demonstrates various scanning scenarios and configurations
"""

import subprocess
import sys

# Python executable path - modify based on your setup
PYTHON = "C:/Users/jayak/AppData/Local/Python/pythoncore-3.14-64/python.exe"
SCANNER = "Advanced_Port_Scanner.py"


def run_scan(description, command):
    """Run a scan command and display results"""
    print("\n" + "="*70)
    print(f"📊 {description}")
    print("="*70)
    print(f"Command: {command}\n")
    
    try:
        subprocess.run(command, shell=True)
    except Exception as e:
        print(f"Error: {e}")


def main():
    """Display and run example scans"""
    
    print("""
╔════════════════════════════════════════════════════════════════════════════╗
║        ADVANCED PORT SCANNER - PRACTICAL EXAMPLES                          ║
║                                                                            ║
║  This file demonstrates various scanning scenarios and use cases          ║
╚════════════════════════════════════════════════════════════════════════════╝
    """)
    
    print("\n📋 AVAILABLE EXAMPLES:\n")
    
    examples = {
        "1": {
            "title": "Quick Scan - Top 1000 Commonly Used Ports",
            "description": "Fast scan of the target to identify main services",
            "command": f'{PYTHON} {SCANNER} -H example.com'
        },
        "2": {
            "title": "Specific Port Scanning",
            "description": "Scan only critical web and database ports",
            "command": f'{PYTHON} {SCANNER} -H example.com -p 22,80,443,3306,5432'
        },
        "3": {
            "title": "Complete Network Assessment",
            "description": "Full port range scan with HTML report generation",
            "command": f'{PYTHON} {SCANNER} -H example.com -p 1-10000 -t 100 --html network_assessment.html'
        },
        "4": {
            "title": "Security Vulnerability Assessment",
            "description": "Scan with CVE lookup and vulnerability analysis",
            "command": f'{PYTHON} {SCANNER} -H example.com -p 1-1000 --cve --html security_report.html'
        },
        "5": {
            "title": "Database Security Audit",
            "description": "Target common database ports",
            "command": f'{PYTHON} {SCANNER} -H db.example.com -p 3306,5432,27017,6379,1433 --cve --html db_audit.html'
        },
        "6": {
            "title": "Web Server Security Check",
            "description": "Comprehensive web server assessment",
            "command": f'{PYTHON} {SCANNER} -H https://example.com -p 80,443,8080,8443 --ssl --html web_report.html'
        },
        "7": {
            "title": "SSL/TLS Certificate Validation",
            "description": "Analyze SSL certificate validity and configuration",
            "command": f'{PYTHON} {SCANNER} -H example.com -p 443 --ssl'
        },
        "8": {
            "title": "Custom Vulnerability Testing",
            "description": "Test for specific vulnerabilities with custom payloads",
            "command": f'{PYTHON} {SCANNER} -H example.com -p 80 --payload "80:GET /../../../etc/passwd HTTP/1.1"'
        },
        "9": {
            "title": "Multi-Format Reporting",
            "description": "Generate both JSON and HTML reports for automation",
            "command": f'{PYTHON} {SCANNER} -H example.com -p 1-5000 --json findings.json --html findings.html --cve'
        },
        "10": {
            "title": "Fast Aggressive Scan",
            "description": "Maximum speed scan with high thread count",
            "command": f'{PYTHON} {SCANNER} -H example.com -p 1-65535 -t 250 --timeout 1 --html aggressive_scan.html'
        },
        "0": {
            "title": "Show Help",
            "description": "Display all available options",
            "command": f'{PYTHON} {SCANNER} --help'
        }
    }
    
    # Display all examples
    for key in sorted(examples.keys()):
        ex = examples[key]
        print(f"  {key}: {ex['title']}")
        print(f"     └─ {ex['description']}\n")
    
    # Get user selection
    print("\n" + "="*70)
    choice = input("Select an example to run (0-10) or 'q' to quit: ").strip()
    
    if choice.lower() == 'q':
        print("\n👋 Exiting...\n")
        sys.exit(0)
    
    if choice in examples:
        example = examples[choice]
        run_scan(example['title'], example['command'])
    else:
        print("\n❌ Invalid selection. Please try again.")
        main()


if __name__ == '__main__':
    main()
