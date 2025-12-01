#!/usr/bin/env python3
"""
NSE Integration Test Suite

Interactive test script for validating Nmap NSE integration with 5 test modes:
1. NSE Vulnerability Scan (all services)
2. Service Version Detection (all services)
3. Service-Specific Quick Checks (FTP/SMB/MySQL)
4. Full Test Suite (all tests)
5. Custom (single service)

Test against Metasploitable 2 or custom targets.
"""

import sys
import json
from typing import Dict, List, Any
from apfa_agent.llm_tools import (
    run_nmap_vuln_scan,
    check_service_version,
    check_ftp_anonymous_login,
    check_smb_null_session,
    check_mysql_default_creds
)

# ANSI color codes for pretty output
class Colors:
    HEADER = '\033[95m'
    OKBLUE = '\033[94m'
    OKCYAN = '\033[96m'
    OKGREEN = '\033[92m'
    WARNING = '\033[93m'
    FAIL = '\033[91m'
    ENDC = '\033[0m'
    BOLD = '\033[1m'
    UNDERLINE = '\033[4m'


def print_header(text: str):
    """Print a formatted header"""
    print(f"\n{Colors.HEADER}{Colors.BOLD}{'='*80}{Colors.ENDC}")
    print(f"{Colors.HEADER}{Colors.BOLD}{text.center(80)}{Colors.ENDC}")
    print(f"{Colors.HEADER}{Colors.BOLD}{'='*80}{Colors.ENDC}\n")


def print_success(text: str):
    """Print success message"""
    print(f"{Colors.OKGREEN}✅ {text}{Colors.ENDC}")


def print_failure(text: str):
    """Print failure message"""
    print(f"{Colors.FAIL}❌ {text}{Colors.ENDC}")


def print_warning(text: str):
    """Print warning message"""
    print(f"{Colors.WARNING}⚠️  {text}{Colors.ENDC}")


def print_info(text: str):
    """Print info message"""
    print(f"{Colors.OKCYAN}ℹ️  {text}{Colors.ENDC}")


def print_result(result: Dict[str, Any], indent: int = 0):
    """Print formatted result dictionary"""
    prefix = "  " * indent
    for key, value in result.items():
        if isinstance(value, dict):
            print(f"{prefix}{Colors.BOLD}{key}:{Colors.ENDC}")
            print_result(value, indent + 1)
        elif isinstance(value, list):
            print(f"{prefix}{Colors.BOLD}{key}:{Colors.ENDC}")
            for item in value:
                if isinstance(item, dict):
                    print_result(item, indent + 1)
                else:
                    print(f"{prefix}  - {item}")
        else:
            print(f"{prefix}{Colors.BOLD}{key}:{Colors.ENDC} {value}")


# Metasploitable 2 default test targets
METASPLOITABLE2_SERVICES = {
    "ftp": {"port": 21, "description": "vsftpd 2.3.4 (backdoor vulnerability)"},
    "ssh": {"port": 22, "description": "OpenSSH 4.7p1"},
    "telnet": {"port": 23, "description": "Linux telnetd"},
    "smtp": {"port": 25, "description": "Postfix smtpd"},
    "http": {"port": 80, "description": "Apache httpd 2.2.8"},
    "https": {"port": 443, "description": "Apache httpd 2.2.8 (SSL)"},
    "smb": {"port": 445, "description": "Samba smbd 3.X (multiple vulnerabilities)"},
    "mysql": {"port": 3306, "description": "MySQL 5.0.51a (weak auth)"},
    "postgresql": {"port": 5432, "description": "PostgreSQL DB 8.3.0"},
    "vnc": {"port": 5900, "description": "VNC (protocol 3.3)"},
    "irc": {"port": 6667, "description": "UnrealIRCd (backdoor vulnerability)"},
    "distcc": {"port": 3632, "description": "distccd v1 (CVE-2004-2687)"}
}


def test_nse_vuln_scan(target_ip: str, services: List[str] | None = None):
    """Test 1: NSE Vulnerability Scan"""
    print_header("Test 1: NSE Vulnerability Scan")
    
    if services is None:
        services = list(METASPLOITABLE2_SERVICES.keys())
    
    results = []
    
    for service in services:
        if service not in METASPLOITABLE2_SERVICES:
            print_warning(f"Unknown service: {service}")
            continue
        
        svc_info = METASPLOITABLE2_SERVICES[service]
        port = svc_info["port"]
        description = svc_info["description"]
        
        print(f"\n{Colors.BOLD}Testing {service.upper()} (port {port}){Colors.ENDC}")
        print(f"Expected: {description}")
        
        # Determine appropriate NSE scripts
        script_mappings = {
            "ftp": "ftp-anon,ftp-vsftpd-backdoor",
            "ssh": "ssh-auth-methods,ssh2-enum-algos",
            "telnet": "telnet-encryption",
            "smtp": "smtp-commands,smtp-vuln-cve2010-4344",
            "http": "http-enum,http-vuln-*",
            "https": "http-enum,http-vuln-*",
            "smb": "smb-vuln-*,smb-enum-shares",
            "mysql": "mysql-empty-password,mysql-vuln-*",
            "postgresql": "pgsql-brute",
            "vnc": "vnc-info",
            "irc": "irc-unrealircd-backdoor",
            "distcc": "distcc-cve2004-2687"
        }
        
        scripts = script_mappings.get(service, "vuln")
        
        # Run NSE scan
        result = run_nmap_vuln_scan(target_ip, port, scripts=scripts, timeout=60)
        
        # Print results
        if result.get('error'):
            print_failure(f"Scan failed: {result['error']}")
        elif result.get('vulnerable'):
            print_success(f"Vulnerability confirmed! ({result['total_vulns_found']} issues)")
            
            # Show service version
            if result.get('service', {}).get('version'):
                print_info(f"Detected version: {result['service']['product']} {result['service']['version']}")
            
            # Show vulnerabilities
            for vuln in result['vulnerabilities']:
                if vuln.get('vulnerable'):
                    severity_color = Colors.FAIL if vuln['severity'] in ['critical', 'high'] else Colors.WARNING
                    print(f"  {severity_color}• {vuln['script']}: {vuln['severity'].upper()}{Colors.ENDC}")
                    if vuln.get('cves'):
                        print(f"    CVEs: {', '.join(vuln['cves'])}")
        else:
            print_warning("No vulnerabilities detected by NSE")
        
        results.append({
            "service": service,
            "port": port,
            "result": result
        })
    
    return results


def test_service_version_detection(target_ip: str, services: List[str] | None = None):
    """Test 2: Service Version Detection"""
    print_header("Test 2: Service Version Detection")
    
    if services is None:
        services = list(METASPLOITABLE2_SERVICES.keys())
    
    results = []
    
    for service in services:
        if service not in METASPLOITABLE2_SERVICES:
            print_warning(f"Unknown service: {service}")
            continue
        
        svc_info = METASPLOITABLE2_SERVICES[service]
        port = svc_info["port"]
        
        print(f"\n{Colors.BOLD}Detecting {service.upper()} version (port {port}){Colors.ENDC}")
        
        # Run version detection
        result = check_service_version(target_ip, port, timeout=60)
        
        # Print results
        if result.get('error'):
            print_failure(f"Detection failed: {result['error']}")
        else:
            if result.get('product') and result.get('version'):
                print_success(f"Detected: {result['product']} {result['version']}")
                print_info(f"Confidence: {result['confidence']}/10")
                
                if result.get('extrainfo'):
                    print(f"  Extra info: {result['extrainfo']}")
                if result.get('ostype'):
                    print(f"  OS type: {result['ostype']}")
            else:
                print_warning("Version detection returned no results")
        
        results.append({
            "service": service,
            "port": port,
            "result": result
        })
    
    return results


def test_quick_checks(target_ip: str):
    """Test 3: Service-Specific Quick Checks"""
    print_header("Test 3: Service-Specific Quick Checks")
    
    results = {}
    
    # Test FTP anonymous login
    print(f"\n{Colors.BOLD}Testing FTP Anonymous Login (port 21){Colors.ENDC}")
    ftp_result = check_ftp_anonymous_login(target_ip, 21)
    
    if ftp_result.get('error'):
        print_failure(f"Check failed: {ftp_result['error']}")
    elif ftp_result.get('vulnerable'):
        print_success("Anonymous login ALLOWED")
        if ftp_result.get('banner'):
            print_info(f"Banner: {ftp_result['banner']}")
    else:
        print_warning("Anonymous login DENIED")
    
    results['ftp'] = ftp_result
    
    # Test SMB null session
    print(f"\n{Colors.BOLD}Testing SMB Null Session (port 445){Colors.ENDC}")
    smb_result = check_smb_null_session(target_ip)
    
    if smb_result.get('error'):
        print_failure(f"Check failed: {smb_result['error']}")
    elif smb_result.get('vulnerable'):
        print_success(f"Null session ALLOWED ({len(smb_result.get('shares', []))} shares accessible)")
        if smb_result.get('shares'):
            print_info("Accessible shares:")
            for share in smb_result['shares']:
                print(f"  - {share}")
    else:
        print_warning("Null session DENIED")
    
    results['smb'] = smb_result
    
    # Test MySQL default credentials
    print(f"\n{Colors.BOLD}Testing MySQL Default Credentials (port 3306){Colors.ENDC}")
    mysql_result = check_mysql_default_creds(target_ip, 3306)
    
    if mysql_result.get('error'):
        print_failure(f"Check failed: {mysql_result['error']}")
    elif mysql_result.get('vulnerable'):
        creds = mysql_result.get('credentials', {})
        print_success(f"Default credentials found: {creds.get('username')}:{creds.get('password')}")
    else:
        print_warning("No default credentials found")
    
    results['mysql'] = mysql_result
    
    return results


def test_full_suite(target_ip: str):
    """Test 4: Full Test Suite"""
    print_header("Test 4: Full Test Suite (All Tests)")
    
    all_results = {}
    
    # Run all tests
    print_info("Running NSE vulnerability scans...")
    all_results['vuln_scans'] = test_nse_vuln_scan(target_ip)
    
    print_info("\nRunning service version detection...")
    all_results['version_detection'] = test_service_version_detection(target_ip)
    
    print_info("\nRunning quick checks...")
    all_results['quick_checks'] = test_quick_checks(target_ip)
    
    # Summary
    print_header("Test Suite Summary")
    
    vuln_count = sum(1 for r in all_results['vuln_scans'] if r['result'].get('vulnerable'))
    version_count = sum(1 for r in all_results['version_detection'] 
                       if r['result'].get('product') and r['result'].get('version'))
    quick_check_count = sum(1 for r in all_results['quick_checks'].values() if r.get('vulnerable'))
    
    print(f"\n{Colors.BOLD}Vulnerability Scans:{Colors.ENDC}")
    print_success(f"{vuln_count}/{len(all_results['vuln_scans'])} services found vulnerable")
    
    print(f"\n{Colors.BOLD}Version Detection:{Colors.ENDC}")
    print_success(f"{version_count}/{len(all_results['version_detection'])} services detected")
    
    print(f"\n{Colors.BOLD}Quick Checks:{Colors.ENDC}")
    print_success(f"{quick_check_count}/{len(all_results['quick_checks'])} checks passed")
    
    return all_results


def test_custom_service(target_ip: str):
    """Test 5: Custom Single Service"""
    print_header("Test 5: Custom Service Test")
    
    # Show available services
    print(f"{Colors.BOLD}Available services:{Colors.ENDC}")
    for i, (service, info) in enumerate(METASPLOITABLE2_SERVICES.items(), 1):
        print(f"  {i}. {service.upper()} (port {info['port']}) - {info['description']}")
    
    print(f"\nOr enter custom:")
    print("  99. Custom port")
    
    try:
        choice = input(f"\n{Colors.BOLD}Select service (1-{len(METASPLOITABLE2_SERVICES)} or 99): {Colors.ENDC}").strip()
        choice = int(choice)
        
        if choice == 99:
            # Custom port
            port = int(input(f"{Colors.BOLD}Enter port number: {Colors.ENDC}").strip())
            scripts = input(f"{Colors.BOLD}Enter NSE scripts (default: vuln): {Colors.ENDC}").strip() or "vuln"
            
            print(f"\nTesting custom port {port} with scripts: {scripts}")
            result = run_nmap_vuln_scan(target_ip, port, scripts=scripts, timeout=60)
            
            if result.get('error'):
                print_failure(f"Scan failed: {result['error']}")
            elif result.get('vulnerable'):
                print_success(f"Vulnerability found! ({result['total_vulns_found']} issues)")
                print_result(result)
            else:
                print_warning("No vulnerabilities detected")
            
            return result
        
        elif 1 <= choice <= len(METASPLOITABLE2_SERVICES):
            service = list(METASPLOITABLE2_SERVICES.keys())[choice - 1]
            return test_nse_vuln_scan(target_ip, [service])
        
        else:
            print_failure("Invalid choice")
            return None
    
    except (ValueError, KeyboardInterrupt):
        print_failure("\nInvalid input or cancelled")
        return None


def main():
    """Main interactive test menu"""
    print_header("NSE Integration Test Suite")
    
    # Get target IP
    default_ip = "192.168.126.128"  # Metasploitable 2 default
    target_ip = input(f"\n{Colors.BOLD}Enter target IP (default: {default_ip}): {Colors.ENDC}").strip()
    
    if not target_ip:
        target_ip = default_ip
        print_info(f"Using default target: {target_ip}")
    
    # Main menu
    while True:
        print(f"\n{Colors.BOLD}{'='*80}{Colors.ENDC}")
        print(f"{Colors.BOLD}Select Test Mode:{Colors.ENDC}")
        print(f"  1. NSE Vulnerability Scan (all services)")
        print(f"  2. Service Version Detection (all services)")
        print(f"  3. Service-Specific Quick Checks (FTP/SMB/MySQL)")
        print(f"  4. Full Test Suite (all tests)")
        print(f"  5. Custom (single service)")
        print(f"  6. Change target IP")
        print(f"  0. Exit")
        print(f"{Colors.BOLD}{'='*80}{Colors.ENDC}")
        
        try:
            choice = input(f"\n{Colors.BOLD}Enter choice (0-6): {Colors.ENDC}").strip()
            
            if choice == "1":
                results = test_nse_vuln_scan(target_ip)
                
                # Ask to save results
                save = input(f"\n{Colors.BOLD}Save results to file? (y/n): {Colors.ENDC}").strip().lower()
                if save == 'y':
                    filename = f"nse_vuln_scan_{target_ip.replace('.', '_')}.json"
                    with open(filename, 'w') as f:
                        json.dump(results, f, indent=2)
                    print_success(f"Results saved to {filename}")
            
            elif choice == "2":
                results = test_service_version_detection(target_ip)
                
                # Ask to save results
                save = input(f"\n{Colors.BOLD}Save results to file? (y/n): {Colors.ENDC}").strip().lower()
                if save == 'y':
                    filename = f"version_detection_{target_ip.replace('.', '_')}.json"
                    with open(filename, 'w') as f:
                        json.dump(results, f, indent=2)
                    print_success(f"Results saved to {filename}")
            
            elif choice == "3":
                results = test_quick_checks(target_ip)
                
                # Ask to save results
                save = input(f"\n{Colors.BOLD}Save results to file? (y/n): {Colors.ENDC}").strip().lower()
                if save == 'y':
                    filename = f"quick_checks_{target_ip.replace('.', '_')}.json"
                    with open(filename, 'w') as f:
                        json.dump(results, f, indent=2)
                    print_success(f"Results saved to {filename}")
            
            elif choice == "4":
                results = test_full_suite(target_ip)
                
                # Ask to save results
                save = input(f"\n{Colors.BOLD}Save results to file? (y/n): {Colors.ENDC}").strip().lower()
                if save == 'y':
                    filename = f"full_test_suite_{target_ip.replace('.', '_')}.json"
                    with open(filename, 'w') as f:
                        json.dump(results, f, indent=2, default=str)
                    print_success(f"Results saved to {filename}")
            
            elif choice == "5":
                result = test_custom_service(target_ip)
            
            elif choice == "6":
                target_ip = input(f"\n{Colors.BOLD}Enter new target IP: {Colors.ENDC}").strip()
                print_info(f"Target changed to: {target_ip}")
            
            elif choice == "0":
                print_info("Exiting test suite...")
                break
            
            else:
                print_failure("Invalid choice. Please try again.")
        
        except KeyboardInterrupt:
            print_info("\n\nInterrupted by user. Exiting...")
            break
        except Exception as e:
            print_failure(f"Error: {str(e)}")


if __name__ == "__main__":
    main()
