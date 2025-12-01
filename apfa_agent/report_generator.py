"""
Unified Report Generator for APFA Agent.
Provides consistent reporting for LLM-based pentesting mode.
"""

import json
from pathlib import Path
from datetime import datetime
from typing import Dict, List, Any, Optional
from apfa_agent.llm_tools import NVDClient


class ReportGenerator:
    """Unified report generator for all agent modes"""
    
    def __init__(self, output_dir: str = "data/agent_results"):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.nvd_client = NVDClient()
    
    def rate_evidence_quality(self, attack_result: Dict) -> Dict:
        """
        Rate the quality of evidence collected for an attack.
        
        Evidence Levels:
        - EXPLOITED (5): Got a shell session with command output
        - CREDENTIALS_FOUND (4): Found valid login credentials
        - VULNERABLE_CONFIRMED (4): Vulnerability confirmed exploitable
        - INFO_GATHERED (3): Useful service information collected
        - SERVICE_DETECTED (2): Service detected but vulnerability unconfirmed
        - SCANNER_ERROR (1): Scanner encountered errors
        - UNKNOWN (0): Unable to determine evidence quality
        
        Returns:
            Dictionary with level, score, reason, and verified flag
        """
        import re
        
        details = attack_result.get('details', {})
        output = details.get('output', '')
        session_id = details.get('session_id')
        session_type = details.get('session_type', '')
        
        # Check explicit is_exploited flag from agent_mode (most reliable indicator)
        is_exploited = details.get('is_exploited')
        status = details.get('status', '')
        
        # If explicitly marked as NOT exploited (auxiliary scanner without shell)
        if is_exploited is False:
            # Determine if it's credentials found or just info gathered
            if status == 'credentials_found' or 'login' in details.get('module', '').lower():
                cred_match = re.search(r'(?:Login Successful|Success|confirmed)[:\s]+([^\s\n]+)', output, re.IGNORECASE)
                creds = cred_match.group(1) if cred_match else "credentials found"
                return {
                    "level": "CREDENTIALS_FOUND",
                    "score": 4,
                    "reason": f"Valid credentials discovered: {creds}",
                    "verified": True,
                    "icon": "🔑"
                }
            else:
                return {
                    "level": "INFO_GATHERED",
                    "score": 3,
                    "reason": "Service information gathered (scanner completed, no shell)",
                    "verified": True,
                    "icon": "📋"
                }
        
        # Level 1: EXPLOITED - Got a shell session with real output
        # Also check for backdoor connections (direct_connect) which don't have MSF session IDs
        if session_id and session_type != 'auxiliary':
            # Check if we got real command output (not just "[No output]")
            if 'uid=' in output or 'root' in output or 'www-data' in output:
                return {
                    "level": "EXPLOITED",
                    "score": 5,
                    "reason": f"Remote shell obtained (Session {session_id}) with command execution verified",
                    "verified": True,
                    "icon": "✅"
                }
            else:
                return {
                    "level": "EXPLOITED",
                    "score": 4,
                    "reason": f"Remote shell obtained (Session {session_id}) but limited output",
                    "verified": True,
                    "icon": "✅"
                }
        
        # Check for backdoor shell (direct_connect) without MSF session
        if session_type == 'backdoor' and ('uid=' in output or 'root' in output):
            return {
                "level": "EXPLOITED",
                "score": 5,
                "reason": "Backdoor shell connected with command execution verified",
                "verified": True,
                "icon": "✅"
            }
        
        # Check for backdoor output in any response (port 1524, vsftpd 6200, etc.)
        if '=== BACKDOOR SHELL OUTPUT ===' in output and ('uid=' in output or 'root@' in output):
            return {
                "level": "EXPLOITED",
                "score": 5,
                "reason": "Backdoor shell connected with command execution verified",
                "verified": True,
                "icon": "✅"
            }
        
        # Check for webshell (manual Tomcat exploit, etc.) without MSF session
        if session_type == 'webshell' and ('uid=' in output or 'tomcat' in output.lower()):
            return {
                "level": "EXPLOITED",
                "score": 5,
                "reason": "Webshell deployed with command execution verified",
                "verified": True,
                "icon": "✅"
            }
        
        # Check for VNC authenticated access (verified password works)
        if session_type == 'vnc_authenticated':
            return {
                "level": "CREDENTIALS_FOUND",
                "score": 4,
                "reason": "VNC password verified - authenticated access confirmed",
                "verified": True,
                "icon": "🔑"
            }
        
        # Check for MySQL authenticated access
        if session_type == 'mysql_authenticated':
            return {
                "level": "CREDENTIALS_FOUND",
                "score": 4,
                "reason": "MySQL credentials verified - database access confirmed",
                "verified": True,
                "icon": "🔑"
            }
        
        # Check for PostgreSQL authenticated access
        if session_type == 'postgres_authenticated':
            return {
                "level": "CREDENTIALS_FOUND",
                "score": 4,
                "reason": "PostgreSQL credentials verified - database access confirmed",
                "verified": True,
                "icon": "🔑"
            }
        
        # Check for RMI enumerated (vulnerable service found but exploit blocked)
        if session_type == 'rmi_enumerated':
            return {
                "level": "VULNERABLE_CONFIRMED",
                "score": 3,
                "reason": "Java RMI registry enumerated - service vulnerable but exploit blocked (NAT/firewall)",
                "verified": True,
                "icon": "⚠️"
            }
        
        # Level 2: CREDENTIALS_FOUND - Found valid login
        if "[+]" in output and ("Login Successful" in output or "Success:" in output):
            # Extract the credentials if possible
            cred_match = re.search(r'(?:Login Successful|Success)[:\s]+([^\s\n]+)', output)
            creds = cred_match.group(1) if cred_match else "credentials found"
            return {
                "level": "CREDENTIALS_FOUND",
                "score": 4,
                "reason": f"Valid credentials discovered: {creds}",
                "verified": True,
                "icon": "🔑"
            }
        
        # Level 3: VULNERABLE_CONFIRMED - Service confirmed vulnerable
        vulnerable_indicators = [
            "Anonymous READ",
            "Anonymous access",
            "root@",
            "VULNERABLE",
            "vulnerability found",
            "backdoor",
            "exploit successful"
        ]
        
        if "[+]" in output:
            for indicator in vulnerable_indicators:
                if indicator.lower() in output.lower():
                    return {
                        "level": "VULNERABLE_CONFIRMED",
                        "score": 4,
                        "reason": f"Vulnerability confirmed: {indicator}",
                        "verified": True,
                        "icon": "⚠️"
                    }
        
        # Check for NFS exports found
        if "NFS EXPORTS" in output or "Export list for" in output:
            if "*" in output or "everyone" in output.lower():
                return {
                    "level": "VULNERABLE_CONFIRMED",
                    "score": 4,
                    "reason": "NFS world-readable exports found",
                    "verified": True,
                    "icon": "⚠️"
                }
            elif "/" in output and "showmount" in output.lower():
                return {
                    "level": "INFO_GATHERED",
                    "score": 3,
                    "reason": "NFS exports enumerated",
                    "verified": True,
                    "icon": "📋"
                }
        
        # Check for r-services fallback success
        if "R-service authentication" in output and "successful" in output:
            return {
                "level": "VULNERABLE_CONFIRMED",
                "score": 4,
                "reason": "R-service authentication succeeded",
                "verified": True,
                "icon": "⚠️"
            }
        
        # Level 4: INFO_GATHERED - Useful information collected (has [+] output)
        if "[+]" in output:
            return {
                "level": "INFO_GATHERED",
                "score": 3,
                "reason": "Service information gathered successfully",
                "verified": True,
                "icon": "📋"
            }
        
        # Level 5: SERVICE_DETECTED - Scanner ran successfully but no findings
        if "Scanned 1 of 1 hosts (100% complete)" in output and "Error" not in output:
            return {
                "level": "SERVICE_DETECTED",
                "score": 2,
                "reason": "Service detected but vulnerability unconfirmed",
                "verified": False,
                "icon": "🔍"
            }
        
        # Level 6: SCANNER_ERROR - Scanner had problems
        error_indicators = [
            "Error:",
            "can't be blank",
            "Permission denied",
            "FAILED",
            "timed out",
            "connection refused"
        ]
        
        for indicator in error_indicators:
            if indicator.lower() in output.lower():
                return {
                    "level": "SCANNER_ERROR",
                    "score": 1,
                    "reason": f"Scanner error: {indicator}",
                    "verified": False,
                    "icon": "❌"
                }
        
        # Check if it's marked as success but we couldn't determine quality
        if attack_result.get('success', False):
            return {
                "level": "INFO_GATHERED",
                "score": 3,
                "reason": "Attack successful but output unclear",
                "verified": True,
                "icon": "📋"
            }
        
        return {
            "level": "UNKNOWN",
            "score": 0,
            "reason": "Unable to determine evidence quality",
            "verified": False,
            "icon": "❓"
        }
    
    def generate_agent_report(
        self,
        config: Dict,
        results: List[Dict],
        nmap_results: Optional[Dict] = None
    ) -> Dict:
        """Generate report for Agent mode"""
        
        # Configure NVD Client with API key if provided in config
        if config and 'nvd_api_key' in config:
            self.nvd_client.api_key = config['nvd_api_key']
            # Update rate limit delay based on key presence
            self.nvd_client.rate_limit_delay = 0.6
        
        # Calculate stats
        total_ports_count = 0
        services_list = []
        if nmap_results:
            for host in nmap_results.get('hosts', []):
                for svc in host.get('services', []):
                    if svc.get('state') == 'open':
                        total_ports_count += 1
                        services_list.append(svc)
        
        # Generate Mitigation Playbook
        mitigation_playbook = self._generate_mitigation_playbook(results)

        # Add evidence quality ratings to each result
        evidence_summary = {
            "EXPLOITED": 0,
            "CREDENTIALS_FOUND": 0,
            "VULNERABLE_CONFIRMED": 0,
            "INFO_GATHERED": 0,
            "SERVICE_DETECTED": 0,
            "SCANNER_ERROR": 0,
            "UNKNOWN": 0
        }
        
        for result in results:
            evidence_quality = self.rate_evidence_quality(result)
            result['evidence_quality'] = evidence_quality
            evidence_summary[evidence_quality['level']] += 1
        
        # Calculate verified count (strong evidence)
        verified_count = (
            evidence_summary["EXPLOITED"] +
            evidence_summary["CREDENTIALS_FOUND"] +
            evidence_summary["VULNERABLE_CONFIRMED"]
        )
        
        # Calculate TRUE success rate based only on EXPLOITED level (actual shell sessions)
        exploited_count = evidence_summary["EXPLOITED"]
        true_success_rate = exploited_count / max(len(results), 1)
        
        # Keep track of module completion rate separately (for reference)
        module_completion_count = sum(1 for r in results if r.get('success', False))
        module_completion_rate = module_completion_count / max(len(results), 1)
        
        report = {
            'metadata': {
                'mode': 'agent',
                'target_ip': config.get('target', {}).get('ip', 'unknown'),
                'scan_date': datetime.now().isoformat(),
                'agent_version': '1.0'
            },
            'scan_results': {
                'total_ports': total_ports_count,
                'services': services_list
            },
            'exploitation_results': {
                'total_attempts': len(results),
                'successful_exploits': exploited_count,  # Only count actual shell sessions
                'failed_exploits': len(results) - exploited_count,
                'success_rate': true_success_rate,  # TRUE success rate based on EXPLOITED evidence
                'module_completions': module_completion_count,  # Modules that ran without error
                'module_completion_rate': module_completion_rate  # For reference only
            },
            'evidence_summary': {
                'verified_exploits': verified_count,
                'total_with_evidence': verified_count + evidence_summary["INFO_GATHERED"],
                'breakdown': evidence_summary,
                'verification_rate': verified_count / max(len(results), 1)
            },
            'mitigation_playbook': mitigation_playbook,
            'attack_details': results
        }
        
        return self._save_report(report, 'agent')
    
    def _generate_mitigation_playbook(self, results: List[Dict]) -> List[Dict]:
        """Generate mitigation playbook using NVD API"""
        playbook = []
        processed_keys = set()
        cve_cache = {}
        
        print("\n🛡️ Generating Mitigation Playbook via NVD API...")
        
        for result in results:
            if not result.get('success', False):
                continue
                
            target = result.get('target', {})
            cve_id = target.get('cve')
            service_name = target.get('service', 'Unknown')
            module_name = result.get('details', {}).get('module', '')
            
            # Fallback to original data if CVE is missing
            if not cve_id:
                cve_id = target.get('original', {}).get('c')
            
            # If still no CVE, use a placeholder for logic
            is_cve = bool(cve_id and cve_id.startswith("CVE-"))
            if not is_cve:
                cve_id = f"NO-CVE-{service_name.replace(' ', '-')}"
            
            # Deduplicate based on CVE + Service to ensure all affected services are listed
            # even if they share the same CVE
            unique_key = f"{cve_id}|{service_name}"
            
            if unique_key in processed_keys:
                continue
                
            processed_keys.add(unique_key)
            
            # Generate tailored advice
            tailored_advice = self._generate_tailored_advice(service_name, module_name, cve_id if is_cve else None)

            # If it's a real CVE, fetch from NVD
            if is_cve:
                print(f"  Fetching data for {cve_id} (Service: {service_name})...")
                try:
                    # Check cache first
                    if cve_id in cve_cache:
                        cve_data = cve_cache[cve_id]
                    else:
                        # Query NVD API
                        cve_data = self.nvd_client.query_cve(cve_id)
                        cve_cache[cve_id] = cve_data
                    
                    if cve_data:
                        playbook.append({
                            'cve_id': cve_id,
                            'service': service_name,
                            'description': cve_data.get('description', 'No description available'),
                            'severity': cve_data.get('severity', 'UNKNOWN'),
                            'cvss_score': cve_data.get('cvss_v3') or cve_data.get('cvss_v2'),
                            'remediation': {
                                'references': cve_data.get('references', []),
                                'general_advice': tailored_advice
                            }
                        })
                    else:
                         playbook.append({
                            'cve_id': cve_id,
                            'service': service_name,
                            'description': "Could not fetch details from NVD.",
                            'remediation': {
                                'general_advice': tailored_advice
                            }
                        })

                except Exception as e:
                    print(f"  ⚠️ Failed to fetch NVD data for {cve_id}: {e}")
            
            # If it's NOT a CVE (e.g. weak password, misconfiguration), generate generic advice
            else:
                print(f"  Generating mitigation for non-CVE issue: {service_name}")
                playbook.append({
                    'cve_id': "N/A",
                    'service': service_name,
                    'description': f"Vulnerability detected in {service_name} (No specific CVE assigned).",
                    'severity': "HIGH", # Assume high if exploited
                    'remediation': {
                        'general_advice': tailored_advice
                    }
                })
                
        return playbook
    
    def _generate_tailored_advice(self, service: str, module: str, cve_id: Optional[str]) -> str:
        """Generate specific remediation advice based on service and attack vector"""
        service = service.lower()
        module = module.lower() if module else ""
        
        # 1. Cleartext Services
        if 'telnet' in service:
            return "Telnet transmits credentials in cleartext. **Critical:** Disable Telnet and replace with SSH immediately."
        if 'rsh' in service or 'login' in service or 'exec' in service:
            if 'rservices' in module or 'rsh' in module or 'rexec' in module:
                return "Legacy 'r-services' (rsh, rlogin, rexec) are insecure and rely on IP trust. **Critical:** Disable these services and use SSH."

        # 2. Database Weaknesses
        if 'postgres' in service or 'mysql' in service:
            return "Weak database credentials or configuration detected. 1. Enforce strong passwords. 2. Bind database to localhost (127.0.0.1) if remote access is not needed. 3. Use firewall rules to restrict access."

        # 3. File Sharing & Transfer
        if 'ftp' in service:
            if 'anonymous' in module:
                return "Anonymous FTP access is enabled. Disable 'anonymous_enable' in your FTP server configuration (e.g., vsftpd.conf) unless explicitly required for public files."
            if 'backdoor' in module:
                return "**CRITICAL:** A backdoor was detected in the FTP server. Reinstall the server from a trusted source immediately."
        
        if 'nfs' in service:
            return "NFS share is accessible. 1. Restrict exports to specific trusted IP addresses in /etc/exports. 2. Do not export root directories. 3. Consider using NFSv4 with Kerberos."
        
        if 'samba' in service or 'smb' in service:
            return "Samba/SMB vulnerability. 1. Update Samba to the latest version. 2. Ensure 'server signing' is enabled. 3. Restrict access to shares via 'hosts allow'."

        # 4. Web & App Servers
        if 'tomcat' in service or 'http' in service:
            if 'mgr_login' in module or 'manager' in module:
                return "Default or weak Tomcat Manager credentials. Edit 'tomcat-users.xml' to change passwords and remove unused roles."
            if 'cgi' in module:
                return "PHP CGI argument injection detected. Update PHP or configure the web server to not pass arguments to the CGI binary."
        
        # 5. Remote Access & Management
        if 'vnc' in service:
            return "Weak VNC authentication. 1. Set a strong VNC password. 2. Tunnel VNC over SSH. 3. Do not expose VNC directly to the internet."
        
        if 'x11' in service:
            return "Open X11 Server. This allows attackers to log keystrokes and capture screens. **Critical:** Disable TCP listening for X11 (use '-nolisten tcp') or firewall port 6000."
            
        if 'distcc' in service:
            return "Distcc daemon allows remote code execution. Restrict access to trusted build farm members only or tunnel over SSH."
            
        if 'java' in service and 'rmi' in service:
            return "Java RMI Registry is insecure. Firewall this port to allow access only from trusted internal systems."

        # 6. Backdoors
        if 'backdoor' in module or 'shell' in service:
            return "**CRITICAL:** A backdoor or root shell was detected. The system is likely compromised. Isolate the machine and perform forensic analysis."

        # Fallback for CVEs
        if cve_id and cve_id.startswith("CVE"):
            return "Update the affected software to the latest version. Review vendor security advisories for patches."

        # Generic Fallback
        return "This service was successfully exploited. 1. Change default passwords. 2. Disable anonymous access. 3. Restrict network access to this port."
    

    

    

    
    def _extract_scan_results(self, nmap_results: Optional[Dict]) -> Dict:
        """Extract standardized scan results"""
        if not nmap_results:
            return {'total_ports': 0, 'services': []}
        
        open_ports = []
        for host in nmap_results.get('hosts', []):
            for service in host.get('services', []):
                if service.get('state') == 'open':
                    open_ports.append(service)
        
        return {
            'total_ports': len(open_ports),
            'services': open_ports
        }
    
    def _save_report(self, report: Dict, mode: str) -> Dict:
        """Save report to disk and return it"""
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        report_path = self.output_dir / f"{mode}_report_{timestamp}.json"
        
        with open(report_path, 'w') as f:
            json.dump(report, f, indent=2)
        
        print(f"\n📄 Report saved to {report_path}")
        
        # Print summary
        if 'exploitation_results' in report:
            exp_results = report['exploitation_results']
            print(f"\nSummary:")
            print(f"  Total attempts: {exp_results.get('total_attempts', 0)}")
            print(f"  🎯 Successful Exploits (RCE): {exp_results.get('successful_exploits', 0)}")
            print(f"  ✅ TRUE Success Rate: {exp_results.get('success_rate', 0.0):.1%}")
            print(f"  📋 Module Completions: {exp_results.get('module_completions', 0)} ({exp_results.get('module_completion_rate', 0.0):.1%})")
        
        # Print evidence quality summary
        if 'evidence_summary' in report:
            ev_summary = report['evidence_summary']
            breakdown = ev_summary.get('breakdown', {})
            print(f"\n📊 Evidence Quality Summary:")
            print(f"  ✅ Verified Exploits: {ev_summary.get('verified_exploits', 0)}")
            print(f"  📋 Total with Evidence: {ev_summary.get('total_with_evidence', 0)}")
            print(f"  🎯 Verification Rate: {ev_summary.get('verification_rate', 0.0):.1%}")
            print(f"\n  Breakdown:")
            if breakdown.get('EXPLOITED', 0) > 0:
                print(f"    • EXPLOITED (RCE): {breakdown['EXPLOITED']}")
            if breakdown.get('CREDENTIALS_FOUND', 0) > 0:
                print(f"    • CREDENTIALS_FOUND: {breakdown['CREDENTIALS_FOUND']}")
            if breakdown.get('VULNERABLE_CONFIRMED', 0) > 0:
                print(f"    • VULNERABLE_CONFIRMED: {breakdown['VULNERABLE_CONFIRMED']}")
            if breakdown.get('INFO_GATHERED', 0) > 0:
                print(f"    • INFO_GATHERED: {breakdown['INFO_GATHERED']}")
            if breakdown.get('SERVICE_DETECTED', 0) > 0:
                print(f"    • SERVICE_DETECTED (unverified): {breakdown['SERVICE_DETECTED']}")
            if breakdown.get('SCANNER_ERROR', 0) > 0:
                print(f"    • SCANNER_ERROR: {breakdown['SCANNER_ERROR']}")
        
        if 'evaluation_results' in report:
            eval_results = report['evaluation_results']
            print(f"\nEvaluation Summary:")
            print(f"  Success Rate: {eval_results.get('success_rate', 0.0):.1%}")
        
        if 'skill_library_stats' in report:
            skill_stats = report['skill_library_stats']
            print(f"  Skills in library: {skill_stats.get('total_skills', 0)}")
        
        report['report_path'] = str(report_path)
        return report
