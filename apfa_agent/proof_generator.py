"""
Proof of Exploitation Generator

Creates verifiable artifacts on target systems to prove exploitation success.
These artifacts can be manually verified by connecting to the target.
"""

from datetime import datetime
from typing import List, Dict


class ProofGenerator:
    """Generate commands that create verifiable proof of exploitation"""
    
    @staticmethod
    def generate_proof_commands(session_id: str, target_ip: str) -> tuple[List[str], Dict[str, str]]:
        """
        Generate commands that create visible proof of exploitation.
        
        Returns:
            tuple: (commands_list, proof_locations_dict)
        """
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        exploit_id = f"AUVAP_{session_id}_{timestamp}"
        
        commands = []
        proof_locations = {}
        
        # 1. Create timestamped proof file
        proof_file = f"/tmp/auvap_pwned_{timestamp}.txt"
        proof_content = f"EXPLOITED BY AUVAP\\nTimestamp: {datetime.now().isoformat()}\\nSession: {session_id}\\nTarget: {target_ip}"
        
        commands.extend([
            f"echo '{proof_content}' > {proof_file}",
            f"cat {proof_file}",
            f"ls -la {proof_file}"
        ])
        proof_locations['proof_file'] = proof_file
        
        # 2. Create flag file in web root (if writable)
        web_roots = ['/var/www/html', '/var/www', '/usr/share/nginx/html', '/srv/http']
        for web_root in web_roots:
            flag_file = f"{web_root}/PWNED_BY_AUVAP.html"
            commands.append(
                f"echo '<html><body><h1>PWNED BY AUVAP</h1><p>Exploit ID: {exploit_id}</p><p>Time: {datetime.now().isoformat()}</p></body></html>' > {flag_file} 2>/dev/null && echo 'Web flag created at {flag_file}' || true"
            )
        proof_locations['web_flag'] = f"{web_roots[0]}/PWNED_BY_AUVAP.html"
        
        # 3. Create hidden backdoor marker (subtle proof)
        backdoor_marker = f"/tmp/.auvap_{session_id}"
        commands.extend([
            f"echo '{exploit_id}' > {backdoor_marker}",
            f"ls -la {backdoor_marker}"
        ])
        proof_locations['backdoor_marker'] = backdoor_marker
        
        # 4. Add entry to system log (if writable)
        commands.append(
            f"echo '[AUVAP] System compromised - Session {session_id} - {datetime.now().isoformat()}' >> /var/log/auvap.log 2>/dev/null && echo 'Log entry created' || true"
        )
        proof_locations['log_file'] = "/var/log/auvap.log"
        
        # 5. Create proof directory structure
        proof_dir = f"/tmp/auvap_evidence_{timestamp}"
        commands.extend([
            f"mkdir -p {proof_dir}",
            f"echo 'Session: {session_id}' > {proof_dir}/session_info.txt",
            f"echo 'Target: {target_ip}' >> {proof_dir}/session_info.txt",
            f"echo 'Timestamp: {datetime.now().isoformat()}' >> {proof_dir}/session_info.txt",
            f"whoami > {proof_dir}/user.txt",
            f"id >> {proof_dir}/user.txt",
            f"uname -a > {proof_dir}/system.txt",
            f"ls -la {proof_dir}"
        ])
        proof_locations['proof_directory'] = proof_dir
        
        # 6. Network proof (create listening port if possible)
        commands.append(
            f"echo 'AUVAP_PROOF' | nc -l -p 31337 2>/dev/null &"
        )
        proof_locations['network_proof'] = "Port 31337 (if nc available)"
        
        return commands, proof_locations
    
    @staticmethod
    def generate_verification_guide(proof_locations: Dict[str, str], target_ip: str) -> str:
        """
        Generate a human-readable guide for manual verification.
        
        Args:
            proof_locations: Dictionary of proof artifact locations
            target_ip: Target IP address
            
        Returns:
            Formatted verification guide string
        """
        guide = f"""
╔══════════════════════════════════════════════════════════════════╗
║           PROOF OF EXPLOITATION - MANUAL VERIFICATION            ║
╚══════════════════════════════════════════════════════════════════╝

Target: {target_ip}

🔍 HOW TO VERIFY EXPLOITATION:

1. SSH to the target (if credentials known):
   ssh user@{target_ip}

2. Check for proof files:
"""
        
        for name, location in proof_locations.items():
            guide += f"\n   • {name}:\n     cat {location}\n     ls -la {location}\n"
        
        guide += f"""
3. Look for web flags:
   curl http://{target_ip}/PWNED_BY_AUVAP.html
   OR open in browser: http://{target_ip}/PWNED_BY_AUVAP.html

4. Check for processes:
   ps aux | grep auvap

5. Check for network listeners:
   netstat -tuln | grep 31337
   OR: nc {target_ip} 31337

6. Search entire system:
   find /tmp -name "auvap*" -ls
   find / -name "*AUVAP*" 2>/dev/null

╔══════════════════════════════════════════════════════════════════╗
║ If you can see ANY of these artifacts, exploitation is PROVEN!  ║
╚══════════════════════════════════════════════════════════════════╝
"""
        return guide


class ProofValidator:
    """Validate that proof artifacts were successfully created"""
    
    @staticmethod
    def validate_proof_results(results: Dict[str, str]) -> Dict[str, bool]:
        """
        Check which proof artifacts were successfully created.
        
        Args:
            results: Dictionary of command results from session
            
        Returns:
            Dictionary mapping artifact type to success status
        """
        validation = {
            'proof_file_created': False,
            'proof_file_readable': False,
            'web_flag_created': False,
            'backdoor_marker_created': False,
            'log_entry_created': False,
            'proof_directory_created': False
        }
        
        for cmd, output in results.items():
            # Check for successful file creation
            if 'auvap_pwned_' in cmd and '>' in cmd:
                if not output.startswith('[Error') and not 'Permission denied' in output:
                    validation['proof_file_created'] = True
            
            # Check for successful file read
            if 'cat /tmp/auvap_pwned_' in cmd:
                if 'EXPLOITED BY AUVAP' in output or 'AUVAP_EXPLOIT_PROOF' in output:
                    validation['proof_file_readable'] = True
            
            # Check for web flag
            if 'Web flag created' in output:
                validation['web_flag_created'] = True
            
            # Check for backdoor marker
            if '.auvap_' in output and '/tmp' in output:
                validation['backdoor_marker_created'] = True
            
            # Check for log entry
            if 'Log entry created' in output:
                validation['log_entry_created'] = True
            
            # Check for proof directory
            if 'auvap_evidence_' in output and 'd' in output[:10]:  # directory listing
                validation['proof_directory_created'] = True
        
        return validation
    
    @staticmethod
    def generate_validation_summary(validation: Dict[str, bool]) -> str:
        """Generate a summary of validation results"""
        total = len(validation)
        successful = sum(validation.values())
        
        summary = f"\n{'='*70}\n"
        summary += f"PROOF OF EXPLOITATION VALIDATION: {successful}/{total} artifacts created\n"
        summary += f"{'='*70}\n"
        
        for artifact, success in validation.items():
            status = "✅" if success else "❌"
            summary += f"{status} {artifact.replace('_', ' ').title()}\n"
        
        summary += f"{'='*70}\n"
        
        if successful > 0:
            summary += "✅ EXPLOITATION CONFIRMED: At least one verifiable artifact created!\n"
        else:
            summary += "⚠️  WARNING: No verifiable artifacts created (session may have limited access)\n"
        
        return summary
