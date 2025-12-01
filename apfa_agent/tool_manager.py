import json
from pathlib import Path
from typing import Dict, Optional, Tuple, List
from datetime import datetime
import hashlib

class ToolManager:
    """
    Manages the Skill Library and Metasploit integration.
    
    This is the "memory" that allows the agent to learn from past successes
    and reuse proven exploits instead of regenerating them every time.
    """
    
    def __init__(
        self,
        skill_library_path: str = "data/agent_results/skill_library.json",
        msf_wrapper = None,
        rag_manager = None,
        max_failures: int = 3
    ):
        self.skill_library_path = Path(skill_library_path)
        self.msf_wrapper = msf_wrapper
        self.rag_manager = rag_manager
        self.max_failures = max_failures
        
        # Load existing skills
        self.skills = self._load_skills()
    
    def _load_skills(self) -> Dict:
        """Load skill library from disk"""
        if self.skill_library_path.exists():
            with open(self.skill_library_path) as f:
                data = json.load(f)
                return data.get('skills', {})
        return {}
    
    def save_skills(self):
        """Save skill library to disk"""
        self.skill_library_path.parent.mkdir(parents=True, exist_ok=True)
        
        data = {
            'skills': self.skills,
            'metadata': {
                'total_skills': len(self.skills),
                'total_uses': sum(s['success_count'] + s['fail_count'] for s in self.skills.values()),
                'last_updated': datetime.now().isoformat()
            }
        }
        
        with open(self.skill_library_path, 'w') as f:
            json.dump(data, f, indent=2)
    
    def get_exploit_method(self, service_signature: str, port: Optional[int] = None, target_os: Optional[str] = None) -> Tuple[str, Optional[Dict]]:
        """
        Decide which exploitation method to use with multi-tier fallback.
        
        Decision tree:
        1. Cached skill (fastest, +2.0 efficiency bonus) - validates port match
        2. Manual MSF mapping (reliable, +1.0 efficiency bonus)
        3. Auto-discovered MSF (learned, +1.0 efficiency bonus)
        4. Auto-discover new MSF (search database, +1.0 efficiency bonus if found)
        5. Search MSF database comprehensively (uses llm_tools.search_msf_modules)
        6. LLM generation (flexible, no bonus)
        
        Args:
            service_signature: Service signature (e.g., "vsftpd 2.3.4")
            port: Target port number (optional, used for cache validation)
            target_os: Target OS (e.g., "Linux", "Windows") for OS filtering
        
        Returns:
            (method, data) where method is:
            - "cached_script": Use saved exploit code
            - "metasploit": Use MSF module (manual or auto-discovered)
            - "generate_new": Ask LLM to create new exploit
        """
        # EARLY PORT INFERENCE: If service is "unknown" but port is known, try to infer service
        if service_signature.lower() in ['unknown', 'unknown service'] and port:
            port_to_service = {
                21: "ftp",
                22: "ssh",
                23: "telnet",
                25: "smtp",
                80: "http",
                110: "pop3",
                139: "smb",
                143: "imap",
                443: "https",
                445: "smb",
                512: "rexec",
                513: "rlogin",
                514: "rsh",
                1099: "rmi",
                1524: "ingreslock",  # Backdoor port
                2049: "nfs",
                3306: "mysql",
                3389: "rdp",
                5432: "postgresql",
                5900: "vnc",
                6000: "x11",
                6667: "irc",
                8009: "ajp",
                8080: "http",
                8180: "tomcat",  # Metasploitable 2 Tomcat on alternate port
                8787: "drb",  # Distributed Ruby
            }
            inferred_service = port_to_service.get(port)
            if inferred_service:
                print(f"  ℹ️  Inferring service from port {port}: {inferred_service}")
                service_signature = inferred_service
        
        # 1. Check cached skills first (fastest)
        if service_signature in self.skills:
            skill = self.skills[service_signature]
            
            # Check decay rule
            if skill['fail_count'] >= self.max_failures:
                print(f"⚠️  Skill {service_signature} has {skill['fail_count']} failures, removing from cache")
                del self.skills[service_signature]
                self.save_skills()
            else:
                # Validate port match if port is specified
                cached_port = skill.get('port')
                if port is not None and cached_port is not None and port != cached_port:
                    print(f"⚠️  Cached skill port mismatch: cached={cached_port}, target={port}")
                    print(f"  Skipping cache and searching for new exploit")
                    # Don't use this cached entry - fall through to search
                else:
                    print(f"⚡ Using cached skill: {service_signature}")
                    # Return "cached_script" for any cached exploit code (regardless of original type)
                    # This ensures agent_mode.py can properly handle it
                    if skill.get('code'):
                        return ("cached_script", skill)
                    elif skill.get('module'):
                        # For MSF modules, re-merge with YAML config to get payloads/options
                        # The skill library only caches success stats, not full config
                        if self.msf_wrapper:
                            yaml_config = self.msf_wrapper.get_module_info(service_signature)
                            if yaml_config:
                                # Merge: skill stats + yaml config (payloads, options)
                                merged = {**skill, **yaml_config}
                                merged['source'] = 'cached_with_config'
                                return ("metasploit", merged)
                        return ("metasploit", skill)
                    else:
                        # Fallback to original type if neither code nor module
                        return (skill['type'], skill)
        
        # 2. Check Metasploit (manual → auto-discovered → auto-discover)
        if self.msf_wrapper:
            msf_module = self.msf_wrapper.get_module_info(service_signature)
            
            if msf_module:
                source = msf_module.get('source', 'unknown')
                module_path = msf_module.get('module', '')
                
                # Apply OS compatibility check for auto-discovered modules
                if source != 'manual' and target_os:
                    # Check if module is compatible with target OS
                    is_compatible = self._check_module_os_compatibility(module_path, target_os)
                    if not is_compatible:
                        print(f"⚠️  Auto-discovered module {module_path} is incompatible with {target_os}")
                        print(f"  Falling through to comprehensive search...")
                        msf_module = None  # Fall through to comprehensive search
                
                if msf_module:
                    if source == 'manual':
                        print(f"🔫 Using manual MSF module: {service_signature}")
                    elif source == 'auto_discovered':
                        reliability = msf_module.get('reliability', 'unknown')
                        print(f"🔍 Using learned MSF module: {service_signature} (reliability: {reliability})")
                    else:
                        print(f"🆕 Using newly discovered MSF module: {service_signature}")
                    
                    return ("metasploit", msf_module)
        
        # 3. Comprehensive MSF database search (NEW: prevents skipping to LLM prematurely)
        if self.msf_wrapper:
            print(f"🔍 Searching MSF database comprehensively for: {service_signature}")
            msf_search_result = self._search_msf_database(service_signature, port=port, target_os=target_os)
            
            if msf_search_result:
                print(f"🎯 Found MSF module via comprehensive search!")
                return ("metasploit", msf_search_result)
        
        # 4. Need to generate new exploit
        print(f"🤖 No cached/MSF exploit found, will generate new one for: {service_signature}")
        return ("generate_new", None)
    
    def _infer_os_from_signature(self, signature: str) -> str:
        """Infer OS from service signature text"""
        sig = signature.lower()
        if 'windows' in sig or 'microsoft' in sig:
            return 'windows'
        if 'linux' in sig or 'ubuntu' in sig or 'debian' in sig or 'centos' in sig or 'redhat' in sig or 'freebsd' in sig:
            return 'linux' # Treat *nix as linux for MSF compatibility
        if 'vsftpd' in sig or 'postfix' in sig or 'ssh' in sig or 'nfs' in sig or 'rpcbind' in sig or 'distcc' in sig or 'proftpd' in sig:
            return 'linux'
        return 'unknown'

    def _validate_match_relevance(self, service_signature: str, module_info: Dict) -> bool:
        """
        Validate if the found module is actually relevant to the service.
        Prevents "Exim" exploit being used for "Java RMI" just because it's on Linux.
        """
        module_name = module_info.get('module', '').lower()
        description = module_info.get('description', '').lower()
        service_sig_lower = service_signature.lower()
        
        # Common aliases/substrings to check
        aliases = {
            'postgresql': 'postgres',
            'postgres': 'postgresql',
            'httpd': 'http',
            'smbd': 'smb',
            'nfs': 'nfs',
            'bind': 'dns',
            'domain': 'dns',
            'shell': 'cmd',
            'login': 'login',
            'exec': 'exec',
            'apache': 'http'
        }

        # Extract key terms from service signature
        # e.g. "Apache Jserv" -> ["apache", "jserv"]
        # e.g. "PostgreSQL DB 8.3.0" -> ["postgresql", "db"]
        terms = [t for t in service_sig_lower.split() if len(t) > 2 and not t.isdigit()]
        
        # Expand terms with aliases
        expanded_terms = set(terms)
        for t in terms:
            if t in aliases:
                expanded_terms.add(aliases[t])
        
        # Check if ANY key term appears in the module name or description
        # We need at least one strong match
        match_found = False
        for term in expanded_terms:
            if term in module_name or term in description:
                match_found = True
                break
        
        if not match_found:
            print(f"    ⚠️  Relevance check failed: '{service_signature}' terms not found in '{module_name}'")
            return False
            
        return True

    def _search_msf_database(self, service_signature: str, port: Optional[int] = None, target_os: Optional[str] = None) -> Optional[Dict]:
        """
        Perform comprehensive MSF database search using llm_tools.
        
        This is called when manual mappings and auto-discovered modules don't match.
        It searches the entire MSF database and returns the best match if found.
        
        Args:
            service_signature: Service signature to search for
            port: Optional port number to help with search
            target_os: Optional target OS (e.g., "Linux", "Windows") for filtering
            
        Returns:
            Module info dict if found, None otherwise
        """
        try:
            from apfa_agent.llm_tools import search_msf_modules
            
            # Parse service signature to extract components
            parts = service_signature.split()
            service = parts[0] if parts else service_signature
            version = parts[1] if len(parts) > 1 else None
            
            # Try to infer service from port if service is "unknown"
            if service.lower() == "unknown" and port:
                port_to_service = {
                    21: "ftp",
                    22: "ssh",
                    23: "telnet",
                    25: "smtp",
                    80: "http",
                    110: "pop3",
                    139: "smb",
                    143: "imap",
                    443: "https",
                    445: "smb",
                    512: "rexec",
                    513: "rlogin",
                    514: "rsh",
                    1099: "rmi",
                    1524: "ingreslock",  # Backdoor port
                    2049: "nfs",
                    3306: "mysql",
                    3389: "rdp",
                    5432: "postgresql",
                    5900: "vnc",
                    6000: "x11",
                    6667: "irc",
                    8009: "ajp",
                    8080: "http",
                    8180: "tomcat",  # Metasploitable 2 Tomcat on alternate port
                    8787: "drb",  # Distributed Ruby
                }
                inferred_service = port_to_service.get(port)
                if inferred_service:
                    print(f"  ℹ️  Inferring service from port {port}: {inferred_service}")
                    service = inferred_service
                    service_signature = f"{service} {version}" if version else service
            
            # Search MSF database with OS filtering
            results = search_msf_modules(
                query=service_signature,
                service=service,
                version=version,
                port=port,
                target_os=target_os,
                msf_wrapper=self.msf_wrapper,
                max_results=10  # Get more results for filtering
            )
            
            if not results:
                return None
            
            # Try to infer OS from signature if unknown
            if (not target_os or target_os == 'unknown'):
                inferred_os = self._infer_os_from_signature(service_signature)
                if inferred_os != 'unknown':
                    print(f"    ℹ️  Inferred OS from signature '{service_signature}': {inferred_os}")
                    target_os = inferred_os

            # Filter results by OS compatibility if target_os is specified and not unknown
            if target_os and target_os != 'unknown':
                filtered_results = self._filter_by_os_compatibility(results, target_os)
                if filtered_results:
                    results = filtered_results
                    print(f"    ℹ️  Filtered to {len(results)} OS-compatible modules")
                else:
                    print(f"    ⚠️  No OS-compatible modules found for {target_os}")
                    # CRITICAL FIX: Do NOT fall back to all results if we are sure about the OS
                    return None
            elif target_os == 'unknown':
                 # If still unknown, filter out Windows exploits if the service looks "Unix-y"
                 # or just prioritize non-Windows?
                 # For now, let's just exclude obvious Windows exploits if we are unsure
                 # actually, if unknown, we can't be sure. But we can try to avoid "windows/" modules
                 # if the service signature doesn't contain "windows".
                 if 'windows' not in service_signature.lower():
                     non_windows = [r for r in results if '/windows/' not in r.get('module', '')]
                     if non_windows:
                         results = non_windows
                         print(f"    ℹ️  Filtered out Windows modules for unknown OS (heuristic)")

            # Filter out local exploits (unless we have a session, but here we assume remote)
            
            # Filter out local exploits (unless we have a session, but here we assume remote)
            # Also filter out HTTP exploits for non-HTTP ports
            final_results = []
            for res in results:
                mod_path = res.get('module', '')
                
                # Exclude local exploits
                if '/local/' in mod_path:
                    continue
                    
                # Exclude HTTP exploits for non-HTTP ports
                # Unless the service signature explicitly mentions http/web
                is_http_exploit = '/http/' in mod_path or '/webapp/' in mod_path
                is_http_service = 'http' in service_signature.lower() or 'web' in service_signature.lower() or 'apache' in service_signature.lower() or 'tomcat' in service_signature.lower() or 'nginx' in service_signature.lower()
                is_http_port = port in [80, 443, 8080, 8000, 8008, 8443] if port else False
                
                if is_http_exploit and not (is_http_service or is_http_port):
                    continue
                    
                final_results.append(res)
            
            if not final_results:
                print(f"    ⚠️  All modules filtered out (local/protocol mismatch)")
                return None
                
            results = final_results
            
            # Get the best result (results are already sorted by reliability_score)
            best_match = results[0]
            
            # Validate relevance (NEW)
            if not self._validate_match_relevance(service_signature, best_match):
                print(f"    ⚠️  Best match rejected due to low relevance")
                return None

            # Check if reliability is acceptable
            reliability_score = best_match.get('reliability_score', 0)
            
            if reliability_score >= 3:  # At least "good" rank to avoid poor matches
                print(f"    ✓ Best match: {best_match['module']} (score: {reliability_score})")
                
                # Return in the format expected by _execute_msf_module
                return {
                    'module': best_match['module'],
                    'source': 'comprehensive_search',
                    'reliability_score': reliability_score,
                    'rank': best_match.get('rank', 'unknown'),
                    'ports': best_match.get('ports', []),
                    'payload': best_match.get('payload', None),  # Let MSF wrapper auto-select
                    'description': best_match.get('description', ''),
                    'search_query': service_signature
                }
            else:
                print(f"    ⚠️  Best match has low reliability: {reliability_score} < 3")
                return None
                
        except ImportError:
            print(f"    ⚠️  llm_tools not available for MSF search")
            return None
        except Exception as e:
            print(f"    ⚠️  MSF database search failed: {e}")
            return None
    
    def _filter_by_os_compatibility(self, modules: List[Dict], target_os: str) -> List[Dict]:
        """
        Filter MSF modules by OS compatibility.
        
        Args:
            modules: List of module dicts from search_msf_modules
            target_os: Target OS (e.g., "Linux", "Windows", "Unix")
            
        Returns:
            Filtered list of compatible modules
        """
        target_os_lower = target_os.lower()
        
        # OS compatibility mapping
        os_keywords = {
            'linux': ['linux', 'unix', 'multi'],
            'windows': ['windows', 'win', 'multi'],
            'unix': ['unix', 'linux', 'bsd', 'solaris', 'aix', 'multi'],
            'freebsd': ['freebsd', 'bsd', 'unix', 'multi'],
            'solaris': ['solaris', 'unix', 'multi'],
            'aix': ['aix', 'unix', 'multi']
        }
        
        # Get keywords for target OS
        compatible_keywords = os_keywords.get(target_os_lower, ['multi'])
        
        filtered = []
        for module in modules:
            module_path = module.get('module', '').lower()
            
            # Check if module path contains compatible OS keywords
            is_compatible = any(keyword in module_path for keyword in compatible_keywords)
            
            # Exclude obviously incompatible platforms
            incompatible_patterns = {
                'linux': ['/windows/', '/win/', '/osx/', '/aix/'],
                'windows': ['/linux/', '/unix/', '/osx/', '/solaris/', '/aix/'],
                'unix': ['/windows/', '/win/'],
            }
            
            exclude_patterns = incompatible_patterns.get(target_os_lower, [])
            is_incompatible = any(pattern in module_path for pattern in exclude_patterns)
            
            if is_compatible and not is_incompatible:
                filtered.append(module)
            elif not is_incompatible and 'multi' in module_path:
                # Include multi-platform modules if not explicitly incompatible
                filtered.append(module)
        
        return filtered
    
    def _check_module_os_compatibility(self, module_path: str, target_os: str) -> bool:
        """
        Check if a single module is compatible with the target OS.
        
        Args:
            module_path: MSF module path (e.g., 'exploit/windows/local/...')
            target_os: Target OS (e.g., 'Linux', 'Windows')
            
        Returns:
            True if compatible, False otherwise
        """
        module_path_lower = module_path.lower()
        target_os_lower = target_os.lower()
        
        # OS compatibility keywords
        os_keywords = {
            'linux': ['linux', 'unix', 'multi'],
            'windows': ['windows', 'win', 'multi'],
            'unix': ['unix', 'linux', 'bsd', 'solaris', 'aix', 'multi'],
        }
        
        # Get compatible keywords
        compatible_keywords = os_keywords.get(target_os_lower, ['multi'])
        
        # Check if module contains compatible keywords
        is_compatible = any(keyword in module_path_lower for keyword in compatible_keywords)
        
        # Exclude obviously incompatible platforms
        incompatible_patterns = {
            'linux': ['/windows/', '/win/', '/osx/', '/aix/'],
            'windows': ['/linux/', '/unix/', '/osx/', '/solaris/', '/aix/'],
            'unix': ['/windows/', '/win/'],
        }
        
        exclude_patterns = incompatible_patterns.get(target_os_lower, [])
        is_incompatible = any(pattern in module_path_lower for pattern in exclude_patterns)
        
        return is_compatible and not is_incompatible
    
    def add_skill(
        self,
        service_signature: str,
        skill_type: str,
        code: Optional[str] = None,
        module: Optional[str] = None,
        port: Optional[int] = None,
        success: bool = True
    ):
        """
        Add or update a skill in the library.
        
        Called after successful exploitation to "teach" the agent.
        
        NOTE: Auxiliary scanners are NOT cached as they don't provide RCE.
        Only actual exploit modules or successful custom code is cached.
        """
        # Skip caching auxiliary modules - they're scanners, not exploits
        # These should only be used as part of exploit chains, not standalone
        if module and 'auxiliary/' in module.lower():
            # Exception: login modules that create sessions ARE exploits
            if '_login' not in module.lower() or not success:
                print(f"  ℹ️  Skipping skill cache for auxiliary scanner: {module}")
                return
        
        # Parameterize code before storing (make it reusable!)
        if code:
            code = self._param_code(code)
        
        if service_signature not in self.skills:
            # New skill
            self.skills[service_signature] = {
                'type': skill_type,
                'service_signature': service_signature,
                'port': port,
                'code': code,
                'module': module,
                'success_count': 0,
                'fail_count': 0,
                'last_used': None,
                'success_rate': 0.0
            }
        
        skill = self.skills[service_signature]
        
        # Update stats
        if success:
            skill['success_count'] += 1
            skill['fail_count'] = 0  # Reset failure streak
        else:
            skill['fail_count'] += 1
        
        skill['last_used'] = datetime.now().isoformat()
        total_uses = skill['success_count'] + skill['fail_count']
        skill['success_rate'] = skill['success_count'] / max(total_uses, 1)
        
        self.save_skills()
        
        print(f"📚 Updated skill library: {service_signature} "
              f"({skill['success_count']} successes, {skill['fail_count']} failures)")
    
    def get_cached_exploit(self, service_signature: str) -> Optional[str]:
        """Retrieve cached exploit code"""
        if service_signature in self.skills:
            return self.skills[service_signature].get('code')
        return None
    
    def clear_library(self):
        """Clear all skills (for agent reset scenarios)"""
        self.skills = {}
        self.save_skills()
        print("🔄 Skill library cleared")
    
    def _param_code(self, code: str) -> str:
        """
        Convert hardcoded IPs/ports to placeholders for reusability.
        Uses regex to find common IP patterns and port assignments.
        """
        import re
        
        # Find IP addresses in quotes and replace with environment variable
        # Pattern: "xxx.xxx.xxx.xxx" or 'xxx.xxx.xxx.xxx'
        ip_pattern = r'(["\'])(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\1'
        
        # Replace hardcoded IPs with os.getenv call
        # target_ip = "192.168.1.1" -> target_ip = os.getenv("TARGET_IP", "192.168.1.1")
        code = re.sub(
            r'target_ip\s*=\s*(["\'])(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\1',
            r'target_ip = os.getenv("TARGET_IP", \g<1>\g<2>\g<1>)',
            code
        )
        
        # Ensure os module is imported
        if 'import os' not in code:
            code = 'import os\n' + code
        
        print(f"📋 Parameterized exploit code for portability")
        return code
    
    def print_stats(self):
        """Print skill library statistics"""
        print("\n" + "="*60)
        print("SKILL LIBRARY STATISTICS")
        print("="*60)
        print(f"Total skills: {len(self.skills)}")
        
        for sig, skill in self.skills.items():
            print(f"\n{sig}:")
            print(f"  Type: {skill['type']}")
            print(f"  Success rate: {skill['success_rate']:.1%}")
            print(f"  Uses: {skill['success_count'] + skill['fail_count']}")
            print(f"  Last used: {skill['last_used']}")
