#!/usr/bin/env python3
"""Test Metasploit RPC connection with timeout"""
import sys
import signal

def timeout_handler(signum, frame):
    print("❌ Connection timeout after 10 seconds")
    sys.exit(1)

# Set alarm for 10 seconds
signal.signal(signal.SIGALRM, timeout_handler)
signal.alarm(10)

try:
    from pymetasploit3.msfrpc import MsfRpcClient
    print("🔄 Attempting to connect to Metasploit RPC...")
    print("   Host: 127.0.0.1")
    print("   Port: 55553")
    print("   SSL: True")
    
    client = MsfRpcClient('msf123', server='127.0.0.1', port=55553, ssl=True)
    
    # Cancel alarm if successful
    signal.alarm(0)
    
    print("✅ Connected successfully!")
    print(f"   Metasploit version: {client.core.version}")
    
except Exception as e:
    signal.alarm(0)
    print(f"❌ Connection failed: {e}")
    import traceback
    traceback.print_exc()
    sys.exit(1)
