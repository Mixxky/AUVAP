#!/usr/bin/env python3
"""Test Metasploit RPC connection without SSL"""
import sys
import signal

def timeout_handler(signum, frame):
    print("❌ Connection timeout after 10 seconds")
    sys.exit(1)

signal.signal(signal.SIGALRM, timeout_handler)
signal.alarm(10)

try:
    from pymetasploit3.msfrpc import MsfRpcClient
    print("🔄 Testing SSL=False connection...")
    
    client = MsfRpcClient('msf123', server='127.0.0.1', port=55553, ssl=False)
    signal.alarm(0)
    
    print("✅ Connected with SSL=False!")
    print(f"   Version: {client.core.version}")
    
except Exception as e:
    signal.alarm(0)
    print(f"❌ Failed: {e}")
