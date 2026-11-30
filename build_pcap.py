#!/usr/bin/env python3
"""
CS 4177 Exercise - PCAP Builder
Run this on Kali to generate the exercise.pcap file.

Install scapy first:
    pip3 install scapy --break-system-packages

Then run:
    sudo python3 build_pcap.py
"""

from scapy.all import *
from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether
import random
import base64

# ── IP addresses ───────────────────────────────────────────────────────────────
ATTACKER_IP = "10.0.0.99"
VICTIM_IP   = "10.0.2.15"
C2_IP       = "172.17.0.2"

# ── XOR key and stolen data ────────────────────────────────────────────────────
XOR_KEY = 0x4A

def xor_encode(data: bytes, key: int) -> bytes:
    return bytes([b ^ key for b in data])

# The fake stolen data participants will recover
STOLEN_DATA = (
    "employee_id,name,ssn,salary\n"
    "1001,John Smith,XXX-XX-1234,85000\n"
    "1002,Jane Doe,XXX-XX-5678,92000\n"
    "1003,Bob Johnson,XXX-XX-9012,78000\n"
    "[847 more records redacted]\n"
    "FLAG{c0ngr4ts_tls_d3crypt3d}\n"
)

# Encode it: XOR first, then Base64
xored  = xor_encode(STOLEN_DATA.encode(), XOR_KEY)
b64    = base64.b64encode(xored).decode()

print(f"[*] Stolen data encoded successfully")
print(f"[*] XOR key: 0x{XOR_KEY:02X}")
print(f"[*] Base64 payload length: {len(b64)} bytes")

packets = []

# ── PHASE 1, TASK 1: Port Scan ─────────────────────────────────────────────────
print("[*] Building port scan traffic...")

common_ports = [21, 22, 23, 25, 80, 443, 445, 3389, 8080]
for port in common_ports:
    syn = (
        IP(src=ATTACKER_IP, dst=VICTIM_IP) /
        TCP(sport=random.randint(40000, 60000),
            dport=port, flags="S", seq=1000)
    )
    packets.append(syn)

    if port in [21, 22]:
        syn_ack = (
            IP(src=VICTIM_IP, dst=ATTACKER_IP) /
            TCP(sport=port, dport=syn[TCP].sport,
                flags="SA", seq=2000, ack=1001)
        )
        packets.append(syn_ack)
    else:
        rst = (
            IP(src=VICTIM_IP, dst=ATTACKER_IP) /
            TCP(sport=port, dport=syn[TCP].sport,
                flags="R", seq=0, ack=1001)
        )
        packets.append(rst)

print(f"    [+] Port scan complete — ports 21 and 22 open")


# ── PHASE 1, TASK 2: FTP Credential Exchange ───────────────────────────────────
print("[*] Building FTP credential exchange...")

def make_ftp(src, dst, sport, dport, payload, seq, ack, flags="PA"):
    return (
        IP(src=src, dst=dst) /
        TCP(sport=sport, dport=dport, flags=flags, seq=seq, ack=ack) /
        Raw(load=payload.encode())
    )

ftp_sport  = 54321
ftp_seq_a  = 3000
ftp_seq_v  = 5000

packets.append(make_ftp(VICTIM_IP, ATTACKER_IP, 21, ftp_sport,
    "220 ProFTPD 1.3.5 Server ready.\r\n",
    ftp_seq_v, ftp_seq_a))
ftp_seq_v += 38

packets.append(make_ftp(ATTACKER_IP, VICTIM_IP, ftp_sport, 21,
    "USER sysadmin\r\n",
    ftp_seq_a, ftp_seq_v))
ftp_seq_a += 15

packets.append(make_ftp(VICTIM_IP, ATTACKER_IP, 21, ftp_sport,
    "331 Password required for sysadmin.\r\n",
    ftp_seq_v, ftp_seq_a))
ftp_seq_v += 37

packets.append(make_ftp(ATTACKER_IP, VICTIM_IP, ftp_sport, 21,
    "PASS Financ3C0rp2026!\r\n",
    ftp_seq_a, ftp_seq_v))
ftp_seq_a += 22

packets.append(make_ftp(VICTIM_IP, ATTACKER_IP, 21, ftp_sport,
    "230 User sysadmin logged in.\r\n",
    ftp_seq_v, ftp_seq_a))

print(f"    [+] FTP exchange: USER=sysadmin PASS=Financ3C0rp2026!")



# ── DECOY TRAFFIC (red herrings) ───────────────────────────────────────────────
print("[*] Adding decoy traffic...")

for i in range(3):
    packets.append(
        IP(src=VICTIM_IP, dst="8.8.8.8") /
        TCP(sport=random.randint(40000, 60000),
            dport=80, flags="PA", seq=i*100, ack=i*100) /
        Raw(load=b"GET /index.html HTTP/1.1\r\nHost: google.com\r\n\r\n")
    )

packets.append(
    IP(src=ATTACKER_IP, dst="10.0.0.20") /
    TCP(sport=12345, dport=21, flags="PA", seq=9000, ack=9000) /
    Raw(load=b"USER admin\r\nPASS wrongpassword\r\n")
)

print(f"    [+] Added decoy HTTP and failed FTP attempts")


# ── WRITE PCAP ─────────────────────────────────────────────────────────────────
output_file = "exercise.pcap"
wrpcap(output_file, packets)

print(f"\n[+] PCAP written to: {output_file}")
print(f"[+] Total packets: {len(packets)}")
print(f"\n── Answer Key (INSTRUCTOR ONLY) ─────────────────────────────────────")
print(f"  Open ports:        21 (FTP), 22 (SSH)")
print(f"  FTP credentials:   sysadmin / Financ3C0rp2026!")
print(f"  C2 server:         {C2_IP}:443")
print(f"  XOR key:           0x{XOR_KEY:02X} (found in X-Session-Token header)")
print(f"  Encoded payload:   Base64 → XOR decode with 0x{XOR_KEY:02X}")
print(f"  Flag:              FLAG{{c0ngr4ts_tls_d3crypt3d}}")