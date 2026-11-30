# Cybersecurity-Exercise-Network-Forensics-TLS-Decryption

---

## Overview

A hands-on cybersecurity exercise where participants act as FBI investigators responding to a corporate data breach. The exercise guides students through a full attack chain: network traffic analysis, SSH forensics, process memory dumping, TLS decryption, and multi-layer data decoding.

**Estimated time:** ~30 minutes  
**Difficulty:** Intermediate  
**Tools used:** Wireshark, SSH, SCP, strings, Python 3, Docker

---

## What Participants Do

1. Analyze a packet capture (Wireshark) to find a port scan and extract plaintext FTP credentials
2. SSH into a compromised server using the stolen credentials
3. Follow breadcrumbs to discover the TLS private key was deleted from disk
4. Copy a memory dump off the server using SCP
5. Extract the private key from the memory dump using `strings`
6. Load the key into Wireshark to decrypt an encrypted C2 channel
7. Decode a multi-layer encoded payload (Base64 + XOR) to recover the flag

---

## Attack Chain / Story

```
Attacker (10.0.0.99)
    └── Port scan → finds ports 21 (FTP) and 22 (SSH) open on victim (10.0.2.15)
    └── FTP login with stolen credentials (plaintext in PCAP)
    └── Encrypted data exfiltration to C2 server (172.17.0.2:8443)
                                    ↓
Participants recover the TLS private key from memory
to decrypt and read what was stolen
```

---

## Technical Details

| Component | Detail |
|-----------|--------|
| Server OS | Ubuntu 20.04 (Docker container) |
| SSH port | 2222 (mapped from container port 22) |
| FTP port | 2121 (mapped from container port 21) |
| HTTPS/C2 port | 8443 |
| TLS version | 1.2 (RSA key exchange — required for Wireshark decryption) |
| Cipher suite | AES128-SHA |
| Payload encoding | XOR then Base64 |
| Credentials | sysadmin / Financ3C0rp2026! |

> **Why TLS 1.2?** TLS 1.3 uses ephemeral (ECDHE) key exchange — the server's private RSA key cannot decrypt TLS 1.3 traffic even if you have it. TLS 1.2 with an RSA cipher suite allows Wireshark to decrypt using just the server's private key.

---

## Repository Structure

```
cs4177-exercise/
├── Dockerfile          # Builds the compromised server container
├── build_pcap.py       # Generates intel.pcap using Scapy
├── server.key          # Static TLS private key (you generate this)
├── cert.pem            # TLS certificate (you generate this)
├── exercise.mem        # Process memory dump (you generate this)
└── README.md
```

---

## Setup Instructions

### Prerequisites
- Kali Linux (or any Debian-based distro)
- Docker installed
- Python 3 + Scapy (`pip3 install scapy --break-system-packages`)

### Step 1 — Generate TLS key and certificate

```bash
openssl req -x509 -newkey rsa:2048 \
    -keyout server.key -out cert.pem \
    -days 365 -nodes \
    -subj "/C=US/ST=TX/L=Dallas/O=FinanceCorp/CN=10.0.2.15"
```

### Step 2 — Build the Docker image (without exercise.mem first)

Comment out the `COPY exercise.mem` and `RUN chmod 644` lines in the Dockerfile, then:

```bash
sudo docker build -t exercise-server .
```

### Step 3 — Run the container and generate the memory dump

```bash
sudo docker run --privileged -p 2222:22 -p 2121:21 -p 8443:8443 --name cs4177-server -d exercise-server
```

Find the HTTPS server's host PID:
```bash
ps aux | grep https_server
```

Dump its memory (replace `<PID>` with the actual PID):
```bash
python3 dump_mem.py <PID>
# produces exercise.mem
```

### Step 4 — Verify the key is in the dump

```bash
strings exercise.mem | grep -A 5 "BEGIN PRIVATE KEY"
```

You should see the full private key.

### Step 5 — Stop the container, add the memory dump, rebuild

```bash
sudo docker stop cs4177-server && sudo docker rm cs4177-server
# Uncomment the COPY exercise.mem lines in Dockerfile
sudo docker build -t exercise-server .
```

### Step 6 — Generate the PCAP

Capture real TLS traffic on the docker0 interface:
```bash
sudo docker run --privileged -p 2222:22 -p 2121:21 -p 8443:8443 --name cs4177-server -d exercise-server

# In one terminal — capture on docker0
sudo tcpdump -i docker0 -w tls_real.pcap host 172.17.0.2 and port 8443 &

# Trigger a TLS connection
curl -k --tls-max 1.2 --ciphers AES128-SHA -4 https://10.0.2.15:8443

# Stop capture
sudo pkill tcpdump
```

Then build the full PCAP:
```bash
sudo python3 build_pcap.py
# produces intel.pcap
```

### Step 7 — Distribute to participants

Give each participant:
- `intel.pcap`
- SSH access: `ssh sysadmin@<your_ip> -p 2222`

---

## Memory Dump Script (dump_mem.py)

```python
import sys, os

pid = int(sys.argv[1])
maps_file = f"/proc/{pid}/maps"
mem_file  = f"/proc/{pid}/mem"

output = open("exercise.mem", "wb")

with open(maps_file) as maps:
    for line in maps:
        parts = line.split()
        if len(parts) < 2 or 'r' not in parts[1]:
            continue
        addr_range = parts[0].split('-')
        start = int(addr_range[0], 16)
        end   = int(addr_range[1], 16)
        try:
            with open(mem_file, 'rb') as mem:
                mem.seek(start)
                chunk = mem.read(end - start)
                output.write(chunk)
        except Exception:
            pass

output.close()
print(f"[+] Memory dump written to exercise.mem")
```

---

## Wireshark TLS Decryption (Instructor Reference)

After participants extract `server.key` from the memory dump:

1. Edit → Preferences → Protocols → TLS → RSA keys list → Edit → +
2. IP address: `172.17.0.2`
3. Port: `8443`
4. Protocol: `http`
5. Key File: `server.key`
6. Apply filter: `http`

The encrypted stream should now show decrypted HTTP traffic including the encoded payload and the flag.

---

## Flag

```
FLAG{m3m0ry_f0r3ns1cs_tls_d3crypt3d}
```

---

## Key Concepts Covered

- **Plaintext protocols** — FTP exposes credentials in network traffic
- **Memory forensics** — cryptographic keys persist in RAM after disk deletion
- **TLS internals** — handshake, cipher suites, RSA vs ephemeral key exchange
- **Multi-layer encoding** — Base64 over XOR as obfuscation
- **Incident response** — following breadcrumbs through logs and file artifacts
- **Docker networking** — container isolation, port mapping, docker0 interface

---

## Notes

- The decoy key at `/var/log/old_server.key` will not decrypt the TLS traffic — it is a red herring
- Port 2222 is used because Kali's own SSH daemon already occupies port 22 on the host
- The key is deleted from disk at container startup — only the memory dump contains it
- TLS 1.2 is forced server-side (`ctx.maximum_version = ssl.TLSVersion.TLSv1_2`) and must also be forced client-side (`curl --tls-max 1.2 --ciphers AES128-SHA`)
