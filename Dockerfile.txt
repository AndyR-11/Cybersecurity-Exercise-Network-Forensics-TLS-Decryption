# CS 4177 Exercise - Compromised Server (Memory Forensics Edition)
#
# BUILD:    docker build -t exercise-server .
# RUN:      docker run --privileged -p 2222:22 -p 2121:21 -p 8443:8443 exercise-server
# CONNECT:  ssh sysadmin@localhost -p 2222   password: Financ3C0rp2026!

FROM ubuntu:20.04
ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y \
    openssh-server \
    vsftpd \
    openssl \
    python3 \
    python3-pip \
    sudo \
    wget \
    kmod \
    build-essential \
    linux-headers-generic \
    && rm -rf /var/lib/apt/lists/*

# ── Create sysadmin user (credentials match the PCAP) ─────────────────────────
RUN useradd -m -s /bin/bash sysadmin && \
    echo "sysadmin:Financ3C0rp2026!" | chpasswd && \
    usermod -aG sudo sysadmin

# ── Copy static TLS key and certificate ───────────────────────────────────────
RUN mkdir -p /etc/exercise-ssl
COPY server.key /etc/exercise-ssl/server.key
COPY cert.pem /etc/exercise-ssl/cert.pem

# ── Plant real key in hidden location ─────────────────────────────────────────
RUN mkdir -p /opt/.cache/nginx && \
    cp /etc/exercise-ssl/server.key /opt/.cache/nginx/server.key && \
    cp /etc/exercise-ssl/cert.pem /opt/.cache/nginx/cert.pem && \
    chmod 644 /opt/.cache/nginx/server.key

# ── Plant DECOY key (red herring) ─────────────────────────────────────────────
RUN openssl req -x509 -newkey rsa:2048 \
        -keyout /var/log/old_server.key \
        -out /var/log/old_cert.pem \
        -days 365 -nodes \
        -subj "/C=US/ST=TX/L=Dallas/O=FinanceCorp/CN=decoy" && \
    chmod 644 /var/log/old_server.key

# ── Create fake stolen employee database ──────────────────────────────────────
RUN mkdir -p /home/sysadmin/backups && \
    printf "employee_id,name,ssn,salary\n\
1001,John Smith,XXX-XX-1234,85000\n\
1002,Jane Doe,XXX-XX-5678,92000\n\
1003,Bob Johnson,XXX-XX-9012,78000\n\
[847 more records redacted]\n\
FLAG{c0ngr4ts_tls_d3crypt3d}\n" \
    > /home/sysadmin/backups/employee_db_backup.txt && \
    openssl enc -aes-256-cbc -salt \
        -in /home/sysadmin/backups/employee_db_backup.txt \
        -out /home/sysadmin/backups/employee_db.enc \
        -pass pass:TLSk3yP@ss -pbkdf2 && \
    rm /home/sysadmin/backups/employee_db_backup.txt
    
# ── Plant breadcrumb maintenance log ──────────────────────────────────────────
RUN printf "=== Server Maintenance Log ===\n\
2024-03-15 02:31 - Scheduled backup completed\n\
2024-03-15 02:44 - Port scan detected from 10.0.0.99\n\
2024-03-15 02:45 - FTP login detected: user 'sysadmin' from 10.0.0.99\n\
2024-03-15 02:47 - Suspicious outbound HTTPS connection to 172.17.0.2:8443\n\
2024-03-15 02:49 - HTTPS service was running with SSL certificate loaded\n\
2024-03-15 02:50 - WARNING: SSL private key was loaded into process memory\n\
2024-03-15 02:51 - SSL key files deleted from disk during cleanup\n\
2024-03-15 02:55 - SSL config relocated, see /opt/.cache/\n\
2024-03-15 03:00 - Incident escalated to security team\n" \
> /home/sysadmin/maintenance.log

RUN printf "=== Migration Cache Directory ===\n\
\n\
IMPORTANT NOTES:\n\
- The SSL private key (server.key) was loaded into memory by the HTTPS process\n\
- The key file was deleted from disk after loading (see maintenance.log)\n\
- The key ONLY exists in process memory now\n\
- A memory snapshot was taken and saved to: /opt/forensics/memdump.mem\n\
- Use 'strings' on the memory dump to recover the key material\n" \
> /opt/.cache/README.txt


# ── HTTPS server script (loads TLS key into memory) ───────────────────────────
RUN printf '#!/usr/bin/env python3\n\
"""HTTPS server - TLS 1.2 RSA only for Wireshark decryption exercise"""\n\
import ssl\n\
import http.server\n\
import json\n\
import base64\n\
\n\
KEY_PATH  = "/opt/.cache/nginx/server.key"\n\
CERT_PATH = "/opt/.cache/nginx/cert.pem"\n\
PORT = 8443\n\
XOR_KEY = 0x4A\n\
\n\
# The stolen data that will be sent as the response body\n\
STOLEN_DATA = (\n\
    "employee_id,name,ssn,salary\\n"\n\
    "1001,John Smith,XXX-XX-1234,85000\\n"\n\
    "1002,Jane Doe,XXX-XX-5678,92000\\n"\n\
    "1003,Bob Johnson,XXX-XX-9012,78000\\n"\n\
    "[847 more records redacted]\\n"\n\
    "FLAG{c0ngr4ts_tls_d3crypt3d}\\n"\n\
)\n\
\n\
def xor_encode(data, key):\n\
    return bytes([b ^ key for b in data])\n\
\n\
class ExfilHandler(http.server.BaseHTTPRequestHandler):\n\
    def do_GET(self):\n\
        # Encode the stolen data: XOR then Base64\n\
        xored = xor_encode(STOLEN_DATA.encode(), XOR_KEY)\n\
        b64 = base64.b64encode(xored).decode()\n\
        # Build response with XOR key hidden in header\n\
        self.send_response(200)\n\
        self.send_header("Content-Type", "application/octet-stream")\n\
        self.send_header("X-Session-Token", f"0x{XOR_KEY:02X}")\n\
        self.send_header("Content-Length", str(len(b64)))\n\
        self.end_headers()\n\
        self.wfile.write(b64.encode())\n\
    def log_message(self, format, *args):\n\
        pass  # Suppress access logs\n\
\n\
# Force TLS 1.2 with RSA cipher suite only\n\
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)\n\
ctx.minimum_version = ssl.TLSVersion.TLSv1_2\n\
ctx.maximum_version = ssl.TLSVersion.TLSv1_2\n\
ctx.set_ciphers("AES128-SHA")\n\
ctx.load_cert_chain(CERT_PATH, KEY_PATH)\n\
\n\
httpd = http.server.HTTPServer(\n\
    ("0.0.0.0", PORT),\n\
    ExfilHandler\n\
)\n\
httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)\n\
print(f"[+] HTTPS server running on port {PORT} (TLS 1.2 RSA only)")\n\
httpd.serve_forever()\n' \
    > /opt/https_server.py && chmod +x /opt/https_server.py

# ── SSH config ─────────────────────────────────────────────────────────────────
RUN mkdir /var/run/sshd && \
    sed -i 's/#PermitRootLogin prohibit-password/PermitRootLogin no/' /etc/ssh/sshd_config && \
    sed -i 's/#PasswordAuthentication yes/PasswordAuthentication yes/' /etc/ssh/sshd_config

# ── FTP config ─────────────────────────────────────────────────────────────────
RUN printf "listen=YES\n\
listen_ipv6=NO\n\
anonymous_enable=NO\n\
local_enable=YES\n\
write_enable=YES\n\
local_umask=022\n\
dirmessage_enable=YES\n\
use_localtime=YES\n\
xferlog_enable=YES\n\
connect_from_port_20=YES\n\
pasv_enable=YES\n\
pasv_min_port=10090\n\
pasv_max_port=10100\n" > /etc/vsftpd.conf

# ── Copy memory dump into image ────────────────────────────────────────────────
RUN mkdir -p /opt/forensics
COPY exercise.mem /opt/forensics/memdump.mem
RUN chmod 644 /opt/forensics/memdump.mem

# ── Startup script ─────────────────────────────────────────────────────────────
RUN printf '#!/bin/bash\n\
service ssh start\n\
service vsftpd start\n\
python3 /opt/https_server.py &\n\
HTTPS_PID=$!\n\
sleep 2\n\
rm -f /opt/.cache/nginx/server.key\n\
rm -f /var/log/old_server.key\n\
rm -f /etc/exercise-ssl/server.key\n\
echo ""\n\
echo "================================================"\n\
echo " CS 4177 Exercise Server Running"\n\
echo "================================================"\n\
echo " SSH:   port 22  ->  host port 2222"\n\
echo " FTP:   port 21  ->  host port 2121"\n\
echo " HTTPS: port 8443 (key loaded into memory)"\n\
echo " HTTPS PID: $HTTPS_PID"\n\
echo "================================================"\n\
echo ""\n\
echo " INSTRUCTOR NOTE:"\n\
echo " Run memory dump AFTER this server starts"\n\
echo " Target PID for Volatility: $HTTPS_PID"\n\
echo " Disk key files removed after service startup"\n\
echo "================================================"\n\
tail -f /dev/null\n' \
    > /start.sh && chmod +x /start.sh

EXPOSE 22 21 8443
CMD ["/start.sh"]
