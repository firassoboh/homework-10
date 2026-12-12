# homework-10


## Task 2: Nginx Reverse Proxy with SSL Termination & HSTS


#### 1. Backend Web Service Setup
A lightweight internal HTTP service was started locally on `127.0.0.1:8080` so that it is inaccessible directly from external networks and reachable only through the reverse proxy:
```bash
mkdir -p /tmp/webapp
echo "<h1>Hello from Backend App (Port 8080)</h1>" > /tmp/webapp/index.html
nohup python3 -m http.server 8080 --bind 127.0.0.1 --directory /tmp/webapp &
```

#### 2. Self-Signed SSL/TLS Certificate Generation
A 2048-bit RSA self-signed certificate valid for 365 days was generated via `openssl`:
```bash
sudo mkdir -p /etc/nginx/ssl
sudo openssl req -x509 -nodes -days 365 -newkey rsa:2048 \
  -keyout /etc/nginx/ssl/selfsigned.key \
  -out /etc/nginx/ssl/selfsigned.crt \
  -subj "/C=RU/ST=Moscow/L=Moscow/O=CyberLab/CN=localhost"
```

#### 3. Nginx Reverse Proxy Configuration (`/etc/nginx/sites-available/reverse-proxy`)
Nginx was configured to redirect all unencrypted HTTP traffic (`port 80`) to HTTPS (`port 443`), terminate TLS using modern protocols (`TLSv1.2`, `TLSv1.3`), enforce HSTS, and forward traffic to the internal backend:
```nginx
server {
    listen 80;
    server_name localhost;
    return 301 https://$host$request_uri;
}

server {
    listen 443 ssl;
    server_name localhost;

    ssl_certificate /etc/nginx/ssl/selfsigned.crt;
    ssl_certificate_key /etc/nginx/ssl/selfsigned.key;
    ssl_protocols TLSv1.2 TLSv1.3;

    # Enforce HSTS
    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```
The configuration was activated and validated:
```bash
sudo ln -s /etc/nginx/sites-available/reverse-proxy /etc/nginx/sites-enabled/
sudo rm -f /etc/nginx/sites-enabled/default
sudo nginx -t && sudo systemctl restart nginx
```

### Verification & Results
Using `curl`, the HTTPS endpoint was tested to confirm valid TLS termination, presence of the `Strict-Transport-Security` header, and successful proxying to port `8080`:
```bash
curl -k -I https://localhost
curl -k https://localhost
```



---

## Task 4: Automated File Permission Auditing & Remediation (`cron`)

### Objective
Develop an automated Bash script scheduled via `cron` to run once every hour, verify that critical system authentication and privilege files (`/etc/passwd`, `/etc/shadow`, `/etc/sudoers`) maintain secure permissions, log security alerts upon unauthorized changes, and automatically restore baseline permissions.

### Baseline Security Policy

| Critical File | Required Permissions | Purpose |
| :--- | :--- | :--- |
| `/etc/passwd` | `644` (`-rw-r--r--`) | World-readable user account list; writable only by `root` |
| `/etc/shadow` | `640` (`-rw-r-----`) | Stores hashed user passwords; restricted from regular users |
| `/etc/sudoers` | `440` (`-r--r-----`) | Defines administrative `sudo` privileges |

### Implementation Steps

#### 1. Permission Monitoring & Remediation Script (`/usr/local/bin/check_perms.sh`)
```bash
#!/bin/bash

declare -A FILES=(
    ["/etc/passwd"]="644"
    ["/etc/sudoers"]="440"
    ["/etc/shadow"]="640"
)

for FILE in "${!FILES[@]}"; do
    EXPECTED="${FILES[$FILE]}"
    CURRENT=$(stat -c "%a" "$FILE")

    if [ "$CURRENT" -gt "$EXPECTED" ]; then
        logger -p authpriv.alert -t PERM-MONITOR "ALERT: Insecure permissions ($CURRENT) detected on $FILE! Restoring to $EXPECTED."
        chmod "$EXPECTED" "$FILE"
    fi
done
```
Executable permissions were restricted strictly to `root`:
```bash
sudo chmod 700 /usr/local/bin/check_perms.sh
```

#### 2. Hourly Scheduling via Root `crontab`
The script was scheduled to execute automatically at minute `0` of every hour:
```cron
0 * * * * /usr/local/bin/check_perms.sh
```

### Verification & Results
To simulate unauthorized permission tampering, `/etc/passwd` was temporarily set to world-writable (`777`). After running `/usr/local/bin/check_perms.sh`, the script detected the violation, restored permissions back to `644` (`-rw-r--r--`), and generated a high-priority system alert visible in `journalctl`:
```bash
sudo chmod 777 /etc/passwd
sudo /usr/local/bin/check_perms.sh
ls -l /etc/passwd
sudo journalctl -t PERM-MONITOR --no-pager
```
**Observed Log Output:**
```text
Dec 06 15:39:26 debian PERM-MONITOR[3724]: ALERT: Insecure permissions (777) detected on /etc/passwd! Restoring to 644.
```

---


## Task 1: Enterprise Network Infrastructure Architecture (E-Commerce Platform)


### Architecture Diagram
> **Diagram:**  



                        [ PUBLIC INTERNET ]
                                 │
                       ┌─────────▼─────────┐
                       │   EDGE FIREWALL   │  (Filters external traffic)
                       └───┬─────┬─────┬───┘
         ┌─────────────────┘     │     └─────────────────┐
         ▼                       ▼                       ▼
┌─────────────────┐     ┌─────────────────┐     ┌─────────────────┐
│   VLAN 10: DMZ  │     │  VPN GATEWAY    │     │ VLAN 99: GUEST  │
│ - Nginx Reverse │     │ (Remote Staff   │     │ (Isolated Wi-Fi │
│   Proxy + WAF   │     │  & Admins)      │     │  Internet Only) │
│ - Public Web    │     └────────┬────────┘     └─────────────────┘
└────────┬────────┘              │
         │              ┌────────▼────────┐
         │              │  BASTION HOST   │  (Jump server w/ SSH keys + MFA)
         │              └────────┬────────┘
         │                       │
         └───────────┬───────────┘
                     ▼
           ┌───────────────────┐
           │ INTERNAL FIREWALL │  (Enforces Zero Trust / Segmentation)
           └─┬───────┬───────┬─┘
     ┌───────┘       │       └───────┐
     ▼               ▼               ▼
┌──────────┐   ┌───────────┐   ┌───────────┐
│ VLAN 20: │   │ VLAN 30:  │   │ VLAN 40:  │
│  STAFF   │   │  SERVERS  │   │  BACKUP   │
│ - Office │   │ - App Srv │   │ - Offline │
│   PCs    │   │ - DB Srv  │   │   NAS /   │
│ - 802.1X │   │ - AD / DC │   │ Immutable │
└──────────┘   └───────────┘   └───────────┘
```

### Security Zones & Component Breakdown

| Network Zone / Component | Role & Security Purpose |
| :--- | :--- |
| **Edge & Internal Firewalls** | Multi-tiered traffic filtering enforcing strict inter-VLAN access rules and blocking unauthorized external connections. |
| **DMZ (`VLAN 10`)** | Hosts public-facing services (**Nginx Reverse Proxy + WAF**, storefront frontend) isolated from internal servers so a web compromise cannot directly reach databases. |
| **Corporate Staff (`VLAN 20`)** | Internal employee workstations protected with **IEEE 802.1X** port authentication and restricted from direct administrative access to production servers. |
| **Core Servers (`VLAN 30`)** | Houses critical backend services (databases, payment/order microservices, Active Directory Domain Controllers) accessible only through controlled application ports or the Bastion Host. |
| **Backup Segment (`VLAN 40`)** | Isolated, immutable backup storage restricted strictly to scheduled backup agents to prevent ransomware encryption. |
| **VPN & Bastion Host** | Remote administrators authenticate via **VPN + MFA** into a hardened **Bastion Host** (jump server using SSH keys and session logging) before managing internal servers. |
| **Guest Wi-Fi (`VLAN 99`)** | Completely isolated visitor wireless segment with outbound internet access only and zero routing to internal corporate VLANs. |

---

## Task 3: Centralized `rsyslog` Collection & Automated Attacker Blocking


### Lab Topology (`NatNetwork` — `10.0.2.0/24`)

| Hostname | IP Address | Role |
| :--- | :--- | :--- |
| `logserver` | `10.0.2.3` | Central `rsyslog` collector & automated incident response node |
| `Client1` | `10.0.2.5` | Monitored client server / simulated attack source |
| `client2` | `10.0.2.6` | Monitored client server (SSH target) |

### Implementation Steps

#### 1. Central Log Reception Setup (`logserver` — `10.0.2.3`)
Enabled TCP log reception on port `514` (`/etc/rsyslog.d/05-tcp.conf`) and routed incoming remote logs into `/var/log/remote_auth.log` (`/etc/rsyslog.d/10-remote.conf`):
```bash
printf 'module(load="imtcp")\ninput(type="imtcp" port="514")\n' | sudo tee /etc/rsyslog.d/05-tcp.conf
echo 'if $fromhost-ip != "127.0.0.1" then /var/log/remote_auth.log' | sudo tee /etc/rsyslog.d/10-remote.conf
sudo iptables -I INPUT -s 10.0.2.0/24 -p tcp --dport 514 -j ACCEPT
```

#### 2. Client Log Forwarding (`Client1` & `client2`)
Configured both client VMs to forward all syslog events reliably over TCP (`@@`) to `10.0.2.3:514` (`/etc/rsyslog.d/90-forward.conf`):
```bash
echo '*.* @@10.0.2.3:514' | sudo tee /etc/rsyslog.d/90-forward.conf
sudo systemctl restart rsyslog
```

#### 3. Automated Response Script & `omprog` Trigger (`logserver`)
Created `/usr/local/bin/block_ip.sh` to parse attacker IPv4 addresses from `"Failed password"` log events, drop their traffic in `iptables`, and append them to `/etc/hosts.deny`:
```bash
#!/bin/bash
while read -r LOG_LINE; do
    IP=$(echo "$LOG_LINE" | grep -oE 'from ([0-9]{1,3}\.){3}[0-9]{1,3}' | awk '{print $2}')

    if [ -n "$IP" ]; then
        if ! iptables -C INPUT -s "$IP" -j DROP 2>/dev/null; then
            iptables -I INPUT -s "$IP" -j DROP
            echo "ALL: $IP" >> /etc/hosts.deny
            logger -t AUTO-BLOCK "Blocked attacker IP $IP due to Failed password"
        fi
    fi
done
```
Hooked the script into `rsyslog` via `/etc/rsyslog.d/20-autoblock.conf`:
```text
module(load="omprog")

if ($msg contains "Failed password") then {
    action(type="omprog" binary="/usr/local/bin/block_ip.sh")
}
```
```bash
sudo chmod +x /usr/local/bin/block_ip.sh
sudo rsyslogd -N1 && sudo systemctl restart rsyslog
```

### Verification & Results
To test real-time detection and response, a failed SSH login (`ssh fakeuser@10.0.2.6`) was initiated from `Client1` (`10.0.2.5`) against `client2` (`10.0.2.6`). `client2` forwarded the authentication failure log to `logserver`, which automatically triggered `block_ip.sh`.

```bash
sudo iptables -L INPUT -n | head -n 5
tail -n 3 /etc/hosts.deny
sudo journalctl -t AUTO-BLOCK --no-pager
```

**Observed Log & Firewall Output:**
```text
Dec 06 17:27:35 logserver AUTO-BLOCK[3515]: Blocked attacker IP 10.0.2.5 due to Failed password
```


