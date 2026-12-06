# homework-10

# Enterprise Infrastructure Security — Lab Report (Tasks 2 & 4)

## Overview
This repository documents the implementation and verification of core infrastructure hardening mechanisms on a **Debian Linux** server, focusing on:
* **Perimeter & Web Application Protection:** Deploying an **Nginx Reverse Proxy** with **SSL/TLS termination**, HTTP-to-HTTPS redirection, and **HSTS**.
* **Access Minimization & Automated Remediation:** Auditing and automatically restoring critical system file permissions using a scheduled **Bash + Cron** security script.

---

## Task 2: Nginx Reverse Proxy with SSL Termination & HSTS

### Objective
Configure **Nginx** as a secure reverse proxy in front of an internal local web service (`127.0.0.1:8080`) using a self-signed SSL/TLS certificate, enforcing HTTPS redirects and **HTTP Strict Transport Security (HSTS)** headers.

### Implementation Steps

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
> **Screenshot:**  
> ![Task 2 Nginx SSL and HSTS Verification](screenshots/task2_nginx_ssl_hsts.png)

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

2. **Continuous Configuration Integrity:** Automated hourly permission checks enforce the principle of **Least Privilege** and prevent privilege escalation caused by accidental misconfigurations or tampering on critical OS files.
