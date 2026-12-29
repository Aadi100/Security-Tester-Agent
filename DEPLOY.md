# Deploying secagent to a VPS

Reference deployment: Ubuntu, nginx + Let's Encrypt, systemd, MongoDB on the same machine.
Domain `security-tester.radixyn.com`, app on `127.0.0.1:8088`, everything under `~/security-tester`.

```
~/security-tester/
  app/            git clone of this repo (+ .venv)
  data/           scan files and reports (--data-dir)
  secagent.env    secrets, chmod 600, never committed
```

## First-time setup

1. **Code and venv**
   ```bash
   cd ~/security-tester
   git clone https://github.com/Aadi100/Security-Tester-Agent.git app
   cd app && python3 -m venv .venv
   .venv/bin/pip install -U pip && .venv/bin/pip install -e ".[web,dns]"
   ```
2. **Server env file** (type the password yourself; 12+ characters, no quotes or backslashes)
   ```bash
   cd ~/security-tester && mkdir -p data && umask 077
   read -rsp "Admin password: " PW; echo
   cat > secagent.env <<EOF
   SECAGENT_WEB_PASSWORD=$PW
   SECAGENT_MONGO_URI=mongodb://127.0.0.1:27017
   SECAGENT_MONGO_DB=secagent_prod
   SECAGENT_WEB_PUBLIC_URL=https://security-tester.radixyn.com
   EOF
   unset PW; chmod 600 secagent.env
   ```
   `SECAGENT_WEB_PASSWORD` only applies the first time the database is created. Change it later in the app (Settings).
   Optional keys: `SECAGENT_GITHUB_WEBHOOK_SECRET`, `SECAGENT_GITHUB_TOKEN`, `ANTHROPIC_API_KEY`, `SECAGENT_PW_*`.
3. **systemd** — `/etc/systemd/system/secagent-tester.service`
   ```ini
   [Unit]
   Description=secagent security tester web app
   After=network-online.target mongod.service
   Wants=mongod.service

   [Service]
   User=ubuntu
   WorkingDirectory=/home/ubuntu/security-tester/app
   EnvironmentFile=/home/ubuntu/security-tester/secagent.env
   ExecStart=/home/ubuntu/security-tester/app/.venv/bin/secagent serve --host 127.0.0.1 --port 8088 --data-dir /home/ubuntu/security-tester/data --secure-cookie
   Restart=always
   RestartSec=3
   NoNewPrivileges=true
   PrivateTmp=true

   [Install]
   WantedBy=multi-user.target
   ```
   ```bash
   sudo systemctl daemon-reload && sudo systemctl enable --now secagent-tester
   ```
4. **nginx** — `/etc/nginx/sites-available/security-tester`, symlinked into `sites-enabled`
   ```nginx
   server {
       listen 80;
       listen [::]:80;
       server_name security-tester.radixyn.com;
       client_max_body_size 500m;
       location / {
           proxy_pass http://127.0.0.1:8088;
           proxy_http_version 1.1;
           proxy_set_header Host $host;
           proxy_set_header X-Real-IP $remote_addr;
           proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
           proxy_set_header X-Forwarded-Proto $scheme;
           proxy_read_timeout 300s;
       }
   }
   ```
   ```bash
   sudo ln -s /etc/nginx/sites-available/security-tester /etc/nginx/sites-enabled/
   sudo nginx -t && sudo systemctl reload nginx
   ```
5. **HTTPS** (DNS A record must already point at the server)
   ```bash
   sudo certbot --nginx -d security-tester.radixyn.com
   ```
   Firewall: only 22, 80 and 443 need to be open. Port 8088 stays on localhost.

## Redeploy

```bash
cd ~/security-tester/app && ./deploy.sh
```
Fetches `main`, reinstalls dependencies, restarts the service and checks for HTTP 200.

## Logs, restart, status

```bash
journalctl -u secagent-tester -f          # live logs
journalctl -u secagent-tester -n 50       # last 50 lines
sudo systemctl restart secagent-tester
systemctl status secagent-tester
```

## Roll back

`deploy.sh` prints the previous commit when it finishes. To go back:
```bash
cd ~/security-tester/app && ./deploy.sh <previous-commit>
```
Then run `./deploy.sh` (no argument) once the fix is on `main`. Scan data in MongoDB and `data/` is not touched by a rollback.

## Notes

- The app can scan other hosts, so keep it behind HTTPS with a strong admin password. Never expose 8088 directly.
- MongoDB here has no authentication and listens on localhost only. The app uses its own database (`secagent_prod`).
- Docker is optional; it only adds the ZAP/Trivy/Nuclei engines. The built-in checks work without it.
