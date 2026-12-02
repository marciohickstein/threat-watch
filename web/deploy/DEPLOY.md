# Deploy ThreatWatch (CI/CD → DigitalOcean)

GitHub Actions runs the pipeline (`.github/workflows/web.yml`): test → build → SAST (Semgrep) →
DAST (ZAP) → **deploy on push to `main`**. Deploy SSHes to the droplet and runs `docker compose up -d --build`.
The agent's C++ pipeline is separate (`.github/workflows/agent.yml`).

The app is one container (API + dashboard + socket.io over HTTP on 127.0.0.1:3200); nginx terminates
TLS and proxies to it, like the other sites on the box.

**Security:** only `/api/v1/*` (agent ingestion) is authenticated (bearer credential). The dashboard,
`/api/*` and `/socket.io` have **no login yet** — the nginx basic-auth below is the only thing guarding
every client's alerts. The app port is published on `127.0.0.1` only; never expose it directly.

---

## 1. One-time: make it a repo and push to GitHub

This isn't a git repo yet. **Set the server up (steps 2–3) before the first push to `main` — a push deploys.**

```bash
cd /home/marcio/Documents/Desenvolvimento/c++/threat-watch
git init -b main
# confirm secrets aren't tracked (certs/, .dev/, .env are gitignored under web/; add agent build dir):
echo "agent/build/" >> .gitignore
git status            # verify web/certs/key.pem and web/.dev/agent-credential.json are NOT listed
git add . && git commit -m "ThreatWatch web + agent"
git remote add origin https://github.com/marciohickstein/threat-watch.git
# do NOT push yet — finish steps 2–3 first.
```

## 2. One-time: server prep (on the droplet)

```bash
# As the `app` user that owns the other sites under /home/app:
sudo -iu app
git clone https://github.com/marciohickstein/threat-watch.git /home/app/threat-watch   # APP_PATH
cd /home/app/threat-watch/web
cp deploy/server.env.example .env        # set COMPOSE_FILE + a strong POSTGRES_PASSWORD
chmod 600 .env
```
- `SERVER_USER` is `app`; it must be in the `docker` group (`sudo usermod -aG docker app`, then re-login as app).
- Pick a free app port if 3200 is taken (`sudo ss -ltnp`): changing `web/.env` is not enough —
  it's baked in the image `ENV` and the compose publish; adjust `docker-compose.yml` + the nginx `proxy_pass`.

Swap (required on a 1 GB droplet): the app keeps the GeoIP database (geoip-lite, IP map) in RAM, about +115 MB,
and the in-image `npm ci` / vite build peak on top of that. Without swap the OOM killer picks a process.
```bash
sudo fallocate -l 2G /swapfile && sudo chmod 600 /swapfile && sudo mkswap /swapfile && sudo swapon /swapfile
echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab
echo 'vm.swappiness=10' | sudo tee /etc/sysctl.d/99-swap.conf && sudo sysctl --system   # swap only under pressure
free -h   # Swap: 2.0Gi
```

nginx (same pattern as your other subdomains):
```bash
# DNS: A record threatwatch.hickstein.com.br -> droplet IP
sudo cp deploy/nginx-threatwatch.conf /etc/nginx/sites-available/threatwatch.hickstein.com.br
sudo ln -s /etc/nginx/sites-available/threatwatch.hickstein.com.br /etc/nginx/sites-enabled/
sudo htpasswd -c /etc/nginx/threatwatch.htpasswd admin     # dashboard login
sudo nginx -t && sudo systemctl reload nginx
sudo certbot --nginx -d threatwatch.hickstein.com.br       # adds 443 + cert + :80 redirect to this block only
```
Don't enable `ufw` here — it would block port 80 and break the other sites' certbot renewals.

First bring-up (so the site works before CI ever runs):
```bash
cd /home/app/threat-watch/web && docker compose up -d --build   # .env auto-adds the prod overlay
curl -fsS http://127.0.0.1:3200/health
```

## 3. One-time: GitHub secrets

**Settings → Secrets and variables → Actions → Repository secrets.** The `deploy` job in `web.yml`
reads these five (all `${{ secrets.* }}`). They may already exist on this repo, carried over from another
app — reused as-is, **except `APP_PATH`, which you must verify points at this app.**

| Secret | Value for this app | Notes |
|---|---|---|
| `SERVER_HOST` | droplet IP or hostname | same droplet → keep as-is |
| `SERVER_PORT` | SSH port (e.g. `22`) | same droplet → keep as-is |
| `SERVER_USER` | `app` | the user that owns `/home/app`; must be in the `docker` group |
| `SERVER_SSH_KEY` | **private** SSH key (PEM) whose public half is in `app`'s `~/.ssh/authorized_keys` | same droplet → keep as-is |
| `APP_PATH` | `/home/app/threat-watch` | **check this one** — if it still holds another app's path, update it, or the deploy runs `docker compose` in the wrong directory |

To change one: click the secret → **Update** → paste the new value → **Update secret** (values are write-only;
you can't read an existing one back, so if unsure of `APP_PATH`, just re-enter `/home/app/threat-watch`).
`SERVER_SSH_KEY` must be the full private key including the `-----BEGIN/END-----` lines. These are repository
secrets, so they're **not** exposed to workflows triggered by pull requests from forks.

## 4. Deploy

```bash
git push origin main      # pipeline runs; on green, deploy SSHes in and `docker compose up -d --build`
```
The deploy checks out the exact commit that passed (`git checkout --detach <sha>`), so a newer push can't
overtake an in-flight deploy. Open `https://threatwatch.hickstein.com.br` → basic-auth → dashboard.

## 5. Connect an agent (per monitored machine)

Mint a one-time token on the droplet (run inside the app container so it has the DB + deps):
```bash
cd /home/app/threat-watch/web
docker compose exec app npm run enroll -- acme web-01 <label>   # <label> is informational, not enforced
```
On the monitored machine (build the C++ agent there: needs libcurl, sqlite3, libsystemd dev headers):
```bash
sudo install -m755 ssh-monitor-agent /usr/local/bin/
sudo mkdir -p /etc/ssh-monitor /var/lib/ssh-monitor
sudo cp agent.json.example /etc/ssh-monitor/agent.json    # apiUrl = https://threatwatch.hickstein.com.br, no caFile
sudo ssh-monitor-agent register --config /etc/ssh-monitor/agent.json   # paste the token
sudo cp ssh-monitor-agent.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now ssh-monitor-agent   # runs as root to read journald
```
Revoke: `docker compose exec app npm run revoke -- acme web-01`.
