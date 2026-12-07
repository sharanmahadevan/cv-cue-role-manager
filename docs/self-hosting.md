# Installing the role manager on your own server

This guide installs the CV-CUE role manager on a Linux VM inside your network, with no public
hosting. People open it at an internal HTTPS address, such as `https://rolemgr.corp.example.com`.

There are two ways to run it. Pick one:

- **Option A: Docker** (recommended). Everything the app needs is in the container.
- **Option B: Python and systemd**, for VMs where Docker isn't allowed.

Both use the files in the [`deploy/`](../deploy) folder.

## 1. What you need

**A Linux VM**, for example Ubuntu 22.04/24.04 or RHEL 9, with 1 vCPU, 1 GB RAM and 1 GB of disk.
The app stores its rule sets and history in one SQLite file, so run **one copy** of it.

**An internal DNS name and a TLS certificate for it**, from your internal CA.
Google sign-in only accepts an `https://` address, and the name must end in a real top-level
domain: `rolemgr.corp.example.com` works, `rolemgr.local`, `rolemgr.internal` and raw IP addresses
don't. The name doesn't have to resolve outside your network.

**Network access:**

| From | To | Why |
|---|---|---|
| The VM | Your CV-CUE API server, port 443 (`<server>.srv.wifi.arista.com`, or your on-prem CV-CUE) | Reads and updates role profiles |
| The VM | `oauth2.googleapis.com` and `openidconnect.googleapis.com`, port 443 | Completes Google sign-in |
| Users' browsers | The VM, port 443 | Opens the app |
| Users' browsers | `accounts.google.com` | Google sign-in page |

If the VM reaches the internet through a proxy, set `HTTPS_PROXY` in the settings file (step 3).

**A CV-CUE API key**, from **Launchpad → Admin → Keys**, with rights to read and edit role profiles.
Also note your API base URL: in CV-CUE, **System → Advanced Settings → Base URLs for APIs**.

**A Google OAuth client** for sign-in (step 2). Only the email addresses or domains you list can
sign in.

## 2. Create the Google sign-in client

In the [Google Cloud console](https://console.cloud.google.com/apis/credentials):

1. Pick or create a project. If your company uses Google Workspace, set the OAuth consent screen's
   user type to **Internal**, so only your company's accounts can sign in.
2. **Create credentials → OAuth client ID → Web application.**
3. Under **Authorized redirect URIs**, add `https://<your-name>/auth/google/callback`, for example
   `https://rolemgr.corp.example.com/auth/google/callback`.
4. Copy the **client ID** and **client secret**.

The app only asks Google for the person's email address and name.

## 3. Get the code and fill in the settings

```bash
sudo git clone https://github.com/sharanmahadevan/cv-cue-role-manager.git /opt/cv-cue-role-manager
```

No `git` on the VM? Download and unpack the source instead:

```bash
sudo mkdir -p /opt/cv-cue-role-manager
curl -L https://github.com/sharanmahadevan/cv-cue-role-manager/archive/refs/heads/main.tar.gz | sudo tar -xz --strip-components=1 -C /opt/cv-cue-role-manager
```

Create a random session secret; you'll paste it into the settings file:

```bash
openssl rand -base64 32
```

Each option below starts by copying [`deploy/role-manager.env.example`](../deploy/role-manager.env.example).
Fill in every value in it:

| Setting | Value |
|---|---|
| `CVCUE_BASE_URL` | API base URL, e.g. `https://awm12345-c4.srv.wifi.arista.com/wifi/api` |
| `CVCUE_KEY_ID`, `CVCUE_KEY_VALUE` | The API key |
| `CVCUE_CID` | Customer ID; only if the key can reach more than one customer |
| `CVCUE_ROOT_LOCATION` | Location whose role profiles are managed; `0` is the whole tree |
| `CVCUE_VERIFY_SSL` | `false` only for an on-prem CV-CUE with a self-signed certificate |
| `PUBLIC_URL` | The address people open, e.g. `https://rolemgr.corp.example.com` |
| `SESSION_SECRET` | The random string from `openssl rand` |
| `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET` | From step 2 |
| `ALLOWED_EMAILS` | Who may sign in: `alice@example.com,bob@example.com` or a whole domain, `@example.com` |

Never set `CVCUE_MOCK` or `DEV_LOGIN` on a real install: they are for demos on a laptop, and
`DEV_LOGIN` lets anyone sign in as anyone.

## 4A. Run it with Docker

Needs Docker Engine with the Compose plugin.

```bash
cd /opt/cv-cue-role-manager/deploy
sudo cp role-manager.env.example role-manager.env
sudo chmod 600 role-manager.env
sudo nano role-manager.env          # fill in the settings from step 3
sudo docker compose up -d --build
```

The app now listens on `127.0.0.1:8080`, reachable only from the VM itself. Its data is in the
Docker volume `deploy_rolemgr_data`. Logs: `sudo docker compose logs -f`.

## 4B. Run it with Python and systemd

Needs Python 3.10 or newer (`python3 --version`). On Ubuntu, also install
`python3-venv` (`sudo apt install python3-venv`). On RHEL 9, whose default Python is 3.9, install a newer one
with `sudo dnf install python3.12` and use `python3.12` in place of `python3` below.

```bash
sudo useradd --system --home-dir /var/lib/cv-cue-role-manager --shell /usr/sbin/nologin rolemgr
sudo python3 -m venv /opt/cv-cue-role-manager/venv
sudo /opt/cv-cue-role-manager/venv/bin/pip install /opt/cv-cue-role-manager
sudo cp /opt/cv-cue-role-manager/deploy/role-manager.env.example /etc/cv-cue-role-manager.env
sudo chmod 600 /etc/cv-cue-role-manager.env
sudo nano /etc/cv-cue-role-manager.env     # fill in the settings from step 3
sudo cp /opt/cv-cue-role-manager/deploy/cv-cue-role-manager.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now cv-cue-role-manager
```

The app now listens on `127.0.0.1:8080`. Its database is
`/var/lib/cv-cue-role-manager/role-manager.db`. Logs: `sudo journalctl -u cv-cue-role-manager -f`.

## 5. Put HTTPS in front

Both options listen only on the VM itself, so you need a reverse proxy with your certificate.
With nginx (install it with `sudo apt install nginx` or `sudo dnf install nginx`), copy
[`deploy/nginx.conf`](../deploy/nginx.conf), set `server_name` and the certificate paths, then
check the config and start nginx:

```bash
sudo cp /opt/cv-cue-role-manager/deploy/nginx.conf /etc/nginx/conf.d/cv-cue-role-manager.conf
sudo nano /etc/nginx/conf.d/cv-cue-role-manager.conf
sudo nginx -t
sudo systemctl enable nginx
sudo systemctl restart nginx
```

On RHEL with SELinux on, let nginx connect to the app: `sudo setsebool -P httpd_can_network_connect 1`.
Open port 443 in the VM's firewall if needed (`sudo firewall-cmd --add-service=https --permanent && sudo firewall-cmd --reload`).

Already have a load balancer or another proxy? Point it at port 8080 on the VM instead (then
publish that port beyond `127.0.0.1`), and have it send `X-Forwarded-Proto: https`.

## 6. Check it works

```bash
curl -s http://127.0.0.1:8080/healthz
```

This should print `{"ok":true}`. Then open `PUBLIC_URL` in a browser, choose **Sign in with
Google** with an allowed account, and check that the **Role profiles** page lists your CV-CUE role
profiles.

| Problem | Likely cause |
|---|---|
| Google says `redirect_uri_mismatch` | The redirect URI in step 2 doesn't exactly match `PUBLIC_URL` + `/auth/google/callback` |
| "That account isn't allowed to use this app" | The address or its domain isn't in `ALLOWED_EMAILS` |
| Sign-in loops back to the sign-in page | `PUBLIC_URL` starts with `https://` but the browser opened `http://`, or the proxy doesn't send `X-Forwarded-Proto` |
| "Google sign-in failed" | The VM can't reach `oauth2.googleapis.com`: check the firewall or `HTTPS_PROXY` |
| "cannot reach CV-CUE" | The VM can't reach `CVCUE_BASE_URL`: check the firewall, proxy, or URL |
| "sign-in to CV-CUE failed" | The API key ID or value is wrong, or the key was revoked |
| 502 Bad Gateway from nginx | The app isn't running (check its logs), or SELinux is blocking nginx (step 5) |

## Updating

Back up the database first (below), then:

**Docker:**

```bash
cd /opt/cv-cue-role-manager && sudo git pull
cd deploy && sudo docker compose up -d --build
```

**systemd:**

```bash
cd /opt/cv-cue-role-manager && sudo git pull
sudo /opt/cv-cue-role-manager/venv/bin/pip install --upgrade /opt/cv-cue-role-manager
sudo systemctl restart cv-cue-role-manager
```

If you downloaded the source with `curl`, download it again over the same folder instead of
`git pull`.

## Backups

The role profiles themselves live in CV-CUE. The app's database holds your rule sets, their
version history and the activity log, so back it up, for example nightly.

**Docker:**

```bash
sudo docker compose -f /opt/cv-cue-role-manager/deploy/docker-compose.yml exec role-manager python -c "import sqlite3; s=sqlite3.connect('/data/role-manager.db'); d=sqlite3.connect('/data/backup.db'); s.backup(d)"
sudo docker compose -f /opt/cv-cue-role-manager/deploy/docker-compose.yml cp role-manager:/data/backup.db ./role-manager-$(date +%F).db
```

**systemd:**

```bash
sudo /opt/cv-cue-role-manager/venv/bin/python -c "import sqlite3; s=sqlite3.connect('/var/lib/cv-cue-role-manager/role-manager.db'); d=sqlite3.connect('/root/role-manager-$(date +%F).db'); s.backup(d)"
```

To restore a backup, stop the app, put the backup in place of the database, and start it again.

**Docker** (the container gives the restored file back to the app's user when it starts):

```bash
cd /opt/cv-cue-role-manager/deploy
sudo docker compose stop
sudo docker compose cp ./role-manager-2026-01-31.db role-manager:/data/role-manager.db
sudo docker compose start
```

**systemd:**

```bash
sudo systemctl stop cv-cue-role-manager
sudo rm -f /var/lib/cv-cue-role-manager/role-manager.db-wal /var/lib/cv-cue-role-manager/role-manager.db-shm
sudo cp /root/role-manager-2026-01-31.db /var/lib/cv-cue-role-manager/role-manager.db
sudo chown rolemgr:rolemgr /var/lib/cv-cue-role-manager/role-manager.db
sudo systemctl start cv-cue-role-manager
```

## Security notes

- Keep the settings file readable only by root (`chmod 600`): it holds the CV-CUE API key, the
  Google client secret and the session secret.
- Anyone in `ALLOWED_EMAILS` can change firewall rules on every role profile under
  `CVCUE_ROOT_LOCATION`, so keep the list short.
- Changing `SESSION_SECRET` signs everyone out.
