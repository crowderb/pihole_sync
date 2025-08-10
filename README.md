## pihole-sync

Synchronize Pi-hole local DNS host records from a single master to one or more replicas using the latest Pi-hole API. Runs as a daemon on a schedule, reuses API sessions, and logs each change as a single line.

### What it does
- Authenticates to each Pi-hole via `POST /api/auth` and reuses the `X-FTL-SID` (and CSRF if provided) between runs.
- Reads master records from `GET /api/config/dns/hosts`.
- For each replica, computes adds/updates/deletes to mirror the master and applies them via `PUT`/`DELETE` to `/api/config/dns/hosts`.
- On SIGINT/SIGTERM, revokes active sessions with `DELETE /api/auth` using the current `X-FTL-SID`.

### Configuration
Provide a JSON config file. See `config.json.example` for a full example. Key fields:
- `master`: connection settings for the master Pi-hole.
- `replicas`: array of one or more replica servers to sync.
- `refresh_interval`: interval like `30s`, `1m`.
- `log_level`: `debug` | `info` | `warn` | `error`.
- `log_file`: path to append logs (ensure writable by the service user).
- `dry_run`: when true, only logs what would change.

Each server uses:
- `hostname`: dns name or ip of the Pi-hole.
- `password`: web password used by the API auth endpoint.
- `auth_scheme`: `https` recommended.
- `hosts_scheme`: `http` or `https` depending on your deployment.
- `insecure_skip_verify`: set `true` for self-signed certs (use with care).
- `request_timeout_seconds`: per-request timeout.

Minimal example:
```json
{
  "master": {
    "hostname": "pihole-master.local",
    "password": "CHANGE_ME"
  },
  "replicas": [
    { "hostname": "pihole-replica-1.local", "password": "CHANGE_ME" }
  ],
  "refresh_interval": "30s",
  "log_level": "info",
  "log_file": "/var/log/pihole-sync.log",
  "dry_run": false
}
```

### Build and install
- Requirements: Go 1.21+
- Build:
```bash
go build -o pihole_sync
```
- Install (suggested):
```bash
sudo install -m 0755 pihole_sync /usr/local/bin/pihole_sync
sudo mkdir -p /etc/pihole-sync
sudo cp config.json.example /etc/pihole-sync/config.json
sudo chown root:root /etc/pihole-sync/config.json
sudo chmod 600 /etc/pihole-sync/config.json
```

### Run
- Foreground:
```bash
./pihole_sync -config /path/to/config.json
```
- One-shot (no daemon):
```bash
./pihole_sync -config /path/to/config.json -runonce
```
- Help:
```bash
./pihole_sync -h
```
- As a service (systemd): create `/etc/systemd/system/pihole-sync.service`:
```ini
[Unit]
Description=Pi-hole hosts sync
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/pihole_sync -config /etc/pihole-sync/config.json
WorkingDirectory=/etc/pihole-sync
Restart=always
RestartSec=5
User=pihole
Group=pihole
NoNewPrivileges=true
ProtectSystem=full
ProtectHome=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
```
Then enable and start:
```bash
sudo systemctl daemon-reload
sudo systemctl enable --now pihole-sync
```

### Logging
- General logs and one-line change logs go to the configured `log_file`.
- Change log line format:
```
TIMESTAMP target=<replica-hostname> action=<ADD|UPDATE|DELETE> key=<domain|ip> domain=<domain> ip=<ip> enabled=<true|false> comment="..."
```
- Set `log_level` to `debug` for detailed traces.

### Session reuse and cleanup
- The program reuses SIDs to avoid exhausting the limited session quota.
- On 401/403 from the API, it transparently re-authenticates and retries once.
- On SIGINT/SIGTERM, it sends `DELETE /api/auth` with `X-FTL-SID` to master and each replica to revoke sessions before exit.

### Security notes
- Config contains credentials. Restrict permissions (e.g., `chmod 600`).
- Prefer `https` for both `auth_scheme` and `hosts_scheme`.
- If using self-signed certs, set `insecure_skip_verify: true` only if you trust the network and hosts.

### Troubleshooting
- 401/403: password mismatch or session expired. Check logs; the service will retry once with a fresh login.
- TLS errors: set `hosts_scheme`/`auth_scheme` to `https` and configure certificates, or temporarily set `insecure_skip_verify: true`.
- Timeouts: increase `request_timeout_seconds` or `refresh_interval`.
- No changes applied: verify master actually has records and replicas are reachable.
