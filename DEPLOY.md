# Deploying Sentry

Sentry needs a VM (not an LXC container) because it runs Docker and the
Greenbone stack. Nothing here changes your firewall. Firewall changes are
listed at the end so you can make them on purpose.

## 1. Make the VM

Size: 4 vCPU, 8 GB RAM, 60 GB disk, Debian 12, on the network you want to
scan. Give it a fixed IP. Example on Proxmox with VMID 140 and
`192.168.1.40` (replace the IPs, gateway and user with your own):

```bash
cd /var/lib/vz/template/iso
wget https://cloud.debian.org/images/cloud/bookworm/latest/debian-12-genericcloud-amd64.qcow2
qm create 140 --name sentry --memory 8192 --cores 4 --cpu host \
  --net0 virtio,bridge=vmbr0 --scsihw virtio-scsi-single --ostype l26 --agent 1
qm importdisk 140 debian-12-genericcloud-amd64.qcow2 local-lvm
qm set 140 --scsi0 local-lvm:vm-140-disk-0,discard=on --boot order=scsi0 \
  --ide2 local-lvm:cloudinit --serial0 socket --vga serial0 \
  --ipconfig0 ip=192.168.1.40/24,gw=192.168.1.1 --nameserver 192.168.1.1 \
  --ciuser <you> --sshkeys ~/.ssh/authorized_keys
qm resize 140 scsi0 60G
qm start 140
```

## 2. Install

```bash
scp -r sentry <you>@192.168.1.40:~
ssh <you>@192.168.1.40 'sudo ~/sentry/install.sh'
```

`install.sh` installs Docker from Docker's repo, starts Greenbone Community
Edition from Greenbone's official compose file (the first feed sync can take
30+ minutes), writes random passwords to `.env`, and builds Sentry. It does
not start a scan.

Then open `http://192.168.1.40:8088` and check Settings (networks and
never-scan list).

## 3. SSO with Authentik (optional, local login stays as backup)

In Authentik (Admin > Applications > Create with provider):
1. Provider type: OAuth2/OpenID Provider. Client type: Confidential.
2. Redirect URI (strict): `https://sentry.example.com/auth/callback`
   (or `http://192.168.1.40:8088/auth/callback` without a reverse proxy).
3. Scopes: openid, email, profile (Authentik's defaults include `groups` in profile).
4. Application slug: `sentry`. Bind a group such as `sentry-admins`.

Then in `.env` on the VM:
```
OIDC_ISSUER=https://<your-authentik-host>/application/o/sentry/
OIDC_CLIENT_ID=<from Authentik>
OIDC_CLIENT_SECRET=<from Authentik>
OIDC_ALLOWED_GROUPS=sentry-admins
COOKIE_SECURE=1          # only when served over HTTPS
```
and `docker compose up -d`. The login page then shows "Sign in with Authentik"
above the local login. Set `LOCAL_LOGIN=0` later if you want SSO only.

Keep Sentry internal. Don't publish it to the internet.

## 4. Monitoring (optional)

- Health check for Uptime Kuma or similar: `http://<vm-ip>:8088/healthz`.

## 5. Firewall changes to make yourself

- If other VLANs or a DMZ are blocked from the LAN, add pass rules from the
  scanner IP to them. Back up your firewall config first.
- If you run CrowdSec, fail2ban or an IDS such as Suricata, allowlist the
  scanner IP so scans don't get it banned or flood your alerts.
