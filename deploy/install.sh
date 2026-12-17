#!/usr/bin/env bash
# Installs or updates Verum on a Linux server next to whatever already runs there.
# Run as root from the unpacked bundle:  bash deploy/install.sh
# Uses: /opt/verum (code), /etc/verum/verum.env (settings), port 5950, systemd unit "verum",
# nginx site "verumseal.xyz". It does not touch other nginx sites, services or ports.
set -euo pipefail
DOMAIN=verumseal.xyz
SRC="$(cd "$(dirname "$0")/.." && pwd)"

need() { command -v "$1" >/dev/null || { echo "missing: $1 ($2)"; exit 1; }; }
need nginx "apt install nginx"
need curl "apt install curl"
# Verum gets its own Node 24 in /opt/verum-node, so the system Node (and apps using it) stay as they are
NODE_DIR=/opt/verum-node
if ! "$NODE_DIR/bin/node" -e 'const [a,b]=process.versions.node.split(".").map(Number);process.exit(a>23||(a==23&&b>=6)?0:1)' 2>/dev/null; then
  case "$(uname -m)" in x86_64) ARCH=x64;; aarch64) ARCH=arm64;; *) echo "unsupported cpu $(uname -m)"; exit 1;; esac
  VER=$(curl -fsSL https://nodejs.org/dist/index.json | grep -o '"version":"v24[^"]*"' | head -1 | cut -d'"' -f4)
  echo "installing Node $VER into $NODE_DIR"
  rm -rf "$NODE_DIR" && mkdir -p "$NODE_DIR"
  curl -fsSL "https://nodejs.org/dist/$VER/node-$VER-linux-$ARCH.tar.xz" | tar -xJ -C "$NODE_DIR" --strip-components=1
fi
export PATH="$NODE_DIR/bin:$PATH"
echo "node for Verum: $(node -v)"
if ss -ltn | grep -q ':5950 ' && ! systemctl is-active --quiet verum; then echo "port 5950 is used by something else"; exit 1; fi

id verum >/dev/null 2>&1 || useradd --system --home /opt/verum --shell /usr/sbin/nologin verum
mkdir -p /opt/verum /etc/verum
# code: replace everything except data/ (keys, receipts, seals live there and must survive updates)
rsync -a --delete --exclude data/ --exclude node_modules/ "$SRC"/ /opt/verum/ 2>/dev/null || { cp -a "$SRC"/. /opt/verum/; }
[ -f /etc/verum/verum.env ] || cp /opt/verum/deploy/verum.env.example /etc/verum/verum.env
cd /opt/verum && npm ci --omit=dev --no-audit --no-fund
mkdir -p /opt/verum/data && chown -R verum:verum /opt/verum && chmod 700 /opt/verum/data

cp /opt/verum/deploy/verum.service /etc/systemd/system/verum.service
systemctl daemon-reload && systemctl enable --now verum && systemctl restart verum

mkdir -p /etc/nginx/snippets && cp /opt/verum/deploy/nginx-verum-headers.conf /etc/nginx/snippets/verum-headers.conf
# a site that is already set up (with its HTTPS block) is kept; only a first install writes the site file
if grep -lqs "server_name $DOMAIN" /etc/nginx/conf.d/*.conf /etc/nginx/sites-enabled/* 2>/dev/null; then
  echo "nginx site for $DOMAIN already exists: kept as is"
else
  cp /opt/verum/deploy/nginx-$DOMAIN.conf /etc/nginx/sites-available/$DOMAIN
  ln -sf /etc/nginx/sites-available/$DOMAIN /etc/nginx/sites-enabled/$DOMAIN
fi
nginx -t && systemctl reload nginx

# daily backup of the database, keys and settings at 03:30, kept 14 days in /var/backups/verum
install -m 700 /opt/verum/deploy/verum-backup.sh /usr/local/bin/verum-backup
printf '[Unit]\nDescription=Verum backup\n[Service]\nType=oneshot\nExecStart=/usr/local/bin/verum-backup\n' > /etc/systemd/system/verum-backup.service
printf '[Unit]\nDescription=Daily Verum backup\n[Timer]\nOnCalendar=*-*-* 03:30:00\nPersistent=true\n[Install]\nWantedBy=timers.target\n' > /etc/systemd/system/verum-backup.timer
systemctl daemon-reload && systemctl enable --now verum-backup.timer

sleep 2
curl -fsS -H "Host: $DOMAIN" http://127.0.0.1/api/public/seals >/dev/null && echo "engine OK behind nginx"
echo "setup code for the first passkey: $(cat /opt/verum/data/setup.code 2>/dev/null || echo 'see: journalctl -u verum')"
if command -v certbot >/dev/null; then
  certbot --nginx -n --agree-tos --register-unsafely-without-email --redirect -d $DOMAIN -d www.$DOMAIN \
    || echo "certbot failed: check that $DOMAIN points to this server, then rerun the line above"
else
  echo "no certbot: apt install certbot python3-certbot-nginx, then: certbot --nginx -d $DOMAIN -d www.$DOMAIN"
fi
echo "done: https://$DOMAIN"
