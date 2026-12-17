#!/bin/bash
set -euo pipefail
umask 077
DST=/var/backups/verum; mkdir -p "$DST"; chmod 700 "$DST"
TS=$(date +%Y%m%d-%H%M%S); TMP=$(mktemp -d)
/opt/verum-node/bin/node -e "const {DatabaseSync}=require(\"node:sqlite\");const d=new DatabaseSync(\"/opt/verum/data/verum.db\",{readOnly:true});d.exec(\"VACUUM INTO \x27$TMP/verum.db\x27\");d.close()"
cp /opt/verum/data/*.key /opt/verum/data/*.token /opt/verum/data/*.secret /opt/verum/data/setup.code /opt/verum/data/*.json "$TMP"/ 2>/dev/null || true
cp /etc/verum/verum.env "$TMP"/
tar -czf "$DST/verum-$TS.tgz" -C "$TMP" .
rm -rf "$TMP"
find "$DST" -name "verum-*.tgz" -mtime +14 -delete
echo "backup $DST/verum-$TS.tgz"
