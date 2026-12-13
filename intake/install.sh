#!/usr/bin/env bash
# One-time (and re-runnable) install of the /services intake on spudnik.
#   sudo bash intake/install.sh            from the repo root, after `npm run build`
#
# What it does, in order, stopping at the first failure:
#   1. checks the build and the key
#   2. deploys dist/ to the web root (same as the SETUP.md rsync)
#   3. creates the cc-intake system user and its inbox
#   4. installs the service code, key, systemd units and the cc-intake CLI
#   5. starts the socket and proves a request is encrypted and stored
#   6. swaps in the new nginx site config, tests it, reloads (restores on failure)
set -euo pipefail

REPO=$(cd "$(dirname "$0")/.." && pwd)
OWNER=${SUDO_USER:-kosmonaut}
WEBROOT=/var/www/compiledcuriosity
SITE=/etc/nginx/sites-available/compiledcuriosity
say()  { printf '\n\033[1;32m==>\033[0m %s\n' "$*"; }
die()  { printf '\n\033[1;31mSTOP:\033[0m %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || die "run with sudo"
say "1/6 preflight"
[ -f "$REPO/dist/services/index.html" ] || die "no build: run npm run build first (as $OWNER)"
[ "$(grep -o CC-REF-PLACEHOLDER "$REPO/dist/services/received/index.html" | wc -l)" = 1 ] || die "confirmation template broken"
! find "$REPO/dist" -name '*.js' | grep -q . || die "dist/ contains JavaScript; refusing"
[ -f "$REPO/public/pgp.asc" ] || die "public/pgp.asc missing"
GH=$(mktemp -d); trap 'rm -rf "$GH"' EXIT
gpg --homedir "$GH" --batch --show-keys "$REPO/public/pgp.asc" 2>/dev/null | grep -q '\[E\]' || die "pgp.asc has no encryption subkey"
for f in "$REPO"/public/backyard-wars/*.mp4; do [ -f "$f" ] || die "backyard-wars videos missing locally; rsync --delete would remove them"; done
command -v nginx >/dev/null || PATH=$PATH:/usr/sbin

say "2/6 deploy the static site"
rsync -a --delete --chown="$OWNER:$OWNER" "$REPO/dist/" "$WEBROOT/"

say "3/6 system user and inbox"
getent group cc-intake >/dev/null || groupadd --system cc-intake
id cc-intake >/dev/null 2>&1 || useradd --system --gid cc-intake --no-create-home \
  --home-dir /nonexistent --shell /usr/sbin/nologin --comment "compiledcuriosity intake" cc-intake
usermod -aG cc-intake "$OWNER"
install -d -o cc-intake -g cc-intake -m 0750 /var/lib/cc-intake
install -d -o cc-intake -g cc-intake -m 0770 /var/lib/cc-intake/inbox

say "4/6 code, key, units, CLI"
install -d -o root -g root -m 0755 /opt/cc-intake /etc/cc-intake
install -o root -g root -m 0644 "$REPO/intake/cc_intake.py" "$REPO/intake/cc_intake_notify.py" "$REPO/intake/README.md" /opt/cc-intake/
install -o root -g root -m 0755 "$REPO/intake/cc_intake_cli.py" /opt/cc-intake/
ln -sf /opt/cc-intake/cc_intake_cli.py /usr/local/bin/cc-intake
install -o root -g root -m 0644 "$REPO/public/pgp.asc" /etc/cc-intake/recipient.asc
for u in cc-intake.socket cc-intake.service cc-intake-purge.service cc-intake-purge.timer cc-intake-notify.path cc-intake-notify.service; do
  install -o root -g root -m 0644 "$REPO/intake/systemd/$u" /etc/systemd/system/
done
systemctl daemon-reload
systemctl enable --now cc-intake.socket cc-intake-purge.timer
systemctl enable cc-intake-notify.path
[ -f /etc/cc-intake/notify.env ] && systemctl restart cc-intake-notify.path
systemctl restart cc-intake.service 2>/dev/null || true

say "5/6 prove it works: one request in, ciphertext out"
BODY='name=Install+Check&role=self-test&org=install.sh&email=selftest%40compiledcuriosity.net&url=https%3A%2F%2Fwww.compiledcuriosity.net&relationship=owner&assets=webapp&targets=https%3A%2F%2Fwww.compiledcuriosity.net&approach=black&environment=lab&hosting=own-hardware&size=small&docs=na&max_rate=1&real_data=no&credit=named&ack_authority=yes&ack_verify=yes&ack_hosting=yes&ack_secrets=yes&ack_credit=yes&ack_free=yes&hp_check='
out=$(curl -s -o /dev/null -w '%{http_code} %{redirect_url}' --max-time 30 --unix-socket /run/cc-intake.sock \
  -H 'Origin: https://www.compiledcuriosity.net' -H 'Sec-Fetch-Site: same-origin' -H 'X-Client-IP: install-check' \
  --data "$BODY" http://localhost/services/request) || true
ref=$(sed -n 's/.*ref=\(CC-[A-Z0-9-]*\).*/\1/p' <<<"$out")
if [ -z "$ref" ]; then
  journalctl -u cc-intake.service -n 40 --no-pager || true
  die "intake did not accept the test request ($out). nginx was NOT changed; the live site is as before plus the new static pages."
fi
f=$(ls /var/lib/cc-intake/inbox | grep -F "$ref")
head -c 27 "/var/lib/cc-intake/inbox/$f" | grep -q -- '-----BEGIN PGP MESSAGE-----' || die "stored file is not ciphertext"
grep -q 'Install Check' "/var/lib/cc-intake/inbox/$f" && die "plaintext found on disk"
page=$(curl -s --max-time 10 --unix-socket /run/cc-intake.sock "http://localhost/services/received?ref=$ref")
grep -q "$ref" <<<"$page" || die "confirmation page did not render"
rm -f "/var/lib/cc-intake/inbox/$f"
echo "   test request $ref was encrypted, stored, rendered, then deleted"

say "6/6 nginx"
bak="$SITE.bak-$(date +%Y%m%d-%H%M%S)"
cp -a "$(readlink -f "$SITE")" "$bak"
install -o root -g root -m 0644 "$REPO/intake/nginx/compiledcuriosity.conf" "$SITE"
cp "$REPO/intake/nginx/compiledcuriosity.conf" "/home/$OWNER/compiledcuriosity-fullscreen.nginx" 2>/dev/null && chown "$OWNER:$OWNER" "/home/$OWNER/compiledcuriosity-fullscreen.nginx" || true
if nginx -t 2>&1; then
  systemctl reload nginx
else
  cp -a "$bak" "$SITE"; nginx -t && systemctl reload nginx
  die "new nginx config failed its test; restored $bak"
fi
sleep 1
code=$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: www.compiledcuriosity.net' http://127.0.0.1:8080/services/)
[ "$code" = 200 ] || { cp -a "$bak" "$SITE"; systemctl reload nginx; die "/services/ returned $code after reload; restored $bak"; }

cat <<EOF

Done. Backup of the old nginx site: $bak

  systemctl status cc-intake.socket cc-intake.service   service state
  journalctl -u cc-intake -f                            intake log (metadata only)
  cc-intake list | cc-intake show CC-XXXX-XXXX-XXXX     read requests (log out and in once,
                                                        or prefix with: sg cc-intake -c '...')
EOF
