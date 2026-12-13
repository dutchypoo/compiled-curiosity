#!/usr/bin/env bash
# End-to-end checks against nginx + cc-intake.
#   BASE=http://127.0.0.1:18080 OWNER_GNUPGHOME=... INBOX=... bash e2e.sh
# BASE defaults to the local test harness. Against the live site use
# BASE=https://www.compiledcuriosity.net LIVE=1 (skips the abuse tests that
# would trip the real rate limits for hours).
set -u
BASE=${BASE:-http://127.0.0.1:18080}
HOSTHDR=${HOSTHDR:-www.compiledcuriosity.net}
ORIGIN=${ORIGIN:-https://www.compiledcuriosity.net}
LIVE=${LIVE:-0}
pass=0; fail=0
ok()  { pass=$((pass+1)); printf '  \033[32mPASS\033[0m %s\n' "$1"; }
bad() { fail=$((fail+1)); printf '  \033[31mFAIL\033[0m %s  (%s)\n' "$1" "$2"; }
ip() { printf '198.51.100.%d' $((RANDOM % 250 + 2)); }

curl_() { curl -s -o /dev/null -w '%{http_code} %{redirect_url}' --max-time 20 -H "Host: $HOSTHDR" "$@"; }
[ "$LIVE" = 1 ] && curl_() { curl -s -o /dev/null -w '%{http_code} %{redirect_url}' --max-time 20 "$@"; }

FIELDS=(
  --data-urlencode "name=Ada Tester"
  --data-urlencode "role=CTO"
  --data-urlencode "org=Example Widgets LLC"
  --data-urlencode "email=ada@example.com"
  --data-urlencode "url=https://example.com"
  --data-urlencode "relationship=owner"
  --data-urlencode "signer="
  --data-urlencode "assets=webapp"
  --data-urlencode "assets=api"
  --data-urlencode $'targets=https://staging.example.com\nhttps://api.example.com/v2'
  --data-urlencode "out_of_scope=/admin/billing"
  --data-urlencode "approach=gray"
  --data-urlencode "environment=staging"
  --data-urlencode "hosting=cloud"
  --data-urlencode "provider=AWS us-east-1"
  --data-urlencode "size=small"
  --data-urlencode "docs=yes"
  --data-urlencode "auth=Password + TOTP"
  --data-urlencode "roles=user, admin"
  --data-urlencode "max_rate=5"
  --data-urlencode "real_data=no"
  --data-urlencode "window=Dec 1-5, 9am-5pm CT"
  --data-urlencode "protections=Cloudflare WAF"
  --data-urlencode "third_parties=Stripe"
  --data-urlencode "fragile="
  --data-urlencode "prior="
  --data-urlencode "goals=Can tenants see each other's invoices?"
  --data-urlencode "credit=named"
  --data-urlencode "referral=e2e test"
  --data-urlencode "ack_authority=yes" --data-urlencode "ack_verify=yes" --data-urlencode "ack_hosting=yes"
  --data-urlencode "ack_secrets=yes" --data-urlencode "ack_credit=yes" --data-urlencode "ack_free=yes"
  --data-urlencode "hp_check="
)
# Locally, a fake CF-Connecting-IP gives each test its own rate-limit bucket. Live, Cloudflare
# refuses any request that sets that header itself (403), so it is only sent to the local harness.
post() {
  local cip=(-H "CF-Connecting-IP: ${CIP:-$(ip)}"); [ "$LIVE" = 1 ] && cip=()
  curl_ -X POST -H "${ORIG_HDR:-Origin: $ORIGIN}" -H "${SFS_HDR:-Sec-Fetch-Site: same-origin}" "${cip[@]}" "$@" "$BASE/services/request"
}

echo "== static pages"
for p in / /services /services/authorization /services/not-sent /pgp.asc /.well-known/security.txt /about; do
  r=$(curl_ -L "$BASE$p"); [ "${r%% *}" = 200 ] && ok "GET $p 200" || bad "GET $p" "$r"
done
hdrs=$(curl -s -D - -o /dev/null -H "Host: $HOSTHDR" "$BASE/services/")
[ "$LIVE" = 1 ] && hdrs=$(curl -s -D - -o /dev/null "$BASE/services/")
grep -qi "script-src 'none'" <<<"$hdrs" && ok "CSP with script-src 'none' on /services" || bad "CSP" "missing"
page=$(curl -s -H "Host: $HOSTHDR" "$BASE/services/"); [ "$LIVE" = 1 ] && page=$(curl -s "$BASE/services/")
grep -q '<script' <<<"$page" && bad "no <script> on /services" "found one" || ok "no <script> on /services"
grep -q 'action="/services/request"' <<<"$page" && ok "form posts to /services/request" || bad "form action" "missing"

echo "== a valid request"
CIP=$(ip); r=$(post "${FIELDS[@]}")
ref=$(sed -n 's/.*ref=\(CC-[A-Z0-9-]*\).*/\1/p' <<<"$r")
[ "${r%% *}" = 303 ] && [ -n "$ref" ] && ok "valid POST -> 303 received ($ref)" || bad "valid POST" "$r"
if [ -n "$ref" ]; then
  body=$(curl -s --max-time 10 -H "Host: $HOSTHDR" "$BASE/services/received?ref=$ref"); [ "$LIVE" = 1 ] && body=$(curl -s "$BASE/services/received?ref=$ref")
  grep -q "$ref" <<<"$body" && ! grep -q CC-REF-PLACEHOLDER <<<"$body" && ok "confirmation page shows $ref" || bad "confirmation page" "ref not rendered"
  rh=$(curl -s -D - -o /dev/null -H "Host: $HOSTHDR" "$BASE/services/received?ref=$ref"); [ "$LIVE" = 1 ] && rh=$(curl -s -D - -o /dev/null "$BASE/services/received?ref=$ref")
  grep -qi "content-security-policy" <<<"$rh" && grep -qi "x-robots-tag: noindex" <<<"$rh" && grep -qi "cache-control: no-store" <<<"$rh" \
    && ok "confirmation page has CSP, noindex, no-store" || bad "confirmation headers" "$(tr -d '\r' <<<"$rh" | tr '\n' '|')"
fi
if [ "$LIVE" != 1 ] && [ -n "${INBOX:-}" ] && [ -n "$ref" ]; then
  f=$(ls "$INBOX" | grep -F "$ref" | head -1)
  [ -n "$f" ] && ok "ciphertext file written: $f" || bad "inbox file" "not found"
  head -c 27 "$INBOX/$f" | grep -q -- '-----BEGIN PGP MESSAGE-----' && ok "file is OpenPGP ciphertext" || bad "file format" "not armored PGP"
  grep -q 'Ada Tester' "$INBOX/$f" && bad "no plaintext on disk" "plaintext found" || ok "no plaintext on disk"
  [ "$(stat -c %a "$INBOX/$f")" = 640 ] && ok "file mode 0640" || bad "file mode" "$(stat -c %a "$INBOX/$f")"
  if [ -n "${OWNER_GNUPGHOME:-}" ]; then
    dec=$(GNUPGHOME=$OWNER_GNUPGHOME gpg --batch --quiet --decrypt "$INBOX/$f" 2>/dev/null)
    grep -q '"name": "Ada Tester"' <<<"$dec" && grep -q "\"ref\": \"$ref\"" <<<"$dec" && ok "owner key decrypts it; contents intact" || bad "decrypt" "failed"
    grep -q '"client_ip": "198.51.100' <<<"$dec" && ok "client IP taken from CF-Connecting-IP" || bad "client ip" "$(grep client_ip <<<"$dec")"
  fi
fi

echo "== the confirmation page can't be abused"
for q in "ref=<script>alert(1)</script>" "ref=CC-AAAA-AAAA-AAA" "ref=cc-aaaa-aaaa-aaaa" "" "ref=CC-REF-PLACEHOLDER"; do
  r=$(curl_ "$BASE/services/received?$q"); [ "${r%% *}" = 303 ] && ok "bad ref '${q:0:24}' -> 303" || bad "bad ref $q" "$r"
done
r=$(curl_ "$BASE/services/received/"); [ "${r%% *}" = 303 ] && ok "template dir not served directly" || bad "template dir" "$r"
r=$(curl_ "$BASE/services/received/index.html"); [ "${r%% *}" = 303 ] && ok "template file not served directly" || bad "template file" "$r"
r=$(curl_ -X POST -H "Origin: $ORIGIN" "$BASE/services/received?ref=CC-2222-2222-2222"); [ "${r%% *}" = 303 ] && ok "POST to confirmation refused" || bad "POST received" "$r"

[ "$LIVE" = 1 ] && { echo; echo "live mode: abuse tests skipped"; echo "passed $pass, failed $fail"; exit $((fail>0)); }

echo "== rejected requests land on not-sent, nothing stored"
before=$(ls "${INBOX:-/nonexistent}" 2>/dev/null | wc -l)
expect_fail() { local name=$1; shift; local r; CIP=$(ip) r=$(post "$@"); [[ "$r" == "303 "*not-sent* ]] && ok "$name" || bad "$name" "$r"; }
ORIG_HDR="Origin: https://evil.example" expect_fail "wrong Origin" "${FIELDS[@]}"
ORIG_HDR="Origin: https://www.compiledcuriosity.net.evil.example" expect_fail "look-alike Origin" "${FIELDS[@]}"
ORIG_HDR="X-Nothing: 1" expect_fail "missing Origin" "${FIELDS[@]}"
SFS_HDR="Sec-Fetch-Site: cross-site" expect_fail "cross-site Sec-Fetch-Site" "${FIELDS[@]}"
expect_fail "honeypot filled"         "${FIELDS[@]}" --data-urlencode "hp_check=http://spam.example"
expect_fail "unknown field"           "${FIELDS[@]}" --data-urlencode "is_admin=1"
expect_fail "repeated field"          "${FIELDS[@]}" --data-urlencode "name=Second"
expect_fail "bad choice value"        "${FIELDS[@]/approach=gray/approach=ddos}"
expect_fail "ack missing"             "${FIELDS[@]/ack_free=yes/ack_free=no}"
expect_fail "malformed email"         "${FIELDS[@]/email=ada@example.com/email=ada@localhost}"
expect_fail "name too long"           "${FIELDS[@]/name=Ada Tester/name=$(printf 'A%.0s' {1..121})}"
expect_fail "too many target lines"   "${FIELDS[@]/targets=*/targets=$(printf 'h%d.example.com\n' {1..51})}"
expect_fail "JSON body"               -H "Content-Type: application/json" --data '{"name":"x"}'
expect_fail "multipart body"          -F "name=x"
expect_fail "invalid UTF-8"           --data-binary $'name=\xff\xfe'
r=$(CIP=$(ip) post "${FIELDS[@]}" --data-urlencode "goals=$(head -c 70000 /dev/zero | tr '\0' 'a')")
[[ "$r" == "303 "*not-sent* ]] && ok "oversize body (70 KB) refused by nginx" || bad "oversize body" "$r"
r=$(curl_ -X PUT -H "Origin: $ORIGIN" -H "CF-Connecting-IP: $(ip)" --data 'x=1' "$BASE/services/request"); [[ "$r" == "303 "*not-sent* ]] && ok "PUT refused" || bad "PUT" "$r"
r=$(curl_ "$BASE/services/request"); [[ "${r%% *}" == 303 ]] && ok "GET /services/request -> back to form" || bad "GET request" "$r"
after=$(ls "${INBOX:-/nonexistent}" 2>/dev/null | wc -l)
[ "$before" = "$after" ] && ok "no file stored for any rejected request" || bad "rejected stored" "$before -> $after"

echo "== control characters and Trojan Source are stripped before encryption"
CIP=$(ip); r=$(post "${FIELDS[@]/goals=*/goals=$'esc\x1b[31mred\x1b[0m bidi\xe2\x80\xaeevil\xe2\x80\xac nul-free'}")
ref2=$(sed -n 's/.*ref=\(CC-[A-Z0-9-]*\).*/\1/p' <<<"$r")
if [ -n "$ref2" ] && [ -n "${OWNER_GNUPGHOME:-}" ]; then
  dec=$(GNUPGHOME=$OWNER_GNUPGHOME gpg --batch --quiet --decrypt "$INBOX/$(ls "$INBOX" | grep -F "$ref2")" 2>/dev/null)
  python3 -I -c 'import sys,json; g=json.load(sys.stdin)["request"]["goals"]; bad=[c for c in g if ord(c)<32 or 0x202a<=ord(c)<=0x202e]; sys.exit(1 if bad else 0)' <<<"$dec" \
    && ok "escape and bidi characters removed ($ref2)" || bad "sanitize" "control chars survived"
else bad "sanitize submission" "$r"; fi

echo "== rate limits"
CIP=198.51.100.250
codes=""; for i in 1 2 3 4 5; do r=$(post "${FIELDS[@]}"); codes+="${r%% *}:$([[ $r == *received* ]] && echo ok || echo no) "; done
[[ "$codes" == *"no"* ]] && ok "same client blocked after its allowance ($codes)" || bad "per-client limit" "$codes"
# IPv6: rotating addresses inside one /64 must not buy a fresh allowance.
codes=""; n_ok=0
for i in 1 2 3 4 5 6; do CIP="2001:db8:77:1::$i"; r=$(post "${FIELDS[@]}"); [[ $r == *received* ]] && n_ok=$((n_ok+1)); codes+="${r%% *} "; done
[ "$n_ok" -le 3 ] && ok "IPv6 rotation inside a /64 still limited ($n_ok of 6 accepted)" || bad "IPv6 /64 limit" "$n_ok of 6 accepted"
CIP="2001:db8:77:2::1"; r=$(post "${FIELDS[@]}")
[[ $r == *received* ]] && ok "a different /64 is its own client" || bad "neighbouring /64" "$r"

echo
echo "passed $pass, failed $fail"
exit $((fail>0))
