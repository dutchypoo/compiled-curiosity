# /services intake

The request form on `/services` posts to this small service. It checks the request,
encrypts it to the site owner's OpenPGP key and stores only the ciphertext. Everything
else on the site is still static HTML with no JavaScript.

```
browser ──HTTPS──▶ Cloudflare ──tunnel──▶ nginx 127.0.0.1:8080
                                            │  /services/request  (POST, 64 KB max, rate limited)
                                            │  /services/received (GET, shows the reference)
                                            ▼
                               /run/cc-intake.sock  (root:www-data 0660, made by systemd)
                                            ▼
                          cc_intake.py  user cc-intake, no network, Unix socket only,
                                        read-only filesystem except its inbox
                                            ▼
                     gpg --encrypt --recipient-file /etc/cc-intake/recipient.asc
                                            ▼
                   /var/lib/cc-intake/inbox/<time>_<ref>.json.asc   (ciphertext, 0640)
```

## Security properties

| Threat | Control |
|---|---|
| Server compromise reads past requests | Encrypted on receipt to a public key; the private key is not readable by the service (ProtectHome, separate user). Plaintext never touches disk. |
| Code execution in the service | Python standard library only (no third-party packages). systemd sandbox: no network namespace, `AF_UNIX` only, seccomp `@system-service`, no capabilities, `ProtectSystem=strict`, `MemoryDenyWriteExecute`, sees only `/var/www/compiledcuriosity/services` read-only. `systemd-analyze security` exposure: **0.3 SAFE**. |
| Spam relay / email abuse | The service never sends mail to submitters. The optional notifier mails only the owner, and only ciphertext. |
| Spam and flooding | nginx: 4 POSTs/min per client (from `CF-Connecting-IP`, which Cloudflare won't let a client set), 2 concurrent, 64 KB bodies kept in memory. Service: 3 per client per hour, 25 per day overall, inbox capped at 300. An IPv6 client counts as its whole /64 in both layers, so rotating addresses doesn't buy more. Honeypot field. |
| Cross-site form posts | `Origin` must be the site itself, and `Sec-Fetch-Site` must be `same-origin` when present. |
| XSS / injection | Field allowlist with exact names, lengths, line counts and choice values. No submitted text is ever reflected into a page. The confirmation page shows only a server-generated reference matched by a strict regex. Page CSP: `script-src 'none'`. |
| Terminal injection when the owner reads a request | Control characters, ANSI escapes and bidi overrides (Trojan Source) are stripped on intake *and* neutralised again by the CLI on display. |
| Encryption silently failing | Fails closed: the service won't start unless a test encryption succeeds, and a request that can't be encrypted is refused, never stored. `cc-intake list` warns 60 days before the key expires. |
| Data kept forever | A daily timer deletes requests older than 90 days (the privacy promise on `/services`). |

## Reading requests

```bash
cc-intake list                       # newest first; warns if the key is near expiry
cc-intake show CC-XXXX-XXXX-XXXX     # decrypt with your own key (asks for its passphrase) and print safely
cc-intake json CC-XXXX-XXXX-XXXX     # the raw record
cc-intake delete CC-XXXX-XXXX-XXXX   # once you've filed it with the engagement
```

Your user is added to the `cc-intake` group on install. Until you log out and back in,
prefix commands with `sg cc-intake -c '...'`.

Each record carries `flags`: automatic triage hints such as an email domain that doesn't
match the targets, free-mail addresses, raw IPs, platform-hosted targets, government or
education domains, providers that need written permission (Oracle, Akamai/Linode), and
non-owners who named no signer. They are hints; the human verification is what counts.

## Optional: email notice when a request arrives

Create `/etc/cc-intake/notify.env` (root-owned, mode 0600), then
`sudo systemctl restart cc-intake-notify.path`:

```
SMTP_HOST=smtp.gmail.com
SMTP_PORT=465
SMTP_USER=you@gmail.com
SMTP_PASS=<a Gmail app password, not your real password>
NOTIFY_FROM=you@gmail.com
NOTIFY_TO=you@gmail.com
```

The notifier runs as a separate short-lived service (it needs network; the intake never
does). It says only that a request arrived and attaches the ciphertext.

## Install / update

```bash
npm run build
sudo bash intake/install.sh
```

The installer deploys `dist/`, installs the service, proves a request is encrypted and
stored, and only then swaps the nginx config (backing up the old one and restoring it if
`nginx -t` or a post-reload check fails). It is safe to re-run after changes.

## Tests

```bash
python3 -I -m unittest discover -s intake/tests -v     # validator, triage, display filter, 4000-case fuzz
BASE=https://www.compiledcuriosity.net LIVE=1 bash intake/tests/e2e.sh   # live smoke test
```

`e2e.sh` without `LIVE=1` runs the full abuse suite (origin, honeypot, oversize, unknown
fields, invalid UTF-8, rate limits, sanitising) against a local nginx + service harness.

## Key

The intake encrypts to the OpenPGP key published at `/pgp.asc`
(`39F0 599D 04D9 6119 EEF8  DCED 8054 D00E AB53 871C`, expires 2028-11-23). Extend it before
then with `gpg --quick-set-expire <fpr> 2y` and `gpg --quick-set-expire <fpr> 2y '*'`
(primary key, then subkeys), re-export `public/pgp.asc`, rebuild and
re-run the installer. Back up the secret key and its revocation certificate
(`~/.gnupg/openpgp-revocs.d/`) somewhere offline: without the secret key, stored requests
can't be read.
