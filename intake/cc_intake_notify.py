#!/usr/bin/python3 -I
"""Email the site owner when a new request lands in the inbox (optional).

Triggered by cc-intake-notify.path whenever the inbox changes. Runs as its own
short-lived service with network access, so the internet-facing intake service
never needs any. The email says only that a request arrived and attaches the
still-encrypted file; nothing readable leaves this machine.

Configured by /etc/cc-intake/notify.env (root-only, read by systemd):
  SMTP_HOST=smtp.gmail.com  SMTP_PORT=465  SMTP_USER=...  SMTP_PASS=...
  NOTIFY_FROM=...  NOTIFY_TO=...
Port 465 uses implicit TLS, 587 uses STARTTLS. Certificates are always verified.
"""

from __future__ import annotations

import os
import smtplib
import ssl
import sys
from email.message import EmailMessage

INBOX = os.environ.get("CC_INTAKE_INBOX", "/var/lib/cc-intake/inbox")
STATE = os.environ.get("CC_INTAKE_NOTIFY_STATE", "/var/lib/cc-intake/notified.txt")


def main() -> None:
    cfg = {k: os.environ.get(k, "") for k in
           ("SMTP_HOST", "SMTP_PORT", "SMTP_USER", "SMTP_PASS", "NOTIFY_FROM", "NOTIFY_TO")}
    if not all(cfg[k] for k in ("SMTP_HOST", "SMTP_PORT", "NOTIFY_FROM", "NOTIFY_TO")):
        print("notify: not configured, nothing to do", file=sys.stderr)
        return
    try:
        done = set(open(STATE, encoding="utf-8").read().split())
    except FileNotFoundError:
        done = set()
    new = sorted(n for n in os.listdir(INBOX) if n.endswith(".json.asc") and n not in done)
    if not new:
        return

    ctx = ssl.create_default_context()
    port = int(cfg["SMTP_PORT"])
    if port == 465:
        smtp = smtplib.SMTP_SSL(cfg["SMTP_HOST"], port, context=ctx, timeout=30)
    else:
        smtp = smtplib.SMTP(cfg["SMTP_HOST"], port, timeout=30)
        smtp.starttls(context=ctx)
    with smtp:
        if cfg["SMTP_USER"]:
            smtp.login(cfg["SMTP_USER"], cfg["SMTP_PASS"])
        for name in new:
            ref = name.partition("_")[2].removesuffix(".json.asc")
            msg = EmailMessage()
            msg["Subject"] = f"[compiledcuriosity] new testing request {ref}"
            msg["From"] = cfg["NOTIFY_FROM"]
            msg["To"] = cfg["NOTIFY_TO"]
            msg.set_content(
                f"A new testing request arrived: {ref}\n\n"
                f"Read it on the server with:  cc-intake show {ref}\n"
                "or decrypt the attachment anywhere your key lives:  gpg -d " + name + "\n\n"
                "Reply within 2 business days, quoting the reference.\n")
            with open(os.path.join(INBOX, name), "rb") as f:
                msg.add_attachment(f.read(), maintype="application", subtype="pgp-encrypted",
                                   filename=name)
            smtp.send_message(msg)
            with open(STATE, "a", encoding="utf-8") as f:
                f.write(name + "\n")
            print(f"notify: sent {ref}", file=sys.stderr)


if __name__ == "__main__":
    main()
