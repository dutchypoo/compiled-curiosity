#!/usr/bin/python3 -I
"""Read testing requests from the intake inbox (run as the site owner).

  cc-intake list                 every request in the inbox, newest first
  cc-intake show REF             decrypt and print one request
  cc-intake json REF             decrypt and print the raw JSON record
  cc-intake delete REF           delete one request (after you've filed it)
  cc-intake purge [DAYS]         delete requests older than DAYS (default 90)

Decryption uses your own GnuPG keyring; the intake service never has the key.
Everything printed is passed through a filter that drops terminal control
sequences and bidi overrides, because the text was written by a stranger.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time
import unicodedata

INBOX = os.environ.get("CC_INTAKE_INBOX", "/var/lib/cc-intake/inbox")
REF_RE = re.compile(r"\ACC-[2-9A-HJKMNP-Z]{4}-[2-9A-HJKMNP-Z]{4}-[2-9A-HJKMNP-Z]{4}\Z")
_BAD = re.compile("[\x00-\x08\x0b-\x1f\x7f-\x9f؜​-‏‪-‮⁠-⁩  ﻿]")

LABELS = [
    ("Contact", [("name", "Name"), ("role", "Role"), ("org", "Organization"),
                 ("email", "Email"), ("url", "Website"), ("relationship", "Relationship"),
                 ("signer", "Signer")]),
    ("Engagement", [("assets", "Assets"), ("approach", "Approach"), ("environment", "Environment"),
                    ("hosting", "Hosting"), ("provider", "Provider"), ("size", "Size"),
                    ("docs", "API docs"), ("auth", "Sign-in methods"), ("prior", "Prior testing")]),
    ("Scope", [("targets", "In scope"), ("out_of_scope", "Out of scope"), ("roles", "User roles"),
               ("protections", "Protections"), ("third_parties", "Third parties")]),
    ("Constraints", [("window", "Testing window"), ("max_rate", "Max request rate"),
                     ("real_data", "Real user data"), ("fragile", "Fragile / avoid")]),
    ("Goals and credit", [("goals", "Goals"), ("credit", "Credit form"), ("referral", "Heard via")]),
]


def safe(text) -> str:
    """Render untrusted text inert for a terminal: no escapes, no bidi tricks."""
    if isinstance(text, list):
        text = ", ".join(map(str, text))
    text = unicodedata.normalize("NFC", str(text))
    return _BAD.sub(lambda m: f"<U+{ord(m.group()):04X}>", text)


def entries():
    try:
        names = sorted((n for n in os.listdir(INBOX) if n.endswith(".json.asc")), reverse=True)
    except PermissionError:
        sys.exit(f"Can't read {INBOX}. Are you in the cc-intake group? "
                 "Log out and back in after install, or run: sg cc-intake -c 'cc-intake list'")
    for n in names:
        stamp, _, rest = n.partition("_")
        yield n, stamp, rest.removesuffix(".json.asc")


def find(ref: str) -> str:
    ref = ref.strip().upper()
    if not REF_RE.match(ref):
        sys.exit("That doesn't look like a reference (CC-XXXX-XXXX-XXXX).")
    for name, _, r in entries():
        if r == ref:
            return os.path.join(INBOX, name)
    sys.exit(f"No request {ref} in {INBOX}.")


def gpg_env() -> dict:
    # gpg-agent asks for the key's passphrase on the terminal named by GPG_TTY. Without it
    # pinentry fails with "Inappropriate ioctl for device", even in a real terminal.
    env = dict(os.environ)
    if not env.get("GPG_TTY"):
        for fd in (0, 2, 1):
            try:
                env["GPG_TTY"] = os.ttyname(fd)
                break
            except OSError:
                continue
    return env


def decrypt(path: str) -> dict:
    env = gpg_env()
    r = subprocess.run(["gpg", "--batch", "--quiet", "--decrypt", path], capture_output=True, env=env)
    if r.returncode != 0:
        err = r.stderr.decode("utf-8", "replace")
        hint = ""
        if "ioctl" in err or "pinentry" in err.lower() or "No passphrase" in err:
            hint = ("\nYour key needs its passphrase and gpg had no terminal to ask on. Run this in a"
                    " terminal" + ("" if env.get("GPG_TTY") else ", or set GPG_TTY=$(tty)") + ".")
        sys.exit("gpg could not decrypt it:\n" + safe(err) + hint)
    return json.loads(r.stdout.decode("utf-8"))


def show(rec: dict) -> None:
    req = rec["request"]
    print(f"\n  {safe(rec['ref'])}   received {safe(rec['received_utc'])}   "
          f"from {safe(rec.get('client_ip', '?'))} {safe(rec.get('client_country', ''))}\n")
    if rec.get("flags"):
        print("  CHECK BEFORE REPLYING")
        for f in rec["flags"]:
            print(f"   ! {safe(f)}")
        print()
    for title, fields in LABELS:
        print(f"  == {title}")
        for key, label in fields:
            val = req.get(key, "")
            if val in ("", [], None):
                continue
            lines = safe(val).split("\n")
            print(f"  {label:<18} {lines[0]}")
            for line in lines[1:]:
                print(f"  {'':<18} {line}")
        print()
    acks = [k for k in req if k.startswith("ack_") and req[k] is True]
    print(f"  == Acknowledged: {len(acks)} of 6 ({', '.join(a[4:] for a in acks)})\n")


def key_expiry_warning() -> None:
    """The intake fails closed when its key expires, so warn well before."""
    key = os.environ.get("CC_INTAKE_RECIPIENT", "/etc/cc-intake/recipient.asc")
    r = subprocess.run(["gpg", "--batch", "--with-colons", "--show-keys", key],
                       capture_output=True, text=True)
    for line in r.stdout.splitlines():
        f = line.split(":")
        if f[0] == "sub" and "e" in f[11] and f[6]:
            days = (int(f[6]) - time.time()) / 86400
            if days < 60:
                print(f"WARNING: the intake encryption key expires in {days:.0f} days. "
                      "Extend it (gpg --quick-set-expire) and reinstall recipient.asc.\n")


def main(argv: list[str]) -> None:
    if len(argv) < 2 or argv[1] in ("-h", "--help", "help"):
        print(__doc__.strip())
        return
    cmd = argv[1]
    if cmd == "list":
        key_expiry_warning()
        rows = list(entries())
        if not rows:
            print("Inbox is empty.")
        for name, stamp, ref in rows:
            print(f"{stamp}  {ref}")
    elif cmd in ("show", "json") and len(argv) == 3:
        rec = decrypt(find(argv[2]))
        if cmd == "json":
            print(safe(json.dumps(rec, ensure_ascii=False, indent=2)))
        else:
            show(rec)
    elif cmd == "delete" and len(argv) == 3:
        path = find(argv[2])
        os.unlink(path)
        print(f"Deleted {os.path.basename(path)}")
    elif cmd == "purge" and len(argv) in (2, 3):
        days = int(argv[2]) if len(argv) == 3 else 90
        cutoff = time.time() - days * 86400
        n = 0
        for name, _, _ in entries():
            p = os.path.join(INBOX, name)
            if os.stat(p).st_mtime < cutoff:
                os.unlink(p)
                n += 1
        print(f"Deleted {n} request(s) older than {days} days.")
    else:
        print(__doc__.strip())
        sys.exit(2)


if __name__ == "__main__":
    main(sys.argv)
