#!/usr/bin/python3 -I
"""Compiled Curiosity testing-request intake.

One job: accept the request form posted from /services, check it, encrypt it to
the site owner's OpenPGP key and write the ciphertext to the inbox. Plaintext is
never written to disk and the private key never lives on this side.

Design constraints, all deliberate:
  * Standard library only. No third-party packages, so no supply chain.
  * Runs behind nginx on a systemd-provided Unix socket. It never binds a port
    and has no network access of its own (see systemd/cc-intake.service).
  * Never reflects submitted text back into a page. Responses are redirects to
    static pages, plus one page that shows a server-generated reference.
  * Never emails the submitter. A form that sends mail to any address it is
    given is a spam relay.
  * Fails closed: if encryption fails the request is rejected, never stored.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import secrets
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import unicodedata
from collections import deque
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

# --------------------------------------------------------------------------
# configuration (environment, set in the systemd unit or intake.env)

def _env(name: str, default: str) -> str:
    return os.environ.get(name, default)

RECIPIENT = _env("CC_INTAKE_RECIPIENT", "/etc/cc-intake/recipient.asc")
INBOX = _env("CC_INTAKE_INBOX", "/var/lib/cc-intake/inbox")
TEMPLATE = _env("CC_INTAKE_TEMPLATE", "/var/www/compiledcuriosity/services/received/index.html")
GPG = _env("CC_INTAKE_GPG", "/usr/bin/gpg")
ORIGINS = frozenset(
    o.strip().rstrip("/")
    for o in _env("CC_INTAKE_ORIGINS",
                  "https://www.compiledcuriosity.net,https://compiledcuriosity.net").split(",")
    if o.strip()
)
PER_IP_PER_HOUR = int(_env("CC_INTAKE_PER_IP_PER_HOUR", "3"))
GLOBAL_PER_DAY = int(_env("CC_INTAKE_GLOBAL_PER_DAY", "25"))
INBOX_CAP = int(_env("CC_INTAKE_INBOX_CAP", "300"))
MAX_BODY = int(_env("CC_INTAKE_MAX_BODY", "65536"))
MAX_WORKERS = int(_env("CC_INTAKE_MAX_WORKERS", "8"))
# Only for local testing without systemd: listen on this Unix socket path.
DEV_SOCKET = os.environ.get("CC_INTAKE_DEV_SOCKET")

REF_TOKEN = "CC-REF-PLACEHOLDER"  # appears exactly once in the built template
REF_ALPHABET = "23456789ABCDEFGHJKMNPQRSTUVWXYZ"  # no 0/O, 1/I/L
REF_RE = re.compile(r"\ACC-[%s]{4}-[%s]{4}-[%s]{4}\Z" % ((REF_ALPHABET,) * 3))

PATH_FORM = "/services/"
PATH_POST = "/services/request"
PATH_DONE = "/services/received"
PATH_FAIL = "/services/not-sent/"

# --------------------------------------------------------------------------
# the form: every accepted field, and nothing else

# Single-line text: name -> (required, max length)
TEXT = {
    "name": (True, 120),
    "org": (True, 160),
    "role": (True, 120),
    "email": (True, 254),
    "url": (True, 300),
    "signer": (False, 200),
    "provider": (False, 120),
    "auth": (False, 200),
    "prior": (False, 300),
    "window": (False, 300),
    "referral": (False, 200),
}
# Multi-line text: name -> (required, max length, max lines)
AREA = {
    "targets": (True, 4000, 50),
    "out_of_scope": (False, 3000, 60),
    "roles": (False, 1000, 30),
    "protections": (False, 1000, 30),
    "third_parties": (False, 1000, 30),
    "fragile": (False, 1500, 40),
    "goals": (False, 2500, 60),
}
# Single choice: name -> allowed values (all required)
CHOICE = {
    "relationship": ("owner", "employee", "maintainer", "agency"),
    "approach": ("black", "gray", "recommend"),
    "environment": ("staging", "production", "development", "lab"),
    "hosting": ("own-hardware", "cloud", "vps", "paas", "shared", "saas", "oss-only", "other"),
    "size": ("small", "medium", "large", "unsure"),
    "docs": ("yes", "no", "na"),
    "max_rate": ("1", "5", "10", "discuss"),
    "real_data": ("no", "yes", "unsure"),
    "credit": ("named", "anonymous", "advisory"),
}
# Multiple choice: name -> allowed values (at least one required)
MULTI = {
    "assets": ("webapp", "api", "external", "oss", "source"),
}
# Required acknowledgements: each must be present with the value "yes"
ACKS = ("ack_authority", "ack_verify", "ack_hosting", "ack_secrets", "ack_credit", "ack_free")
HONEYPOT = "hp_check"

KNOWN = set(TEXT) | set(AREA) | set(CHOICE) | set(MULTI) | set(ACKS) | {HONEYPOT}

EMAIL_RE = re.compile(r"\A[^\s@<>()\[\],;:\"\\]{1,64}@([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+)\Z")
# Anything a terminal or a text renderer could act on: C0/C1 controls (except
# tab and newline), DEL, bidi overrides/isolates (Trojan Source), and the
# line/paragraph separators.
_BAD_CHARS = re.compile("[\x00-\x08\x0b-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069\u2028\u2029\ufeff]")


class Reject(Exception):
    """The request is not acceptable. The reason goes to the log, never the client."""


def clean(value: str, *, multiline: bool) -> str:
    value = unicodedata.normalize("NFC", value)
    value = value.replace("\r\n", "\n").replace("\r", "\n")
    if not multiline:
        value = value.replace("\n", " ").replace("\t", " ")
    value = _BAD_CHARS.sub("", value)
    if multiline:
        value = "\n".join(line.rstrip() for line in value.split("\n"))
    return value.strip()


def validate(pairs: list[tuple[str, str]]) -> dict:
    """Turn the raw form pairs into a clean record, or raise Reject."""
    seen: dict[str, list[str]] = {}
    for key, value in pairs:
        if key not in KNOWN:
            raise Reject(f"unknown field {key[:40]!r}")
        seen.setdefault(key, []).append(value)

    if any(v.strip() for v in seen.get(HONEYPOT, [])):
        raise Reject("honeypot filled")

    for key, values in seen.items():
        if key not in MULTI and len(values) > 1:
            raise Reject(f"repeated field {key}")

    out: dict = {}
    for key, (required, limit) in TEXT.items():
        v = clean(seen.get(key, [""])[0], multiline=False)
        if len(v) > limit:
            raise Reject(f"{key} too long")
        if required and not v:
            raise Reject(f"{key} missing")
        out[key] = v

    for key, (required, limit, max_lines) in AREA.items():
        v = clean(seen.get(key, [""])[0], multiline=True)
        if len(v) > limit:
            raise Reject(f"{key} too long")
        if v.count("\n") + 1 > max_lines:
            raise Reject(f"{key} too many lines")
        if required and not v:
            raise Reject(f"{key} missing")
        out[key] = v

    for key, allowed in CHOICE.items():
        v = seen.get(key, [""])[0]
        if v not in allowed:
            raise Reject(f"{key} invalid")
        out[key] = v

    for key, allowed in MULTI.items():
        # May be empty: HTML can't require "one of these boxes" without script,
        # and losing a ten-minute form over it is worse. Triage flags it instead.
        vals = seen.get(key, [])
        if any(v not in allowed for v in vals) or len(set(vals)) != len(vals):
            raise Reject(f"{key} invalid")
        out[key] = sorted(vals, key=allowed.index)

    for key in ACKS:
        if seen.get(key, [""])[0] != "yes":
            raise Reject(f"{key} not given")
        out[key] = True

    if not EMAIL_RE.match(out["email"]):
        raise Reject("email malformed")

    for line in out["targets"].split("\n"):
        if len(line) > 300:
            raise Reject("target line too long")
    return out


# --------------------------------------------------------------------------
# triage hints for the reviewer (never shown to the submitter)

def _host_of(text: str) -> str | None:
    text = text.strip().strip("<>").split()[0] if text.strip() else ""
    if not text:
        return None
    if "://" not in text:
        text = "//" + text
    try:
        host = urlsplit(text).hostname
    except ValueError:
        return None
    return host.lower().rstrip(".") if host else None


def _base(host: str) -> str:
    # Naive registrable domain: the last two labels. Good enough for a hint;
    # the human check is what counts (co.uk and similar will show as a mismatch).
    parts = host.split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


FREEMAIL = {"gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "yahoo.com",
            "icloud.com", "me.com", "proton.me", "protonmail.com", "pm.me", "aol.com", "gmx.com",
            "gmx.de", "mail.com", "yandex.com", "zoho.com", "fastmail.com", "tutanota.com", "duck.com"}
PLATFORM_HOSTS = ("myshopify.com", "wixsite.com", "squarespace.com", "wordpress.com", "github.io",
                  "vercel.app", "netlify.app", "herokuapp.com", "pages.dev", "web.app", "firebaseapp.com",
                  "onrender.com", "fly.dev", "azurewebsites.net", "cloudfront.net", "amazonaws.com")


def triage(rec: dict) -> list[str]:
    flags: list[str] = []
    email_domain = rec["email"].rsplit("@", 1)[1].lower()
    hosts = [h for h in (_host_of(x) for x in [rec["url"], *rec["targets"].split("\n")]) if h]
    bases = {_base(h) for h in hosts if not re.fullmatch(r"[\d.:]+", h)}
    if email_domain in FREEMAIL:
        flags.append(f"Free-mail address ({email_domain}). Verify authority through the project or domain itself.")
    elif bases and _base(email_domain) not in bases:
        flags.append(f"Email domain {email_domain} matches none of the target domains ({', '.join(sorted(bases))}).")
    if any(re.fullmatch(r"[\d.:/]+", h) for h in hosts) or re.search(r"\b\d{1,3}(\.\d{1,3}){3}\b", rec["targets"]):
        flags.append("Raw IP addresses in scope. Check ownership (WHOIS/RDAP, provider account) before testing.")
    plat = sorted({p for h in hosts for p in PLATFORM_HOSTS if h == p or h.endswith("." + p)})
    if plat:
        flags.append(f"Platform-hosted targets ({', '.join(plat)}). The platform's own terms apply.")
    sector = sorted({h for h in hosts if re.search(r"\.(gov|mil|edu)(\.[a-z]{2})?$|\.gov\.[a-z]{2}$", h)})
    if sector:
        flags.append(f"Government, military or education targets ({', '.join(sector)}). Decline unless counsel is involved.")
    prov = (rec["provider"] + " " + rec["targets"]).lower()
    for word, note in (("oracle", "Oracle Cloud needs Oracle's written approval, and lists approved testers."),
                       ("linode", "Akamai/Linode needs Akamai's written permission first."),
                       ("akamai", "Akamai/Linode needs Akamai's written permission first."),
                       ("vercel", "Vercel: confirm a Pro/Enterprise plan; Hobby forbids testing."),
                       ("hetzner", "Hetzner: no published customer test policy; ask Hetzner first.")):
        if word in prov and note not in flags:
            flags.append(note)
    if rec["hosting"] in ("shared", "saas"):
        flags.append(f"Hosting is '{rec['hosting']}'. Provider permission is likely needed, or the target is not theirs to authorize.")
    if rec["environment"] == "production" and rec["real_data"] != "no":
        flags.append("Production with real or possibly real user data. Tighten the rules of engagement.")
    if rec["relationship"] in ("employee", "agency") and not rec["signer"]:
        flags.append("Requester is not the owner and named no signer. Find out who can authorize.")
    if rec["relationship"] == "agency":
        flags.append("Acting for a client: the asset owner must sign, not only the agency.")
    if not rec["assets"]:
        flags.append("No asset type ticked. Work it out from the targets.")
    if rec["approach"] == "gray" and not rec["roles"]:
        flags.append("Gray box requested but no user roles listed.")
    return flags


# --------------------------------------------------------------------------
# encryption and storage

def new_ref() -> str:
    g = lambda: "".join(secrets.choice(REF_ALPHABET) for _ in range(4))
    return f"CC-{g()}-{g()}-{g()}"


def encrypt(plaintext: bytes) -> bytes:
    """Encrypt to the recipient key file. Raises on any failure (fail closed)."""
    with tempfile.TemporaryDirectory(prefix="cc-intake-gpg-") as home:
        os.chmod(home, 0o700)
        r = subprocess.run(
            [GPG, "--batch", "--no-tty", "--quiet", "--no-autostart", "--no-options",
             "--homedir", home, "--trust-model", "always", "--compliance", "gnupg",
             "--recipient-file", RECIPIENT, "--armor", "--output", "-", "--encrypt"],
            input=plaintext, capture_output=True, timeout=20,
            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C", "GNUPGHOME": home},
        )
    out = r.stdout
    if r.returncode != 0 or not out.startswith(b"-----BEGIN PGP MESSAGE-----") \
            or b"-----END PGP MESSAGE-----" not in out or plaintext[:64] in out:
        raise RuntimeError(f"gpg failed rc={r.returncode}: {r.stderr[-300:]!r}")
    return out


def store(ref: str, ciphertext: bytes, now: datetime) -> str:
    name = f"{now.strftime('%Y%m%dT%H%M%SZ')}_{ref}.json.asc"
    final = os.path.join(INBOX, name)
    fd, tmp = tempfile.mkstemp(prefix=".incoming-", dir=INBOX)
    try:
        os.fchmod(fd, 0o640)
        with os.fdopen(fd, "wb") as f:
            f.write(ciphertext)
            f.flush()
            os.fsync(f.fileno())
        os.link(tmp, final)  # fails if the name exists; never overwrites
    finally:
        os.unlink(tmp)
    dfd = os.open(INBOX, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)
    return name


def inbox_count() -> int:
    with os.scandir(INBOX) as it:
        return sum(1 for e in it if e.name.endswith(".asc"))


def self_test() -> None:
    """Refuse to start unless encryption to the configured key works right now."""
    if not os.path.isfile(RECIPIENT):
        raise SystemExit(f"cc-intake: recipient key {RECIPIENT} missing")
    encrypt(b'{"self_test": true}')
    if not os.path.isdir(INBOX):
        os.mkdir(INBOX)
        os.chmod(INBOX, 0o770)  # owner group may read and delete; nobody else
    if not os.access(INBOX, os.W_OK | os.X_OK):
        raise SystemExit(f"cc-intake: inbox {INBOX} not writable")


# --------------------------------------------------------------------------
# abuse limits (in memory; nginx enforces a first layer at the edge)

class Limits:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.per_ip: dict[str, deque] = {}
        self.day: deque = deque()

    def allow(self, ip: str) -> bool:
        now = time.monotonic()
        with self.lock:
            while self.day and now - self.day[0] > 86400:
                self.day.popleft()
            q = self.per_ip.setdefault(ip, deque())
            while q and now - q[0] > 3600:
                q.popleft()
            if len(q) >= PER_IP_PER_HOUR or len(self.day) >= GLOBAL_PER_DAY:
                return False
            q.append(now)
            self.day.append(now)
            if len(self.per_ip) > 10000:  # bound memory
                for k in [k for k, v in self.per_ip.items() if not v or now - v[-1] > 3600]:
                    del self.per_ip[k]
            return True


def rate_key(ip: str) -> str:
    """The bucket a client is rate-limited in. IPv6 counts per /64, because one connection is
    given a whole /64 and can rotate addresses inside it freely; IPv4 counts per address."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return ip
    if a.version == 6 and a.ipv4_mapped is None:
        return str(ipaddress.ip_network(f"{a}/64", strict=False))
    return str(getattr(a, "ipv4_mapped", None) or a)


LIMITS = Limits()
STORE_LOCK = threading.Lock()


def log(msg: str) -> None:
    # Metadata only: never field contents. journald adds the timestamp.
    print(msg, file=sys.stderr, flush=True)


# --------------------------------------------------------------------------
# HTTP

class Handler(BaseHTTPRequestHandler):
    server_version = "cc-intake"
    sys_version = ""
    protocol_version = "HTTP/1.0"
    timeout = 15

    def address_string(self) -> str:  # Unix socket peers have no address
        return "nginx"

    def log_message(self, fmt: str, *args) -> None:  # quiet; we log our own way
        pass

    def log_error(self, fmt: str, *args) -> None:
        log("http-error " + (fmt % args)[:200])

    # -- helpers
    def _send(self, code: int, *, location: str | None = None, body: bytes = b"",
              ctype: str = "text/plain; charset=utf-8") -> None:
        self.send_response(code)
        if location:
            self.send_header("Location", location)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        if body and self.command != "HEAD":
            self.wfile.write(body)

    def _redirect(self, path: str) -> None:
        self._send(303, location=path)

    def _client_ip(self) -> str:
        return (self.headers.get("X-Client-IP") or "unknown")[:64]

    # -- routes
    def do_GET(self) -> None:
        parts = urlsplit(self.path)
        if parts.path == PATH_POST:
            return self._redirect(PATH_FORM + "#request")
        if parts.path == PATH_DONE:
            ref = dict(parse_qsl(parts.query, max_num_fields=2)).get("ref", "") if parts.query else ""
            if not REF_RE.match(ref):
                return self._redirect(PATH_FORM)
            return self._render_received(ref)
        self._send(404, body=b"not found\n")

    do_HEAD = do_GET

    def do_POST(self) -> None:
        if urlsplit(self.path).path != PATH_POST:
            return self._send(404, body=b"not found\n")
        ip = self._client_ip()
        try:
            self._check_request_shape()
            length = int(self.headers["Content-Length"])
            raw = self.rfile.read(length)
            if len(raw) != length:
                raise Reject("short body")
            try:
                text = raw.decode("utf-8", errors="strict")
            except UnicodeDecodeError:
                raise Reject("body not UTF-8")
            pairs = parse_qsl(text, keep_blank_values=True, strict_parsing=False,
                              max_num_fields=80, encoding="utf-8", errors="strict")
            record = validate(pairs)
        except Reject as e:
            log(f"reject ip={ip} reason={e}")
            return self._redirect(PATH_FAIL)
        except (ValueError, KeyError, TypeError) as e:
            log(f"reject ip={ip} reason=malformed ({type(e).__name__})")
            return self._redirect(PATH_FAIL)

        if not LIMITS.allow(rate_key(ip)):
            log(f"ratelimit ip={ip}")
            return self._redirect(PATH_FAIL + "?why=busy")

        now = datetime.now(timezone.utc).replace(microsecond=0)
        ref = new_ref()
        record = {
            "schema": "cc-intake/1",
            "ref": ref,
            "received_utc": now.isoformat(),
            "client_ip": ip,
            "client_country": (self.headers.get("X-Client-Country") or "")[:8],
            "flags": triage(record),
            "request": record,
        }
        try:
            ct = encrypt(json.dumps(record, ensure_ascii=False, indent=2).encode("utf-8"))
            with STORE_LOCK:
                if inbox_count() >= INBOX_CAP:
                    log(f"inbox-full ip={ip}")
                    return self._redirect(PATH_FAIL + "?why=busy")
                name = store(ref, ct, now)
        except Exception as e:  # fail closed: nothing stored in the clear, ever
            log(f"store-failed ref={ref} err={type(e).__name__}: {str(e)[:200]}")
            return self._redirect(PATH_FAIL + "?why=down")
        log(f"stored ref={ref} file={name} bytes={len(ct)} flags={len(record['flags'])}")
        self._redirect(f"{PATH_DONE}?ref={ref}")

    def _check_request_shape(self) -> None:
        h = self.headers
        if h.get("Transfer-Encoding"):
            raise Reject("transfer-encoding not allowed")
        cl = h.get("Content-Length", "")
        if not cl.isdigit() or not 0 < int(cl) <= MAX_BODY:
            raise Reject("bad content-length")
        ctype = (h.get("Content-Type") or "").split(";")[0].strip().lower()
        if ctype != "application/x-www-form-urlencoded":
            raise Reject(f"content-type {ctype[:60]!r}")
        # Only our own pages may post here. Every current browser sends Origin
        # on a form POST; Sec-Fetch-Site is checked when present as well.
        origin = (h.get("Origin") or "").rstrip("/")
        if origin not in ORIGINS:
            raise Reject(f"origin {origin[:80]!r}")
        sfs = h.get("Sec-Fetch-Site")
        if sfs is not None and sfs != "same-origin":
            raise Reject(f"sec-fetch-site {sfs[:20]!r}")

    def _render_received(self, ref: str) -> None:
        try:
            with open(TEMPLATE, "rb") as f:
                page = f.read(512 * 1024)
        except OSError:
            page = b""
        token = REF_TOKEN.encode()
        if page.count(token) == 1:
            body = page.replace(token, ref.encode("ascii"))
        else:  # template missing or changed: still tell them their reference
            body = (b"<!doctype html><meta charset=utf-8><title>Request received</title>"
                    b"<p>Request received. Your reference is <b>" + ref.encode("ascii") +
                    b"</b>. Keep it; every email about this request will quote it.</p>"
                    b"<p><a href=/services>Back to services</a></p>")
        self._send(200, body=body, ctype="text/html; charset=utf-8")


class Server(socketserver.ThreadingMixIn, HTTPServer):
    daemon_threads = True
    allow_reuse_address = False
    # The sandbox allows Unix sockets only; HTTPServer's constructor would
    # otherwise open a throwaway AF_INET socket and be killed for it.
    address_family = socket.AF_UNIX

    def __init__(self, sock: socket.socket) -> None:
        HTTPServer.__init__(self, ("", 0), Handler, bind_and_activate=False)
        self.socket.close()
        self.socket = sock
        self.slots = threading.BoundedSemaphore(MAX_WORKERS)

    def server_bind(self) -> None:  # the socket is already bound
        pass

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            try:
                request.sendall(b"HTTP/1.0 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n")
            finally:
                self.shutdown_request(request)
            return
        super().process_request(request, client_address)

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()


def listening_socket() -> socket.socket:
    if os.environ.get("LISTEN_FDS") == "1" and os.environ.get("LISTEN_PID") == str(os.getpid()):
        sock = socket.socket(fileno=3)
        if sock.family != socket.AF_UNIX:
            raise SystemExit("cc-intake: expected a Unix socket from systemd")
        return sock
    if DEV_SOCKET:
        try:
            os.unlink(DEV_SOCKET)
        except FileNotFoundError:
            pass
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.bind(DEV_SOCKET)
        os.chmod(DEV_SOCKET, 0o660)
        sock.listen(16)
        return sock
    raise SystemExit("cc-intake: no socket (run under cc-intake.socket)")


def main() -> None:
    os.umask(0o027)
    self_test()
    sock = listening_socket()
    log(f"cc-intake ready inbox={INBOX} per_ip_hour={PER_IP_PER_HOUR} global_day={GLOBAL_PER_DAY}")
    with Server(sock) as srv:
        srv.serve_forever()


if __name__ == "__main__":
    main()
