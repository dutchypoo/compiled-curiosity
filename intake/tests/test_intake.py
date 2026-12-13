"""Unit tests for the intake validator, triage and display filter.
Run:  python3 -I -m unittest discover -s intake/tests -v   (from the repo root)
"""
import importlib.util
import os
import random
import string
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))


def load(name, file):
    spec = importlib.util.spec_from_file_location(name, os.path.join(HERE, "..", file))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


svc = load("cc_intake", "cc_intake.py")
cli = load("cc_intake_cli", "cc_intake_cli.py")

GOOD = [
    ("name", "Ada Tester"), ("role", "CTO"), ("org", "Example LLC"), ("email", "ada@example.com"),
    ("url", "https://example.com"), ("relationship", "owner"), ("signer", ""),
    ("assets", "webapp"), ("assets", "api"), ("targets", "https://staging.example.com\r\nhttps://api.example.com"),
    ("out_of_scope", ""), ("approach", "gray"), ("environment", "staging"), ("hosting", "cloud"),
    ("provider", "AWS"), ("size", "small"), ("docs", "yes"), ("auth", ""), ("roles", "user, admin"),
    ("max_rate", "5"), ("real_data", "no"), ("window", ""), ("protections", ""), ("third_parties", ""),
    ("fragile", ""), ("prior", ""), ("goals", ""), ("credit", "named"), ("referral", ""),
    ("ack_authority", "yes"), ("ack_verify", "yes"), ("ack_hosting", "yes"), ("ack_secrets", "yes"),
    ("ack_credit", "yes"), ("ack_free", "yes"), ("hp_check", ""),
]


def with_(**changes):
    out = [(k, changes.pop(k)) if k in changes and changes[k] is not None else (k, v)
           for k, v in GOOD if not (k in changes and changes[k] is None)]
    out += [(k, v) for k, v in changes.items() if v is not None]
    return out


class Validate(unittest.TestCase):
    def test_good(self):
        rec = svc.validate(GOOD)
        self.assertEqual(rec["assets"], ["webapp", "api"])
        self.assertEqual(rec["targets"], "https://staging.example.com\nhttps://api.example.com")
        self.assertEqual(svc.triage(rec), [])

    def test_rejects(self):
        cases = {
            "unknown field": GOOD + [("admin", "1")],
            "honeypot": with_(hp_check="x"),
            "repeat": GOOD + [("email", "b@example.com")],
            "bad choice": with_(approach="dos"),
            "missing ack": with_(ack_free=None),
            "ack not yes": with_(ack_free="on"),
            "missing required": with_(name=None),
            "blank required": with_(name="   "),
            "bad email": with_(email="no-at-sign"),
            "email without dot": with_(email="a@localhost"),
            "long name": with_(name="x" * 121),
            "many lines": with_(targets="\n".join(f"h{i}.example.com" for i in range(51))),
            "long target line": with_(targets="https://e.com/" + "a" * 300),
            "bad asset": GOOD + [("assets", "physical")],
            "dup asset": GOOD + [("assets", "api")],
        }
        for label, pairs in cases.items():
            with self.subTest(label), self.assertRaises(svc.Reject):
                svc.validate(pairs)

    def test_no_assets_is_flagged_not_rejected(self):
        rec = svc.validate([p for p in GOOD if p[0] != "assets"])
        self.assertEqual(rec["assets"], [])
        self.assertTrue(any("asset type" in f for f in svc.triage(rec)))

    def test_control_and_bidi_removed(self):
        rec = svc.validate(with_(goals="a\x1b[31mb‮c\x00d\x07e⁦f", name="N\nam\te"))
        self.assertEqual(rec["goals"], "a[31mbcdef")
        self.assertEqual(rec["name"], "N am e")

    def test_fuzz_only_reject(self):
        rnd = random.Random(1234)
        keys = [k for k, _ in GOOD] + ["x", "", "assets"]
        alphabet = string.printable + "\x00\x1b‮﻿퟿é"
        for _ in range(4000):
            pairs = list(GOOD)
            for _ in range(rnd.randint(1, 4)):
                op = rnd.random()
                val = "".join(rnd.choice(alphabet) for _ in range(rnd.randint(0, 400)))
                if op < 0.4 and pairs:
                    i = rnd.randrange(len(pairs)); pairs[i] = (pairs[i][0], val)
                elif op < 0.7 and pairs:
                    pairs.pop(rnd.randrange(len(pairs)))
                else:
                    pairs.append((rnd.choice(keys), val))
            try:
                rec = svc.validate(pairs)
                svc.triage(rec)
            except svc.Reject:
                pass


class Triage(unittest.TestCase):
    def flags(self, **kw):
        return " | ".join(svc.triage(svc.validate(with_(**kw))))

    def test_mismatch_and_freemail(self):
        self.assertIn("matches none", self.flags(email="x@other.org"))
        self.assertIn("Free-mail", self.flags(email="x@gmail.com"))

    def test_sector_platform_ip(self):
        self.assertIn("Government", self.flags(targets="https://portal.city.gov"))
        self.assertIn("Platform-hosted", self.flags(targets="https://shop.myshopify.com"))
        self.assertIn("Raw IP", self.flags(targets="203.0.113.5"))
        self.assertIn("Oracle", self.flags(provider="Oracle Cloud"))

    def test_authority(self):
        self.assertIn("named no signer", self.flags(relationship="employee"))
        self.assertIn("asset owner must sign", self.flags(relationship="agency", signer="Bo, CEO"))


class Refs(unittest.TestCase):
    def test_ref_shape(self):
        refs = {svc.new_ref() for _ in range(2000)}
        self.assertEqual(len(refs), 2000)
        for r in refs:
            self.assertRegex(r, svc.REF_RE)
            self.assertRegex(r, cli.REF_RE)
        for bad in ("CC-REF-PLACEHOLDER", "CC-0000-0000-0000", "cc-2222-2222-2222", "CC-2222-2222-2222\n"):
            self.assertIsNone(svc.REF_RE.match(bad))


class RateKey(unittest.TestCase):
    def test_ipv6_counts_per_64(self):
        a = svc.rate_key("2600:1702:5890:51e0::46")
        b = svc.rate_key("2600:1702:5890:51e0:3bec:9b3:2ed6:3d3d")
        self.assertEqual(a, b)
        self.assertEqual(a, "2600:1702:5890:51e0::/64")
        self.assertNotEqual(a, svc.rate_key("2600:1702:5890:51e1::46"))

    def test_ipv4_and_junk(self):
        self.assertEqual(svc.rate_key("203.0.113.5"), "203.0.113.5")
        self.assertEqual(svc.rate_key("::ffff:203.0.113.5"), "203.0.113.5")
        self.assertEqual(svc.rate_key("unknown"), "unknown")

    def test_rotation_inside_a_64_is_limited(self):
        lim = svc.Limits()
        allowed = [lim.allow(svc.rate_key(f"2001:db8:1:2::{i:x}")) for i in range(1, 6)]
        self.assertEqual(allowed, [True] * svc.PER_IP_PER_HOUR + [False] * (5 - svc.PER_IP_PER_HOUR))
        self.assertTrue(lim.allow(svc.rate_key("2001:db8:1:3::1")))


class Display(unittest.TestCase):
    def test_safe(self):
        out = cli.safe("x\x1b]0;t\x07‮​y\nz\tw")
        self.assertNotIn("\x1b", out)
        self.assertNotIn("‮", out)
        self.assertIn("<U+001B>", out)
        self.assertIn("\n", out)
        self.assertIn("\t", out)


if __name__ == "__main__":
    unittest.main()
