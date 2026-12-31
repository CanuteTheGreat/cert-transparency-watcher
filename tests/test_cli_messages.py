"""The words and wiring of cert-transparency-watcher's own parser and _main (the shared parser's are in
test_errant_parser.py): every option's help, metavar and default, every usage error exactly (exit code, stdout empty,
stderr exact), and how --timeout, the domain and the dates reach fetch_certs. No network: the fetchers are stubbed."""
import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

try:
    from unittest import mock
except ImportError:  # pragma: no cover
    import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import cert_transparency_watcher as ctw  # noqa: E402

PROG = "cert-transparency-watcher"


def run(argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            rc = ctw.main(argv)
        except SystemExit as e:
            rc = e.code
    return rc, out.getvalue(), err.getvalue()


def when(days_ago, frac=""):
    t = datetime.now(timezone.utc) - timedelta(days=days_ago)
    return t.strftime("%Y-%m-%dT%H:%M:%S") + frac


def entry(i, issuer, names, days_ago=1, frac=""):
    return {"id": i, "issuer_name": issuer, "name_value": "\n".join(names), "not_before": when(days_ago, frac),
            "serial_number": "s%d" % i}


class TestParser(unittest.TestCase):
    def setUp(self):
        self.ap = ctw.build_parser()
        self.by = {a.dest: a for a in self.ap._actions}

    def test_description_and_groups(self):
        self.assertEqual(self.ap.description, "Monitor Certificate Transparency logs for unexpected certificates.")
        self.assertEqual([g.title for g in self.ap._action_groups][2:],
                         ["Target", "Checks", "Output", "Failing", "Network"])

    def test_metavars_defaults_choices(self):
        want = {"days": ("N", 30), "source": (None, "auto"), "state": ("FILE", None), "allow_issuer": ("SUBSTR", []),
                "allow_issuer_preset": ("NAME", []), "allow_subdomain": ("LABEL", []), "exec_cmd": ("CMD", None),
                "webhook": ("URL", None), "fail_on": ("{high,medium,low,never}", "low"), "timeout": ("SECONDS", 20.0),
                "crtsh_url": ("TEMPLATE", ctw.CRTSH_URL), "certspotter_url": ("URL", ctw.CERTSPOTTER_URL),
                "json": (None, False), "quiet": (None, False), "fail_on_new": (None, False)}
        for dest, (metavar, default) in want.items():
            self.assertEqual((self.by[dest].metavar, self.by[dest].default), (metavar, default), dest)
        self.assertEqual(self.by["source"].choices, ["auto", "crtsh", "certspotter"])
        self.assertEqual(self.by["allow_issuer_preset"].choices, ["cloudflare"])
        self.assertEqual(self.by["quiet"].option_strings, ["-q", "--quiet"])
        self.assertEqual(self.by["exec_cmd"].option_strings, ["--exec"])
        self.assertEqual(self.by["days"].type, int)

    def test_help_texts(self):
        want = {
            "domain": "domain to watch, e.g. example.com (every name under it is included)",
            "days": "only show certs issued in the last N days (default 30)",
            "source": "CT data source (default: crt.sh, falling back to Cert Spotter)",
            "state": "remember seen certificates here; only certificates new since the last run are flagged",
            "allow_issuer": "substring of an issuer CA name considered expected (repeatable), matched "
                            "case-insensitively against the whole issuer, e.g. 'C=US, O=Google Trust Services, CN=WE1'. "
                            "If omitted (and no --allow-issuer-preset), all issuers are reported without flagging. "
                            "A Cloudflare-proxied domain gets certificates from several CAs, so 'Cloudflare' alone "
                            "flags its Google Trust Services and Let's Encrypt ones: use --allow-issuer-preset cloudflare.",
            "allow_issuer_preset": "allow every CA a provider issues your certificates from (repeatable). cloudflare: "
                                   + ", ".join(ctw.ISSUER_PRESETS["cloudflare"]) + " (Cloudflare's Universal, Advanced and "
                                   "Total TLS certificates come from Let's Encrypt, Google Trust Services or SSL.com, "
                                   "and Cloudflare switches between them).",
            "allow_subdomain": "subdomain label considered expected, e.g. 'www' or 'mail' (repeatable). "
                               "'@' means the bare domain, '*' a wildcard certificate for every subdomain ('*.dev' for "
                               "*.dev.<domain>). If omitted, all subdomains are reported without flagging.",
            "json": "print one JSON document instead of text",
            "quiet": "print nothing on stdout; the exit code (and errors on stderr) are the result",
            "exec_cmd": "run CMD (shell) when something is flagged; the alert JSON is on stdin, "
                        "CTW_DOMAIN/CTW_ALERTS in the environment",
            "webhook": "POST the alert JSON to URL when something is flagged",
            "fail_on": "exit 1 when a flagged certificate is at or above this severity; never = always exit 0 for "
                       "findings (default low). Severity: unexpected issuer = high, unexpected subdomain = medium, "
                       "new certificate (--fail-on-new) = low.",
            "fail_on_new": "with --state: treat every new certificate as flagged (severity low), even without allow lists",
            "timeout": "give up on a crt.sh request (and, when given, a Cert Spotter or webhook request: those "
                       "default to 30) after SECONDS (default 20)",
            "crtsh_url": "crt.sh-compatible JSON endpoint, '{}' is replaced by the query (default: %(default)s); "
                         "for a mirror or a local test server",
            "certspotter_url": "Cert Spotter issuances endpoint (default: %(default)s; CERTSPOTTER_API_TOKEN is sent if set)",
        }
        for dest, text in want.items():
            self.assertEqual(self.by[dest].help, text, dest)


class TestFetchCerts(unittest.TestCase):
    def test_default_timeouts_and_source_label(self):
        with mock.patch.object(ctw, "fetch_crtsh", return_value=[1]) as c:
            self.assertEqual(ctw.fetch_certs("d.test", "auto", "U1", "U2"), ([1], "crt.sh"))
        self.assertEqual(c.call_args[0], ("d.test",))
        self.assertEqual(c.call_args[1], {"timeout": 20, "url_template": "U1"})

    def test_crtsh_arguments(self):
        with mock.patch.object(ctw, "fetch_crtsh", return_value=[1]) as c:
            ctw.fetch_certs("d.test", "crtsh", "U1", "U2", crtsh_timeout=7, certspotter_timeout=9)
        self.assertEqual((c.call_args[0], c.call_args[1]), (("d.test",), {"timeout": 7, "url_template": "U1"}))

    def test_fallback_to_certspotter_and_its_arguments(self):
        with mock.patch.object(ctw, "fetch_crtsh", side_effect=ctw.FetchError("crt.sh down")), \
                mock.patch.object(ctw, "fetch_certspotter", return_value=[2]) as c:
            self.assertEqual(ctw.fetch_certs("d.test", "auto", "U1", "U2"), ([2], "Cert Spotter"))
            self.assertEqual((c.call_args[0], c.call_args[1]), (("d.test", "U2"), {"timeout": 30}))
            ctw.fetch_certs("d.test", "certspotter", "U1", "U2", crtsh_timeout=7, certspotter_timeout=9)
            self.assertEqual((c.call_args[0], c.call_args[1]), (("d.test", "U2"), {"timeout": 9}))

    def test_certspotter_source_never_asks_crtsh(self):
        with mock.patch.object(ctw, "fetch_crtsh", side_effect=AssertionError("asked crt.sh")), \
                mock.patch.object(ctw, "fetch_certspotter", return_value=[]):
            self.assertEqual(ctw.fetch_certs("d.test", "certspotter", "U1", "U2"), ([], "Cert Spotter"))

    def test_crtsh_source_does_not_fall_back(self):
        with mock.patch.object(ctw, "fetch_crtsh", side_effect=ctw.FetchError("crt.sh down")), \
                mock.patch.object(ctw, "fetch_certspotter", side_effect=AssertionError("fell back")):
            with self.assertRaises(ctw.FetchError) as cm:
                ctw.fetch_certs("d.test", "crtsh", "U1", "U2")
        self.assertEqual(str(cm.exception), "crt.sh down")

    def test_both_failing_joins_the_messages(self):
        with mock.patch.object(ctw, "fetch_crtsh", side_effect=ctw.FetchError("a")), \
                mock.patch.object(ctw, "fetch_certspotter", side_effect=ctw.FetchError("b")):
            with self.assertRaises(ctw.FetchError) as cm:
                ctw.fetch_certs("d.test", "auto", "U1", "U2")
        self.assertEqual(str(cm.exception), "a; b")


class TestUsageErrors(unittest.TestCase):
    def test_fail_on_new_needs_state(self):
        rc, out, err = run(["example.com", "--fail-on-new"])
        self.assertEqual((rc, out), (2, ""))
        self.assertEqual(err, PROG + ": error: --fail-on-new needs --state (add --state FILE, where the certificates "
                              "already seen are kept)\n")

    def test_unreadable_state(self):
        path = os.path.join(tempfile.mkdtemp(), "state.json")
        with open(path, "w") as f:
            f.write("{not json")
        rc, out, err = run(["example.com", "--state", path])
        self.assertEqual((rc, out), (2, ""))
        self.assertTrue(err.startswith(PROG + ": error: can't read --state %s: " % path), err)
        self.assertTrue(err.endswith(" (fix or delete the file, or give another --state path)\n"), err)

    def test_network_failure(self):
        with mock.patch.object(ctw, "fetch_certs", side_effect=ctw.FetchError("nobody home")):
            rc, out, err = run(["example.com"])
        self.assertEqual((rc, out), (2, ""))
        self.assertEqual(err, PROG + ": error: nobody home (check the network, or try --source certspotter or "
                              "--crtsh-url)\nexit 2 (legacy: unreachable target)\n")

    def test_failing_hook(self):
        with mock.patch.object(ctw, "fetch_certs", return_value=([entry(1, "O=Bad", ["www.example.com"])], "crt.sh")), \
                mock.patch.object(ctw, "run_hooks", side_effect=ctw.FetchError("hook broke")):
            rc, out, err = run(["example.com", "--allow-issuer", "Good", "--exec", "true"])
        self.assertEqual((rc, out), (2, ""))
        self.assertEqual(err, PROG + ": error: hook broke (fix the hook; the state was not updated, so the next run "
                              "alerts again)\nexit 2 (legacy: alert hook failed)\n")

    def test_state_not_writable(self):
        path = os.path.join(tempfile.mkdtemp(), "no-such-dir", "state.json")
        with mock.patch.object(ctw, "fetch_certs", return_value=([], "crt.sh")):
            rc, out, err = run(["example.com", "--state", path])
        self.assertEqual((rc, out), (2, ""))
        self.assertTrue(err.startswith(PROG + ": error: can't write --state %s: " % path), err)
        self.assertTrue(err.endswith(" (check that the directory exists and is writable)\nexit 2 (legacy: state file "
                                     "not writable)\n"), err)


class TestWiring(unittest.TestCase):
    def fetch(self, argv, entries=None, env_argv=None):
        with mock.patch.object(ctw, "fetch_certs", return_value=(entries or [], "crt.sh")) as m:
            if env_argv is not None:
                with mock.patch.object(sys, "argv", ["prog"] + env_argv):
                    res = run(None)
            else:
                res = run(argv)
        return m, res

    def test_domain_is_cleaned_and_timeouts_default(self):
        m, (rc, out, err) = self.fetch(["  Example.COM. "])
        self.assertEqual((rc, err), (0, ""))
        self.assertEqual(m.call_args[0][0], "example.com")
        self.assertEqual(m.call_args[1], {"crtsh_timeout": 20.0, "certspotter_timeout": 30})

    def test_a_given_timeout_applies_to_both(self):
        for argv in (["example.com", "--timeout", "5"], ["example.com", "--timeout=5"]):
            m, _ = self.fetch(argv)
            self.assertEqual(m.call_args[1], {"crtsh_timeout": 5.0, "certspotter_timeout": 5.0}, argv)

    def test_timeout_is_read_from_sys_argv_when_argv_is_none(self):
        m, _ = self.fetch(None, env_argv=["--timeout", "7", "example.com"])
        self.assertEqual(m.call_args[1], {"crtsh_timeout": 7.0, "certspotter_timeout": 7.0})
        m, _ = self.fetch(None, env_argv=["example.com"])
        self.assertEqual(m.call_args[1], {"crtsh_timeout": 20.0, "certspotter_timeout": 30})

    def test_source_and_urls_reach_fetch_certs(self):
        m, _ = self.fetch(["example.com", "--source", "crtsh", "--crtsh-url", "X{}", "--certspotter-url", "Y"])
        self.assertEqual(m.call_args[0], ("example.com", "crtsh", "X{}", "Y"))

    def test_fractional_seconds_and_missing_dates(self):
        entries = [entry(1, "O=A", ["example.com"], frac=".123456"),
                   {"id": 2, "issuer_name": "O=A", "name_value": "x.example.com", "not_before": None, "serial_number": "s2"},
                   {"id": 3, "issuer_name": "O=A", "name_value": "y.example.com", "not_before": "garbage", "serial_number": "s3"}]
        _, (rc, out, err) = self.fetch(["example.com", "--json"], entries)
        doc = json.loads(out)
        self.assertEqual([c["id"] for c in doc["certs"]], [1])

    def test_old_certificates_are_left_out_and_order_is_newest_first(self):
        entries = [entry(1, "O=A", ["a.example.com"], days_ago=3), entry(2, "O=A", ["b.example.com"], days_ago=1),
                   entry(3, "O=A", ["c.example.com"], days_ago=60), entry(4, "O=A", ["d.example.com"], days_ago=2)]
        _, (rc, out, err) = self.fetch(["example.com", "--json"], entries)
        self.assertEqual([c["id"] for c in json.loads(out)["certs"]], [2, 4, 1])

    def test_exact_json_shape(self):
        e = entry(1, "O=A", ["www.example.com"])
        _, (rc, out, err) = self.fetch(["example.com", "--json"], [e])
        doc = json.loads(out)
        self.assertEqual(out, json.dumps(doc, indent=2) + "\n")
        self.assertEqual((rc, doc["new"], doc["flagged"], doc["source"], doc["days"]), (0, None, 0, "crt.sh", 30))

    def test_state_shows_only_new_certificates(self):
        path = os.path.join(tempfile.mkdtemp(), "state.json")
        e1, e2 = entry(1, "O=A", ["a.example.com"]), entry(2, "O=A", ["b.example.com"])
        self.fetch(["example.com", "--state", path], [e1])
        _, (rc, out, err) = self.fetch(["example.com", "--state", path], [e1, e2])
        self.assertIn("1 cert(s) new since the last run in the last 30 day(s) (source: crt.sh)", out)
        self.assertIn("b.example.com", out)
        self.assertNotIn("a.example.com", out)
        _, (rc, out, err) = self.fetch(["example.com", "--state", path, "--json"], [e1, e2])
        self.assertEqual(json.loads(out)["new"], 0)

    def test_text_report_and_markers(self):
        e = entry(1, "O=Bad", ["www.example.com", "evil.example.com"])
        _, (rc, out, err) = self.fetch(["example.com", "--allow-issuer", "Good", "--allow-subdomain", "www"], [e])
        self.assertEqual(rc, 1)
        self.assertIn("cert-transparency-watcher: example.com — 1 cert(s) in the last 30 day(s) (source: crt.sh)\n", out)
        self.assertIn("    names: evil.example.com, www.example.com  ⚠️  unexpected issuer: O=Bad | unexpected "
                      "subdomain(s): evil\n", out)
        self.assertIn("1 cert(s) flagged for review.", out)

    def test_new_certificate_marker_and_summary_line(self):
        path = os.path.join(tempfile.mkdtemp(), "state.json")
        _, (rc, out, err) = self.fetch(["example.com", "--state", path, "--fail-on-new"],
                                       [entry(1, "O=A", ["a.example.com"])])
        self.assertEqual(rc, 1)
        self.assertIn("  ⚠️  new certificate\n", out)
        _, (rc, out, err) = self.fetch(["example.com", "--state", path, "--fail-on-new"], [])
        self.assertIn("(Note: flags only trigger if you passed --allow-issuer/--allow-subdomain/--fail-on-new —", out)
        _, (rc, out, err) = self.fetch(["example.com"], [])
        self.assertIn("(Note: flags only trigger if you passed --allow-issuer/--allow-subdomain —", out)

    def test_unflagged_certificate_has_no_marker(self):
        _, (rc, out, err) = self.fetch(["example.com"], [entry(1, "O=A", ["a.example.com"])])
        self.assertEqual(rc, 0)
        self.assertIn("    names: a.example.com\n", out)

    def test_fail_on_threshold(self):
        e = entry(1, "O=A", ["evil.example.com"])
        _, (rc, _o, _e) = self.fetch(["example.com", "--allow-subdomain", "www", "--fail-on", "high"], [e])
        self.assertEqual(rc, 0)
        _, (rc, _o, _e) = self.fetch(["example.com", "--allow-subdomain", "www", "--fail-on", "medium"], [e])
        self.assertEqual(rc, 1)


if __name__ == "__main__":
    unittest.main()
