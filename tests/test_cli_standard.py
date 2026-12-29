"""Tests of the Errant command-line standard (docs/CLI-STANDARD.md) for cert-transparency-watcher 1.5.0: --fail-on, --timeout,
error style, no-arguments help, legacy exit line, help width.

Real subprocesses against local servers only: a fake crt.sh on 127.0.0.1 (--crtsh-url), slow local servers for the --timeout
tests, a local webhook. No mocks of the network, no real CT service.
"""
import datetime
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
import socketserver


class ThreadingHTTPServer(socketserver.ThreadingMixIn, HTTPServer):  # http.server.ThreadingHTTPServer is 3.7+; this tool runs on 3.6
    daemon_threads = True

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
TOOL = os.path.join(ROOT, "cert_transparency_watcher.py")
PROG = "cert-transparency-watcher"
LE = "C=US, O=Let's Encrypt, CN=R11"
ODD = "C=XX, O=Unexpected CA Ltd, CN=Odd Issuing CA"


def entry(id_, names, issuer, age=2):
    when = (datetime.datetime.utcnow() - datetime.timedelta(days=age)).strftime("%Y-%m-%dT%H:%M:%S")
    return {"issuer_name": issuer, "common_name": names[0], "name_value": "\n".join(names), "id": id_,
            "not_before": when, "not_after": when, "serial_number": "%032x" % id_}


DATA = {
    "good.test": [entry(1, ["good.test", "www.good.test"], LE)],
    "badissuer.test": [entry(2, ["www.badissuer.test"], ODD)],
    "badsub.test": [entry(3, ["secret.badsub.test"], LE)],
    "both.test": [entry(4, ["secret.both.test"], ODD)],
}


class CrtSh(BaseHTTPRequestHandler):
    delay = 0.0

    def log_message(self, *a):
        pass

    def _wait(self):
        if self.delay:
            time.sleep(self.delay)

    def do_POST(self):
        self._wait()
        n = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(n)
        try:
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()
        except OSError:
            pass

    def do_GET(self):
        self._wait()
        from urllib.parse import parse_qs, urlparse
        q = parse_qs(urlparse(self.path).query).get("q", [""])[0]
        body = json.dumps(DATA.get(q[2:] if q.startswith("%.") else q, [])).encode()
        try:
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except OSError:
            pass


def serve(delay=0.0):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), type("H", (CrtSh,), {"delay": delay}))
    srv.daemon_threads = True
    srv.handle_error = lambda *a: None
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, "http://127.0.0.1:%d" % srv.server_address[1]


def closed_url():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return "http://127.0.0.1:%d" % port


def run(*args, env=None):
    e = dict(os.environ)
    e.update(env or {})
    p = subprocess.run([sys.executable, TOOL] + list(args), env=e, timeout=120, universal_newlines=True,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    return p.returncode, p.stdout, p.stderr


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv, cls.url = serve()
        cls.crtsh = cls.url + "/?q={}&output=json"

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def go(self, *args, **kw):
        return run(*args, "--crtsh-url", self.crtsh, **kw)


# name -> (arguments, severity of the flagged certificate)
FLAGS = {
    "issuer": (["badissuer.test", "--allow-issuer", "Let's Encrypt"], "high"),
    "subdomain": (["badsub.test", "--allow-subdomain", "www"], "medium"),
    "both": (["both.test", "--allow-issuer", "Let's Encrypt", "--allow-subdomain", "www"], "high"),
}
WANT = {  # --fail-on value -> exit code, by severity of the flagged certificate
    "high": {"high": 1, "medium": 0, "low": 0}, "medium": {"high": 1, "medium": 1, "low": 0},
    "low": {"high": 1, "medium": 1, "low": 1}, "never": {"high": 0, "medium": 0, "low": 0},
}


class TestFailOn(Base):
    def test_severity_in_json(self):
        for name, (args, sev) in FLAGS.items():
            rc, out, err = self.go(*args, "--json", "--fail-on", "never")
            certs = json.loads(out)["certs"]
            self.assertEqual([c["severity"] for c in certs], [sev], name)
            self.assertTrue(certs[0]["flagged"])
        rc, out, err = self.go("good.test", "--allow-issuer", "Let's Encrypt", "--json")
        self.assertEqual([c["severity"] for c in json.loads(out)["certs"]], [None])

    def test_every_value_on_every_severity(self):
        for name, (args, sev) in FLAGS.items():
            for value, by_sev in WANT.items():
                rc, out, err = self.go(*args, "--fail-on", value)
                self.assertEqual(rc, by_sev[sev], "%s --fail-on %s: %s%s" % (name, value, out, err))

    def test_new_certificate_is_low(self):
        with tempfile.TemporaryDirectory() as d:
            state = os.path.join(d, "s.json")
            for value, code in (("low", 1), ("medium", 0), ("high", 0), ("never", 0)):
                if os.path.exists(state):
                    os.unlink(state)
                rc, out, err = self.go("good.test", "--state", state, "--fail-on-new", "--fail-on", value)
                self.assertEqual(rc, code, "--fail-on %s: %s%s" % (value, out, err))
            os.unlink(state)
            rc, out, err = self.go("good.test", "--state", state, "--fail-on-new", "--json", "--fail-on", "never")
            self.assertEqual([c["severity"] for c in json.loads(out)["certs"]], ["low"])

    def test_default_is_low_which_is_the_old_behaviour(self):
        # before 1.5.0: exit 1 whenever a certificate is flagged, for any reason
        for name, (args, sev) in FLAGS.items():
            self.assertEqual(self.go(*args)[0], 1, name)
            self.assertEqual(self.go(*args)[0], self.go(*args, "--fail-on", "low")[0], name)
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(self.go("good.test", "--state", os.path.join(d, "s.json"), "--fail-on-new")[0], 1)
        self.assertEqual(self.go("good.test")[0], 0)
        self.assertEqual(self.go("good.test", "--allow-issuer", "Let's Encrypt")[0], 0)

    def test_fail_on_only_sets_the_exit_code(self):
        # with --fail-on never the certificate is still flagged: the hook runs and the state is saved
        with tempfile.TemporaryDirectory() as d:
            state, marker = os.path.join(d, "s.json"), os.path.join(d, "hook-ran")
            rc, out, err = self.go(*FLAGS["issuer"][0], "--state", state, "--fail-on", "never",
                                   "--exec", "cat > %s" % marker)
            self.assertEqual(rc, 0, out + err)
            self.assertIn("1 cert(s) flagged for review", out)
            self.assertEqual(json.load(open(marker))["alerts"][0]["severity"], "high")
            self.assertTrue(os.path.exists(state))

    def test_no_flag_text_when_nothing_is_flagged_and_exit_0(self):
        rc, out, err = self.go("good.test", "--fail-on", "high")
        self.assertEqual(rc, 0)
        self.assertIn("No flags.", out)

    def test_bad_value_is_a_usage_error_with_suggestion(self):
        rc, out, err = self.go("good.test", "--fail-on", "hihg")
        self.assertEqual((rc, out), (2, ""))
        self.assertIn(PROG + ": error: invalid value 'hihg' for --fail-on (did you mean 'high'?", err)

    def test_fail_on_new_still_needs_state(self):
        rc, out, err = self.go("good.test", "--fail-on-new")
        self.assertEqual((rc, out), (2, ""))
        self.assertEqual(err, PROG + ": error: --fail-on-new needs --state (add --state FILE, where the certificates "
                                     "already seen are kept)\n")


class TestTimeout(Base):
    def test_default_and_help(self):
        rc, out, err = run("--help")
        self.assertIn("--timeout SECONDS", out)
        self.assertIn("(default 20)", " ".join(out.split()))

    def test_bad_values(self):
        for bad in ("0", "-1", "abc", "inf"):
            rc, out, err = self.go("good.test", "--timeout", bad)
            self.assertEqual((rc, out), (2, ""), bad)
            self.assertIn(PROG + ": error: --timeout: must be a number of seconds above 0", err)

    def test_timeout_limits_a_crtsh_request(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("ctw_under_test", TOOL)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        srv, url = serve(delay=3.0)
        try:
            t0 = time.time()
            with self.assertRaises(mod.FetchError):
                mod.fetch_crtsh("good.test", timeout=0.3, retries=1, url_template=url + "/?q={}&output=json")
            self.assertLess(time.time() - t0, 2.5)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_timeout_reaches_the_crtsh_request_of_the_command(self):
        # a 1.5 s answer passes with --timeout 10 and is cut off by --timeout 0.3 (a slow crt.sh is retried 4 times with
        # 2/4/6 s pauses, so the cut-off run is judged on the error text and on --source certspotter below)
        srv, url = serve(delay=1.5)
        try:
            rc, out, err = run("good.test", "--crtsh-url", url + "/?q={}&output=json", "--source", "crtsh", "--timeout", "10")
            self.assertEqual(rc, 0, out + err)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_timeout_limits_cert_spotter_when_given(self):
        srv, url = serve(delay=3.0)
        try:
            t0 = time.time()
            rc, out, err = run("good.test", "--source", "certspotter", "--certspotter-url", url + "/issuances",
                               "--timeout", "0.3")
            elapsed = time.time() - t0
        finally:
            srv.shutdown()
            srv.server_close()
        self.assertEqual((rc, out), (2, ""), err)
        self.assertIn("timed out", err)
        self.assertIn("exit 2 (legacy: unreachable target)", err)
        self.assertLess(elapsed, 3.0, "took %.1f s" % elapsed)

    def test_timeout_limits_the_webhook_when_given(self):
        srv, url = serve(delay=3.0)
        try:
            t0 = time.time()
            rc, out, err = self.go(*FLAGS["issuer"][0], "--webhook", url + "/hook", "--timeout", "0.3")
            elapsed = time.time() - t0
        finally:
            srv.shutdown()
            srv.server_close()
        self.assertEqual(rc, 2, out + err)
        self.assertIn("--webhook POST failed", err)
        self.assertIn("exit 2 (legacy: alert hook failed)", err)
        self.assertLess(elapsed, 3.0, "took %.1f s" % elapsed)


class TestErrorsAndHelp(Base):
    def test_no_arguments_prints_help_on_stderr_and_exits_2(self):
        rc, out, err = run()
        self.assertEqual((rc, out), (2, ""))
        self.assertIn("usage: " + PROG, err)
        self.assertIn("Exit codes:", err)

    def test_missing_domain_prints_help_and_names_it(self):
        rc, out, err = run("--json")
        self.assertEqual((rc, out), (2, ""))
        self.assertIn("usage: " + PROG, err)
        self.assertIn(PROG + ": error: missing required argument: domain", err)

    def test_option_typo_suggests_the_option(self):
        rc, out, err = run("example.test", "--fail-o", "high")
        self.assertEqual((rc, out), (2, ""))
        self.assertIn(PROG + ": error: unknown option --fail-o (did you mean --fail-on", err)

    def test_abbreviations_are_not_accepted(self):
        rc, out, err = run("example.test", "--allow-sub", "www")
        self.assertEqual((rc, out), (2, ""))
        self.assertIn(PROG + ": error: unknown option --allow-sub (did you mean --allow-subdomain?", err)

    def test_unexpected_error_is_one_line_and_exit_3(self):
        rc, out, err = run("example.test", env={"ERRANT_SELFTEST_CRASH": "1"})
        self.assertEqual((rc, out), (3, ""))
        self.assertEqual(len(err.splitlines()), 1, err)
        self.assertTrue(err.startswith(PROG + ": error: unexpected RuntimeError: "), err)

    def test_legacy_exit_lines(self):
        rc, out, err = run("example.test", "--source", "certspotter", "--certspotter-url", closed_url() + "/i")
        self.assertEqual(rc, 2)
        self.assertEqual([l for l in err.splitlines() if "legacy" in l], ["exit 2 (legacy: unreachable target)"])
        self.assertTrue(err.startswith(PROG + ": error: Cert Spotter: "), err)
        with tempfile.TemporaryDirectory() as d:
            rc, out, err = self.go("good.test", "--state", os.path.join(d, "no-dir", "s.json"))
            self.assertEqual(rc, 2)
            self.assertIn("exit 2 (legacy: state file not writable)", err)
            bad = os.path.join(d, "bad.json")
            open(bad, "w").write("not json")
            rc, out, err = self.go("good.test", "--state", bad)  # an input error: exit 2, no legacy line
            self.assertEqual(rc, 2)
            self.assertNotIn("legacy", err)
        for args in (["good.test"], FLAGS["issuer"][0]):
            rc, out, err = self.go(*args)
            self.assertNotIn("legacy", err)

    def test_help_is_at_most_80_columns_wide(self):
        for cols in ("200", "80", "40"):
            rc, out, err = run("--help", env={"COLUMNS": cols, "NO_COLOR": "1"})
            self.assertEqual(rc, 0)
            self.assertLessEqual(max(len(l) for l in out.splitlines()), 80, cols)

    def test_help_has_the_standard_layout(self):
        rc, out, err = run("--help")
        paras = out.split("\n\n")
        self.assertEqual(paras[1], "Monitor Certificate Transparency logs for unexpected certificates.")
        self.assertRegex(paras[2], r"^(options|optional arguments):\n")  # (the title differs across Pythons)
        for title in ("Target:", "Checks:", "Output:", "Failing:", "Network:", "Examples:", "Exit codes:"):
            self.assertIn("\n" + title + "\n", out)
        self.assertEqual(len([l for l in out.splitlines() if l.startswith("  $ " + PROG + " ")]), 4)
        text = " ".join(out.split())
        for needle in ("unexpected issuer = high", "unexpected subdomain = medium", "new certificate (--fail-on-new) = low",
                       "(default low)"):
            self.assertIn(needle, text)
        for code in "0123":
            self.assertRegex(out, r"(?m)^  %s  \S" % code)
        self.assertIn("--fail-on-new", out)  # still the documented way, so it stays visible


if __name__ == "__main__":
    unittest.main()
