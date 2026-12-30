#!/usr/bin/env python3
"""
cert-transparency-watcher: catch rogue or unexpected TLS certificates before they catch you.

Queries the public Certificate Transparency logs (crt.sh, falling back to Cert Spotter) for a domain and every
name under it and flags unexpected issuers, unexpected subdomains and, with --state, new certificates. What it
flags, how --fail-on rates a flagged certificate, the exit codes and the options are in README.md and `--help`.
"""
__version__ = "1.5.0"

import argparse
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone

CRTSH_URL = "https://crt.sh/?q={}&output=json"
CERTSPOTTER_URL = "https://api.certspotter.com/v1/issuances"
UA = "cert-transparency-watcher/%s (+https://errant.solutions)" % __version__

# --allow-issuer-preset NAME: every CA a provider issues your certificates from, as --allow-issuer
# substrings. Cloudflare's edge certificates (Universal, Advanced, Total TLS) come from Let's Encrypt,
# Google Trust Services or SSL.com, and Cloudflare picks (and switches) the CA itself, see
# https://developers.cloudflare.com/ssl/reference/certificate-authorities/ . In CT logs those issuers
# read e.g. "C=US, O=Google Trust Services, CN=WE1", "C=US, O=Let's Encrypt, CN=E7" and
# "C=US, O=SSL Corporation, CN=Cloudflare TLS Issuing ECC CA 4"; older ones
# "C=US, O=Cloudflare, Inc., CN=Cloudflare Inc ECC CA-3".
ISSUER_PRESETS = {
    "cloudflare": ("Cloudflare", "Google Trust Services", "Let's Encrypt", "SSL Corporation", "SSL.com"),
}


class FetchError(Exception):
    pass


def _get(url, timeout, headers=None):
    req = urllib.request.Request(url, headers=dict({"User-Agent": UA}, **(headers or {})))
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", errors="replace")


def fetch_crtsh(domain, timeout=20, retries=4, url_template=CRTSH_URL, sleep=time.sleep):
    url = url_template.format(urllib.parse.quote("%.{}".format(domain)))
    raw, last_err = "", None
    for attempt in range(retries):
        try:
            raw = _get(url, timeout)
            if raw.strip():
                break
        except (urllib.error.URLError, OSError) as e:
            # OSError also covers raw socket resets/timeouts mid-read, which
            # urllib does not always wrap in URLError.
            last_err = e
        if attempt < retries - 1:
            sleep(2 * (attempt + 1))  # crt.sh is a free community service and rate-limits/502s under load
    if not raw.strip():
        if last_err:
            raise FetchError("could not reach crt.sh after {} attempts: {}".format(retries, last_err))
        return []
    # crt.sh sometimes returns concatenated JSON objects instead of a clean array under load
    try:
        return json.loads(raw)
    except ValueError:
        try:
            return json.loads("[" + raw.replace("}{", "},{") + "]")
        except ValueError:
            raise FetchError("could not parse crt.sh response")


def fetch_certspotter(domain, url=CERTSPOTTER_URL, timeout=30, max_pages=20):
    """Cert Spotter's issuances API, mapped onto crt.sh's field names."""
    token = os.environ.get("CERTSPOTTER_API_TOKEN")
    headers = {"Authorization": "Bearer " + token} if token else {}
    out, after = [], None
    for _ in range(max_pages):
        q = {"domain": domain, "include_subdomains": "true", "expand": ["dns_names", "issuer"]}
        if after:
            q["after"] = after
        try:
            data = json.loads(_get(url + "?" + urllib.parse.urlencode(q, doseq=True), timeout, headers))
        except (urllib.error.URLError, OSError, ValueError) as e:
            raise FetchError("Cert Spotter: {}".format(e))
        if not data:
            break
        for e in data:
            issuer = e.get("issuer") or {}
            out.append({"id": e.get("id"), "issuer_name": issuer.get("name") or issuer.get("friendly_name") or "unknown",
                        "name_value": "\n".join(e.get("dns_names") or []),
                        "not_before": (e.get("not_before") or "").replace("Z", ""),
                        "serial_number": e.get("tbs_sha256") or e.get("cert_sha256") or e.get("id")})
        after = data[-1].get("id")
    return out


def fetch_certs(domain, source, crtsh_url, certspotter_url, crtsh_timeout=20, certspotter_timeout=30):
    """Returns (entries, source used). auto = crt.sh first, Cert Spotter if crt.sh fails."""
    errors = []
    if source in ("auto", "crtsh"):
        try:
            return fetch_crtsh(domain, timeout=crtsh_timeout, url_template=crtsh_url), "crt.sh"
        except FetchError as e:
            errors.append(str(e))
            if source == "crtsh":
                raise
    try:
        return fetch_certspotter(domain, certspotter_url, timeout=certspotter_timeout), "Cert Spotter"
    except FetchError as e:
        errors.append(str(e))
    raise FetchError("; ".join(errors))


def extract_subdomain(name_value, domain):
    """'www.example.com' -> 'www', 'example.com' -> '@', '*.example.com' -> '*' (a wildcard is
    valid for every subdomain, so it is its own label, never the apex), '*.dev.example.com' ->
    '*.dev'; names outside the domain -> None."""
    name_value = name_value.strip().lower().rstrip(".")
    if name_value == domain:
        return "@"
    if name_value == "*." + domain:
        return "*"
    if name_value.endswith("." + domain):
        return name_value[: -(len(domain) + 1)]
    return None  # unrelated name in SAN list (e.g. multi-domain cert)


def issuer_allowed(issuer, allow):
    return any(a.lower() in issuer.lower() for a in allow)


def cloudflare_hint(args, alerts):
    """Issuers among the alerts that were flagged only because Cloudflare was allowed by name
    (--allow-issuer Cloudflare) instead of with --allow-issuer-preset cloudflare."""
    if "cloudflare" in args.allow_issuer_preset or not any("cloudflare" in a.lower() for a in args.allow_issuer):
        return []
    return sorted({r["issuer"] for r in alerts
                   if r["issuer_flagged"] and issuer_allowed(r["issuer"], ISSUER_PRESETS["cloudflare"])})


def cert_key(issuer, serial, names):
    return "{}|{}".format(issuer.strip().lower(), str(serial or ",".join(sorted(names))).lower())


def load_state(path, domain):
    try:
        with open(path) as f:
            data = json.load(f)
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as e:
        raise FetchError("can't read --state {}: {}".format(path, e))
    return (data.get("domains") or {}).get(domain, {})


def save_state(path, domain, seen):
    try:
        with open(path) as f:
            data = json.load(f)
    except (OSError, ValueError):
        data = {}
    data.setdefault("domains", {})[domain] = seen
    data["version"] = 1
    d = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".ct-state-")
    with os.fdopen(fd, "w") as f:
        json.dump(data, f, indent=1, sort_keys=True)
    os.replace(tmp, path)


def run_hooks(args, payload, webhook_timeout=30):
    body = json.dumps(payload, indent=2)
    if args.exec_cmd:
        env = dict(os.environ, CTW_DOMAIN=payload["domain"], CTW_ALERTS=str(len(payload["alerts"])))
        p = subprocess.run(args.exec_cmd, shell=True, input=body, universal_newlines=True, env=env,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if p.returncode != 0:
            raise FetchError("--exec command exited {}: {}".format(p.returncode, (p.stderr or "").strip()[-300:]))
    if args.webhook:
        req = urllib.request.Request(args.webhook, data=body.encode(), method="POST",
                                     headers={"Content-Type": "application/json", "User-Agent": UA})
        try:
            with urllib.request.urlopen(req, timeout=webhook_timeout) as r:
                r.read()
        except (urllib.error.URLError, OSError) as e:
            raise FetchError("--webhook POST failed: {}".format(e))


ERRANT_CLI_INFO = {  # read by ci/gen_tools_table.py and ci/conformance.py (docs/CLI-STANDARD.md)
    "network": True,
    "unreachable_exit": 2,
    "fail_on_aliases": {},
    "legacy_flags": [],
    "no_fail_on": None,
}

# severity of a flagged certificate, for --fail-on (the highest of its reasons)
SEVERITY_ISSUER, SEVERITY_SUBDOMAIN, SEVERITY_NEW = "high", "medium", "low"

EXAMPLES = """\
Examples:
  $ cert-transparency-watcher example.com
  $ cert-transparency-watcher example.com --allow-issuer "Let's Encrypt"
  $ cert-transparency-watcher example.com --allow-subdomain www --days 90
  $ cert-transparency-watcher example.com --state ct.json --fail-on-new

Failing:
  A certificate is flagged for an issuer outside your allow list (high), a
  subdomain outside your allow list (medium) or, with --state --fail-on-new,
  for being new (low); several reasons count as the highest. The default (low)
  exits 1 when anything is flagged, as before --fail-on existed. --fail-on
  only sets the exit code: hooks, --state and the report still use every
  flagged certificate.

Exit codes:
  0  nothing flagged at or above --fail-on (default: nothing flagged)
  1  a certificate is flagged at or above --fail-on
  2  usage or input error; also (legacy) no CT source could be queried or
     parsed, an alert hook failed or the --state file cannot be written
  3  unexpected error
"""


def build_parser():
    ap = ErrantParser(
        prog="cert-transparency-watcher",
        description="Monitor Certificate Transparency logs for unexpected certificates.",
        epilog=EXAMPLES)
    ap.add_argument("--version", action="version", version="%(prog)s " + __version__)
    tgt = ap.add_argument_group("Target")
    tgt.add_argument("domain", help="domain to watch, e.g. example.com (every name under it is included)")
    tgt.add_argument("--days", type=int, default=30, metavar="N", help="only show certs issued in the last N days (default 30)")
    tgt.add_argument("--source", choices=["auto", "crtsh", "certspotter"], default="auto",
                     help="CT data source (default: crt.sh, falling back to Cert Spotter)")
    tgt.add_argument("--state", metavar="FILE",
                     help="remember seen certificates here; only certificates new since the last run are flagged")
    chk = ap.add_argument_group("Checks")
    chk.add_argument("--allow-issuer", action="append", default=[], metavar="SUBSTR",
                     help="substring of an issuer CA name considered expected (repeatable), matched "
                          "case-insensitively against the whole issuer, e.g. 'C=US, O=Google Trust Services, CN=WE1'. "
                          "If omitted (and no --allow-issuer-preset), all issuers are reported without flagging. "
                          "A Cloudflare-proxied domain gets certificates from several CAs, so 'Cloudflare' alone "
                          "flags its Google Trust Services and Let's Encrypt ones: use --allow-issuer-preset cloudflare.")
    chk.add_argument("--allow-issuer-preset", action="append", default=[], choices=sorted(ISSUER_PRESETS),
                     metavar="NAME",
                     help="allow every CA a provider issues your certificates from (repeatable). "
                          "cloudflare: " + ", ".join(ISSUER_PRESETS["cloudflare"]) + " (Cloudflare's Universal, "
                          "Advanced and Total TLS certificates come from Let's Encrypt, Google Trust Services or "
                          "SSL.com, and Cloudflare switches between them).")
    chk.add_argument("--allow-subdomain", action="append", default=[], metavar="LABEL",
                     help="subdomain label considered expected, e.g. 'www' or 'mail' (repeatable). "
                          "'@' means the bare domain, '*' a wildcard certificate for every subdomain ('*.dev' for "
                          "*.dev.<domain>). If omitted, all subdomains are reported without flagging.")
    out = ap.add_argument_group("Output")
    out.add_argument("--json", action="store_true", help="print one JSON document instead of text")
    out.add_argument("-q", "--quiet", action="store_true",
                     help="print nothing on stdout; the exit code (and errors on stderr) are the result")
    out.add_argument("--exec", dest="exec_cmd", metavar="CMD",
                     help="run CMD (shell) when something is flagged; the alert JSON is on stdin, "
                          "CTW_DOMAIN/CTW_ALERTS in the environment")
    out.add_argument("--webhook", metavar="URL", help="POST the alert JSON to URL when something is flagged")
    fail = ap.add_argument_group("Failing")
    errant_add_fail_on(fail, "low", ERRANT_CLI_INFO["fail_on_aliases"],
                       what="a flagged certificate", extra="Severity: unexpected issuer = high, unexpected "
                       "subdomain = medium, new certificate (--fail-on-new) = low.")
    fail.add_argument("--fail-on-new", action="store_true",
                      help="with --state: treat every new certificate as flagged (severity low), even without allow lists")
    net = ap.add_argument_group("Network")
    errant_add_timeout(net, 20.0, what="a crt.sh request (and, when given, a Cert Spotter or webhook request: those default to 30)")
    net.add_argument("--crtsh-url", default=CRTSH_URL, metavar="TEMPLATE",
                     help="crt.sh-compatible JSON endpoint, '{}' is replaced by the query "
                          "(default: %(default)s); for a mirror or a local test server")
    net.add_argument("--certspotter-url", default=CERTSPOTTER_URL, metavar="URL",
                     help="Cert Spotter issuances endpoint (default: %(default)s; CERTSPOTTER_API_TOKEN is sent if set)")
    return ap


# BEGIN errant_cli
# Shared command-line block of the Errant Solutions free tools (stdlib only; tested on Python 3.7 to 3.14).
# Source of truth: errant-solutions-web/ci/errant_cli.py. It is vendored between the BEGIN/END markers
# into every single-file tool by ci/sync-errant-cli.py: do not edit the copy in a tool, edit the source
# and run the sync. Standard: errant-solutions-web/docs/CLI-STANDARD.md.
import argparse as _ec_argparse
import difflib as _ec_difflib
import os as _ec_os
import re as _ec_re
import shutil as _ec_shutil
import sys as _ec_sys
import textwrap as _ec_textwrap

ERRANT_CLI_VERSION = 1
ERRANT_HELP_COLUMNS = 80
ERRANT_FAIL_ON = ("high", "medium", "low", "never")


def errant_error(prog, what, todo):
    """The one error style: `<command>: error: <what> (<what to do>)` on stderr. Returns the line."""
    line = "%s: error: %s (%s)" % (prog, what, todo)
    print(line, file=_ec_sys.stderr)
    return line


def errant_selftest():
    """Call first thing in main(): ERRANT_SELFTEST_CRASH=1 forces an unexpected error, so exit code 3 is testable."""
    if _ec_os.environ.get("ERRANT_SELFTEST_CRASH"):
        raise RuntimeError("forced by ERRANT_SELFTEST_CRASH")


def errant_unexpected(prog, exc):
    """The one line for an unexpected error (no traceback); returns the exit code 3."""
    errant_error(prog, "unexpected %s: %s" % (type(exc).__name__, exc),
                 "this is a bug in %s, please report it at https://errant.solutions/contact.html" % prog)
    return 3


def errant_legacy_exit(code, reason):
    """One stderr line for an exit code kept for existing scripts, e.g. `exit 2 (legacy: unreachable target)`."""
    print("exit %d (legacy: %s)" % (code, reason), file=_ec_sys.stderr)


def errant_positive_seconds(text):
    try:
        value = float(text)
    except ValueError:
        value = 0.0
    if not value > 0 or value != value or value == float("inf"):
        raise _ec_argparse.ArgumentTypeError("must be a number of seconds above 0, e.g. 10")
    return value


def errant_add_timeout(parser, default=10.0, what="each network request"):
    """`--timeout SECONDS` for every tool that talks to the network."""
    return parser.add_argument("--timeout", type=errant_positive_seconds, default=default, metavar="SECONDS",
                               help="give up on %s after SECONDS (default %g)" % (what, default))


def errant_add_fail_on(parser, default, aliases=None, what="a finding", extra=""):
    """The one `--fail-on` flag: high|medium|low|never. `aliases` maps a legacy value onto one of them
    (accepted, documented in --help, same exit code as before). Read it with errant_fail_on(args.fail_on, aliases)."""
    aliases = dict(aliases or {})
    note = ""
    if aliases:
        note = " Also accepted: %s." % ", ".join("%s (= %s)" % (k, v) for k, v in sorted(aliases.items()))
    return parser.add_argument(
        "--fail-on", choices=list(ERRANT_FAIL_ON) + sorted(aliases), default=default,
        metavar="{%s}" % ",".join(ERRANT_FAIL_ON),
        help="exit 1 when %s is at or above this severity; never = always exit 0 for findings "
             "(default %s).%s%s" % (what, default, note, (" " + extra) if extra else ""))


def errant_fail_on(value, aliases=None):
    """Map an accepted alias onto high|medium|low|never."""
    return (aliases or {}).get(value, value)


def errant_severity_reaches(severity, fail_on):
    """True when `severity` (high|medium|low, any case) is at or above the canonical `fail_on` threshold."""
    if fail_on == "never":
        return False
    order = {"low": 1, "medium": 2, "high": 3}
    return order.get(str(severity).lower(), 0) >= order[fail_on]


class ErrantFormatter(_ec_argparse.RawDescriptionHelpFormatter):
    """Help at most 80 columns wide, whatever the terminal says; description and epilog are wrapped per
    paragraph (a paragraph with an indented line, such as `Examples:` or `Exit codes:` blocks, is kept as written); a long {a,b,c} choice list is
    shown as the option's name in the usage and spelled out in its help text."""

    def __init__(self, prog, indent_increment=2, max_help_position=24, width=None):
        if width is None:
            width = min(_ec_shutil.get_terminal_size().columns, ERRANT_HELP_COLUMNS) - 2
        super().__init__(prog, indent_increment, max_help_position, width)

    def _fill_text(self, text, width, indent):
        out = []
        for para in _ec_re.split(r"\n\s*\n", text.strip("\n")):
            lines = para.split("\n")
            if lines[0][:1] in (" ", "\t", "$") or any(ln[:1] in (" ", "\t") for ln in lines[1:]):
                out.append("\n".join(indent + ln if ln.strip() else ln for ln in lines))
            else:
                out.append(_ec_textwrap.fill(" ".join(p.strip() for p in lines), max(width, 20), initial_indent=indent,
                                             subsequent_indent=indent, break_long_words=False, break_on_hyphens=False))
        return "\n\n".join(out)

    @staticmethod
    def _long_choices(action):
        return (action.metavar is None and action.choices is not None
                and len(",".join(str(c) for c in action.choices)) > 24)

    def _metavar_formatter(self, action, default_metavar):
        if self._long_choices(action):
            name = action.dest.upper() if action.option_strings else action.dest
            return lambda tuple_size: (name,) * tuple_size
        return super()._metavar_formatter(action, default_metavar)

    def _get_help_string(self, action):
        text = action.help or ""
        if self._long_choices(action):
            text += " (one of: %s)" % ", ".join(str(c) for c in action.choices)
        return text


class ErrantParser(_ec_argparse.ArgumentParser):
    """argparse with the Errant standard behaviour: no abbreviations, did-you-mean for flags and choices,
    help on stderr and exit 2 when nothing (or a required argument) is given, errors in the one style
    `<command>: error: <what> (<what to do>)`, exit code 2 for every usage error."""

    def __init__(self, *args, **kwargs):
        # no allow_abbrev=False: before Python 3.8 it also refuses `-n5` and `-vq`; _ec_check_flags rejects abbreviations itself
        kwargs.setdefault("formatter_class", ErrantFormatter)
        self._ec_help_on_empty = kwargs.pop("help_on_empty", True)
        super().__init__(*args, **kwargs)

    # -- helpers -------------------------------------------------------------------------------------------
    def _ec_flags(self):
        return sorted(f for a in self._actions if a.help != _ec_argparse.SUPPRESS for f in a.option_strings if f.startswith("--"))

    def _ec_known(self):
        return {f for a in self._actions for f in a.option_strings}

    def _ec_hint(self):
        return "run `%s --help`" % self.prog

    def fail(self, what, todo=None):
        """Usage error from tool code: `<command>: error: <what> (<todo>)`, exit 2."""
        errant_error(self.prog, what, todo or self._ec_hint())
        _ec_sys.exit(2)

    def _ec_check_flags(self, args):
        """Unknown flags are reported first (before a missing required argument hides them)."""
        known = self._ec_known()
        for tok in args:
            if tok == "--":
                return
            if not tok.startswith("-") or tok == "-" or _ec_re.match(r"^-\d", tok):
                continue
            name = tok.split("=", 1)[0] if tok.startswith("--") else tok[:2]
            if name in known:
                continue
            near = [f for f in self._ec_flags() if name.startswith("--") and f.startswith(name)][:3]  # an abbreviation
            near = near or _ec_difflib.get_close_matches(name, self._ec_flags(), n=2, cutoff=0.6)
            todo = ("did you mean %s? run `%s --help` for all options" % (" or ".join(near), self.prog)
                    if near else self._ec_hint() + " for the options")
            self.fail("unknown option %s" % name, todo)

    # -- argparse hooks ------------------------------------------------------------------------------------
    def parse_known_args(self, args=None, namespace=None):
        argv = list(_ec_sys.argv[1:] if args is None else args)
        if not argv and self._ec_help_on_empty and self.prefix_chars:
            self.print_help(_ec_sys.stderr)
            _ec_sys.exit(2)
        self._ec_check_flags(argv)
        return super().parse_known_args(argv, namespace)

    def error(self, message):
        m = _ec_re.match(r"the following arguments are required: (.*)$", message)
        if m:
            self.print_help(_ec_sys.stderr)
            print(file=_ec_sys.stderr)
            self.fail("missing required argument: %s" % m.group(1), "see the usage above")
        m = _ec_re.match(r"unrecognized arguments: (.*)$", message)
        if m:
            self.fail("unexpected argument %s" % m.group(1).split()[0], self._ec_hint())
        m = _ec_re.match(r"argument (.+?): invalid choice: '?(.*?)'? \(choose from (.*)\)$", message)
        if m:
            names, bad, shown = m.groups()
            choices = [c.strip().strip("'") for c in shown.split(", ")]
            near = _ec_difflib.get_close_matches(bad, choices, n=2, cutoff=0.5)
            near = near or [c for c in choices if c.lower() == bad.lower()]
            lead = "did you mean %s? " % " or ".join("'%s'" % n for n in near) if near else ""
            self.fail("invalid value '%s' for %s" % (bad, names.split("/")[0]),
                      "%schoose from %s" % (lead, ", ".join(choices)))
        m = _ec_re.match(r"argument (.+?): expected (one argument|at least one argument|\d+ arguments?)$", message)
        if m:
            self.fail("%s needs a value" % m.group(1).split("/")[0], "for example `%s %s VALUE`; %s"
                      % (self.prog, m.group(1).split("/")[0], self._ec_hint()))
        m = _ec_re.match(r"argument (.+?): invalid (int|float|\w+) value: '?(.*?)'?$", message)
        if m:
            kind = {"int": "a whole number", "float": "a number"}.get(m.group(2), "a " + m.group(2))
            self.fail("invalid value '%s' for %s" % (m.group(3), m.group(1).split("/")[0]), "expected " + kind)
        m = _ec_re.match(r"argument (.+?): (.*)$", message)
        if m:
            self.fail("%s: %s" % (m.group(1).split("/")[0], m.group(2)), self._ec_hint())
        self.fail(message, self._ec_hint())
# END errant_cli


def main(argv=None):
    """Entry point. Any unexpected exception is a runtime error (exit 3), never a bare traceback exit 1."""
    try:
        errant_selftest()
        return _main(argv)
    except Exception as exc:  # SystemExit (argparse usage errors, exit 2) is not an Exception
        return errant_unexpected("cert-transparency-watcher", exc)


def _main(argv=None):
    ap = build_parser()
    args = ap.parse_args(argv)
    prog = ap.prog
    fail_on = errant_fail_on(args.fail_on, ERRANT_CLI_INFO["fail_on_aliases"])
    if args.fail_on_new and not args.state:
        ap.fail("--fail-on-new needs --state", "add --state FILE, where the certificates already seen are kept")
    given = list(sys.argv[1:] if argv is None else argv)
    timeout_given = any(a == "--timeout" or a.startswith("--timeout=") for a in given)
    slow_timeout = args.timeout if timeout_given else 30  # Cert Spotter and the webhook: 30 s unless --timeout is given

    allow_issuers = list(args.allow_issuer)
    for preset in args.allow_issuer_preset:
        allow_issuers.extend(a for a in ISSUER_PRESETS[preset] if a not in allow_issuers)
    domain = args.domain.lower().strip().rstrip(".")
    try:
        seen = load_state(args.state, domain) if args.state else None
    except FetchError as e:
        errant_error(prog, str(e), "fix or delete the file, or give another --state path")
        return 2
    try:
        entries, source = fetch_certs(domain, args.source, args.crtsh_url, args.certspotter_url,
                                      crtsh_timeout=args.timeout, certspotter_timeout=slow_timeout)
    except FetchError as e:
        errant_error(prog, str(e), "check the network, or try --source certspotter or --crtsh-url")
        errant_legacy_exit(2, "unreachable target")
        return 2

    cutoff = datetime.now(timezone.utc) - timedelta(days=args.days)
    dedupe = set()  # crt.sh returns one row per log entry (precert + final cert)
    results = []
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    new_seen = dict(seen or {})
    for e in entries:
        try:
            ts = datetime.strptime((e.get("not_before") or "")[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
        except ValueError:
            continue
        if ts < cutoff:
            continue
        issuer = e.get("issuer_name", "unknown")
        names = {line.strip().lower() for line in (e.get("name_value") or "").splitlines() if line.strip()}
        key = cert_key(issuer, e.get("serial_number") or e.get("id"), names)
        if key in dedupe:
            continue
        dedupe.add(key)
        subs = {s for s in (extract_subdomain(n, domain) for n in names) if s is not None}
        issuer_flagged = bool(allow_issuers) and not issuer_allowed(issuer, allow_issuers)
        unexpected = set()
        if args.allow_subdomain:
            allowed = {a.lower() for a in args.allow_subdomain}
            unexpected = {s for s in subs if s not in allowed}
        is_new = seen is None or key not in seen
        new_seen.setdefault(key, now_iso)
        flagged = bool(issuer_flagged or unexpected or (args.fail_on_new and is_new))
        severity = (SEVERITY_ISSUER if issuer_flagged else SEVERITY_SUBDOMAIN if unexpected else SEVERITY_NEW) \
            if flagged and is_new else None
        results.append({"id": e.get("id"), "issued": e.get("not_before"), "issuer": issuer, "names": sorted(names),
                        "subdomains": sorted(subs), "issuer_flagged": issuer_flagged,
                        "unexpected_subdomains": sorted(unexpected), "new": is_new,
                        "flagged": flagged and is_new, "severity": severity})

    results.sort(key=lambda r: r["issued"] or "", reverse=True)
    alerts = [r for r in results if r["flagged"]]
    payload = {"domain": domain, "source": source, "days": args.days, "alerts": alerts}

    if alerts and (args.exec_cmd or args.webhook):
        try:
            run_hooks(args, payload, slow_timeout)
        except FetchError as e:
            errant_error(prog, str(e), "fix the hook; the state was not updated, so the next run alerts again")
            errant_legacy_exit(2, "alert hook failed")
            return 2
    if args.state:
        try:
            save_state(args.state, domain, new_seen)
        except OSError as e:
            errant_error(prog, "can't write --state {}: {}".format(args.state, e), "check that the directory exists and is writable")
            errant_legacy_exit(2, "state file not writable")
            return 2

    code = 1 if any(errant_severity_reaches(r["severity"], fail_on) for r in alerts) else 0
    if args.quiet:
        return code
    if args.json:
        print(json.dumps({"schema_version": 1, "tool": "cert-transparency-watcher", "version": __version__,
                          "exit_code": code, "domain": domain, "source": source, "days": args.days,
                          "flagged": len(alerts), "new": sum(1 for r in results if r["new"]) if args.state else None,
                          "certs": results}, indent=2))
        return code

    shown = [r for r in results if r["new"]] if args.state else results
    label = " new since the last run" if args.state else ""
    print("cert-transparency-watcher: {} — {} cert(s){} in the last {} day(s) (source: {})\n".format(
        domain, len(shown), label, args.days, source))
    for r in shown:
        reasons = []
        if r["issuer_flagged"]:
            reasons.append("unexpected issuer: {}".format(r["issuer"]))
        if r["unexpected_subdomains"]:
            reasons.append("unexpected subdomain(s): {}".format(", ".join(r["unexpected_subdomains"])))
        if args.fail_on_new and r["new"] and not reasons:
            reasons.append("new certificate")
        marker = ("  ⚠️  " + " | ".join(reasons)) if reasons and r["flagged"] else ""
        print("[{}] issuer={}".format(r["issued"], r["issuer"]))
        print("    names: {}{}".format(", ".join(r["names"]), marker))
    print()
    if alerts:
        print("⚠️  {} cert(s) flagged for review. Not necessarily malicious — could be a new".format(len(alerts)))
        print("    provider, a forgotten subdomain, or a legit CA you haven't allowlisted yet.")
        print("    But worth a look: unexpected certs are the first sign of subdomain takeover")
        print("    or CA-level misissuance.")
        hint = cloudflare_hint(args, alerts)
        if hint:
            print("    Note: Cloudflare also issues its edge certificates from {}; on a Cloudflare-proxied".format(
                "; ".join(hint)))
            print("    domain use --allow-issuer-preset cloudflare instead of --allow-issuer Cloudflare.")
        return code
    print("No flags. (Note: flags only trigger if you passed --allow-issuer/--allow-subdomain"
          + ("/--fail-on-new" if args.state else "") + " —")
    print("without those, this just lists recent cert activity for review.)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
