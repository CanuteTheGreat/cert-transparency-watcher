# Changelog

All notable changes. Versions are git tags; each tag has a Forgejo release with checksums.

## 1.5.0 - 2026-12-29

- Command-line standard (Errant `docs/CLI-STANDARD.md`): `--help` now has the layout shared by all Errant tools: a
  one-line summary, option groups (Target, Checks, Output, Failing, Network), `Examples:` and one `Exit codes:` table,
  at most 80 columns wide.
- New `--fail-on {high,medium,low,never}` (default `low`): exit 1 when a flagged certificate has at least that
  severity. A certificate is flagged for an unexpected issuer (high), an unexpected subdomain (medium) or, with
  `--state --fail-on-new`, for being new (low); several reasons count as the highest. The default `low` is exactly the old
  behaviour (exit 1 when anything is flagged). `--fail-on` only sets the exit code: the report, the hooks (`--exec`,
  `--webhook`) and the `--state` file still use every flagged certificate. `--fail-on-new` is unchanged and still
  flags every new certificate.
- `--json`: every certificate has a new key `severity` (`high`, `medium`, `low` or `null` when it is not flagged).
- New `--timeout SECONDS` (default 20): the time one crt.sh request may take (this was fixed at 20 seconds). When you give
  it, it also limits the Cert Spotter requests and the webhook POST, which keep 30 seconds otherwise.
- Errors use one style on stderr: `cert-transparency-watcher: error: <what happened> (<what to do>)` (it was
  `ERROR: ...`), also for the unexpected-error line (exit 3, no traceback). A mistyped option or choice says
  `did you mean ...?`; options are no longer accepted as abbreviations.
- No arguments (or no domain) prints the help on stderr and exits 2.
- The legacy exit 2 (no CT source reachable, an alert hook failed, the `--state` file can't be written) now also
  prints one stderr line, `exit 2 (legacy: unreachable target)`, `exit 2 (legacy: alert hook failed)` or
  `exit 2 (legacy: state file not writable)`. Legacy codes are removed in the next major version, not before 2027-07-01.
- Option metavars in `--help` are shorter (`--allow-issuer SUBSTR`, `--allow-subdomain LABEL`, `--days N`).

## 1.4.0 - 2026-11-23

- Shared CLI contract across the Errant Solutions tools ([docs/CLI-CONTRACT.md](docs/CLI-CONTRACT.md)): exit 0 clean, 1 findings, 2 usage/input error, 3 unexpected runtime error (an uncaught exception used to be a traceback with exit 1). Exit codes this tool already documented for other cases are kept and marked legacy in the README.
- New `--quiet` / `-q`: no stdout, exit code only (errors stay on stderr).
- `--json` now carries `schema_version` (1), `tool` and `exit_code` next to the existing keys (nothing removed or renamed).
- The JSON Schema of the `--json` output is in `schema/`; contract tests (exit codes, JSON against the schema, quiet, stderr) run on every push, and the push trigger now covers every branch.

## 1.3.0 - 2026-10-20

- **`--allow-issuer-preset cloudflare`**: allows every CA Cloudflare issues edge certificates from
  (Cloudflare, Google Trust Services, Let's Encrypt, SSL.com / SSL Corporation). On a Cloudflare-proxied domain
  `--allow-issuer Cloudflare` alone flagged Cloudflare's own certificates from Google Trust Services
  (e.g. `CN=WE1`) or Let's Encrypt as an unexpected issuer and exited 1.
- When `--allow-issuer` names Cloudflare without the preset and a certificate from one of Cloudflare's other CAs
  is flagged, the text report says so and points at the preset.
- `--help` and README explain how issuer substrings are matched and why Cloudflare needs more than one.

## 1.2.1 - 2026-10-17

- A wildcard certificate is its own subdomain label (`*`, or `*.dev` for `*.dev.example.com`) instead of counting as the apex: with `--allow-subdomain @` a new `*.example.com` certificate (valid for every subdomain) used to pass unflagged. Allow it with `--allow-subdomain '*'`.
- Names in FQDN form (trailing dot) are matched like any other name.
- Tests: accuracy corpus (15 certificates with known verdicts: other CAs, forgotten hosts, wildcards, deeper names, unrelated SANs, precert duplicates, out-of-window and malformed rows), mutation testing (nightly), claims ledger.

## 1.2.0 - 2026-10-16

- **`--state FILE`**: remembers every certificate seen, so only certificates new since the last run are shown and
  flagged (no daily re-alerts from cron); `--fail-on-new` flags any new certificate even without allow lists.
- **Cert Spotter fallback** when crt.sh is down or slow (`--source auto|crtsh|certspotter`, `CERTSPOTTER_API_TOKEN`).
- **Alert hooks**: `--exec CMD` (JSON on stdin) and `--webhook URL` (JSON POST) when something is flagged; a failing
  hook exits 2 and leaves the state unchanged so the alert is retried.
- JSON output carries `source`, `new` per certificate and the tool version.
- Installable as a package: `pipx install git+https://git.canutethegreat.com/CanuteTheGreat/cert-transparency-watcher.git`
  puts a `cert-transparency-watcher` command on PATH (pyproject.toml, MIT license metadata).
- `--version` flag.
- Exit codes follow the shared convention: 0 = clean, 1 = findings at/above the gate, 2 = error or bad usage.
- Every tag now publishes a Forgejo release with this changelog, the wheel, the sdist and SHA256SUMS.
- CI installs the package with pip in a clean venv and checks `--version`/`--help` on every push.

## 1.1.0 - 2026-10-16

- --json now exits 1 when something is flagged; dedupe precerts; add CI tests

## 1.0.0 - 2026-09-16

- First public release.
