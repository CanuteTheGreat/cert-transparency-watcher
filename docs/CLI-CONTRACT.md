# CLI contract (Errant Solutions free tools, contract version 1)

Generated from errant-solutions-web `ci/tools.json` by `ci/gen_docs.py`; do not edit by hand (the check in CI is red when it
differs). The standard behind it: errant-solutions-web `docs/CLI-STANDARD.md`.

All Errant Solutions command-line tools follow the same contract, so they can be dropped
into CI pipelines and cron jobs the same way.

## Exit codes

| Code | Meaning |
|------|---------|
| 0 | Clean: nothing at or above the failure threshold (or, for a verifier, the check passed). |
| 1 | Findings: at least one finding at or above the failure threshold (or the check failed). |
| 2 | Usage or input error: bad or missing arguments, a file that does not exist or cannot be read or parsed. |
| 3 | Runtime or network error: a target could not be reached, a DNS/API call failed, a required system tool is missing, an unexpected error. |

A tool that used another code for one of these cases before the contract existed keeps that code, so
scripts do not break; it prints one stderr line (`exit 2 (legacy: unreachable target)`) when it uses it, and the
legacy code is removed in the next major version of the tool (not before 2027-07-01). Such differences are listed
under the tool's name below and in its README under "Exit codes".

## Output

- `--json` writes exactly one JSON document to stdout and nothing else. The top level is an
  object with these keys, always present: `schema_version` (integer, currently `1`), `tool`
  (the command name), `version` (the tool's own version) and `exit_code` (the code the process
  will exit with). Everything else is tool-specific and only ever gains new keys within one
  `schema_version`; a removed or renamed key bumps `schema_version`.
- `--quiet` / `-q` writes nothing to stdout (no report, no JSON); only the exit code and any
  errors on stderr remain. Files requested explicitly (for example `--html FILE`) are still
  written.
- Errors and warnings go to stderr, never to stdout, also with `--json`. Every error line is
  `<command>: error: <what happened> (<what to do>)`.
- The JSON Schema for each tool's `--json` output is `schema/<tool>.schema.json` in the
  repository, and is checked by the test suite on every push.

## cert-transparency-watcher

| Code | Meaning here |
|------|--------------|
| 0 | nothing flagged at or above --fail-on (default: nothing flagged) |
| 1 | a certificate is flagged at or above --fail-on |
| 2 | usage or input error; also (legacy) no CT source could be queried or parsed, an alert hook failed or the --state file cannot be written |
| 3 | unexpected error |

`--fail-on high|medium|low|never` (default `low`).

`--timeout SECONDS` limits each network request.

A target that cannot be reached exits 2 (legacy: this was always 2, so it stays 2 for existing scripts; stderr shows `exit 2 (legacy: unreachable target)`; it becomes 3 in the next major version, not before 2027-07-01).

`--json` top-level keys: `schema_version`, `tool`, `version`, `exit_code`, `domain`, `source`, `days`, `flagged`,
`new` (a count with `--state`, otherwise `null`), `certs`.

```
$ cert-transparency-watcher example.com --allow-issuer "Let's Encrypt" --json
{"schema_version": 1, "tool": "cert-transparency-watcher", "version": "1.4.0", "exit_code": 0, ...}
$ cert-transparency-watcher example.com --allow-issuer "Let's Encrypt" --quiet; echo $?
1
```
