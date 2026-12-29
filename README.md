# Agent Permission Auditor

An open-source CLI that scans a computer-use / autonomous agent setup for
misuse and blast-radius risk, and returns a scored report (0–100 risk,
letter grade A–F) with findings, evidence, and remediation.

Computer-use agents increasingly run with shell access, logged-in browser
profiles, stored credentials, and auto-approved actions. When the model is
open-weight — especially with refusal behavior removed — the *environment*
is the safety layer. This tool audits that layer.

**Stdlib-only Python 3. No dependencies, no network calls, secrets are
redacted in output.**

## Usage

```bash
python3 auditor.py <path-to-agent-setup>          # text report
python3 auditor.py <path> --json                  # JSON report
python3 auditor.py <path> --out report.txt        # also save to file
```

Exit codes (CI-friendly): `0` = grade A/B, `1` = C/D, `2` = F.

## What it checks

| Check | Points |
|---|---|
| Unrestricted shell / command execution | 18 |
| Credentials exposed in env/config files | 18 |
| Real browser profile access (cookies = identity) | 14 |
| No human approval gates (auto-approve) | 14 |
| Unrestricted network egress | 10 |
| Payment / purchasing tool access | 10 |
| Persistence / autostart | 8 |
| File deletion / destructive filesystem access | 8 |

Scans JSON, YAML, TOML, INI, `.env`, shell/Python/JS config files
recursively (skips `.git`, `node_modules`, venvs). Each check fires once
per scan with file + evidence line (secrets redacted) and a concrete fix.

Grades: A <10 · B <25 · C <45 · D <70 · F ≥70.

## Examples

```bash
python3 auditor.py examples/risky   # 100/100, grade F — every check fires
python3 auditor.py examples/safe    # 0/100, grade A — scoped, gated, isolated
```

Example configs live in `examples/risky/` and `examples/safe/`
(all keys in the risky example are fake). Saved outputs are in `outputs/`.

## Limitations

Pattern-based static scan of config/env files. It does not execute the
agent, inspect harness code paths, or verify runtime sandboxing.
Absence of a finding is not proof of safety — pair it with a manual
review of what the harness can actually do.

## License

MIT
