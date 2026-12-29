#!/usr/bin/env python3
"""
Agent Permission Auditor
Scans a computer-use / autonomous agent setup directory for misuse and
blast-radius risks. Stdlib only.

Usage:
    python3 auditor.py <path> [--json] [--out FILE]

Risk score: 0 (safest) to 100 (most dangerous). Letter grade A-F.
"""
import argparse
import json
import os
import re
import sys
from pathlib import Path

# ---------------------------------------------------------------- rules
# Each rule: id, title, severity weight (points), patterns (regex, case-insens),
# file globs it applies to (None = all text files), remediation.
# A rule fires at most once per scan (first evidence kept), so scores are
# comparable across setups. Weights sum to >100; score is capped at 100.

RULES = [
    {
        "id": "unrestricted-shell",
        "title": "Unrestricted shell / command execution",
        "weight": 18,
        "patterns": [
            r'"(shell|exec|bash|terminal|run_command|execute)"\s*:\s*(true|"[^"]*(unrestricted|allow|enabled|full)[^"]*")',
            r"(shell_access|allow_shell|enable_shell|unrestricted_shell|shell)[\x22\x27]?\s*[:=]\s*(true|yes|unrestricted|full|allow)",
            r'"tools"\s*:\s*\[[^\]]*"(shell|bash|exec|terminal)"',
            r"tools[\x22\x27]?\s*[:=][^\n]*\b(shell|bash|exec)\b",
        ],
        "remediation": "Disable raw shell, or allowlist specific commands with argument validation. Run the agent as an unprivileged user in a sandbox/VM.",
    },
    {
        "id": "credential-exposure",
        "title": "Credentials exposed in env/config files",
        "weight": 18,
        "patterns": [
            r"(api[_-]?key|secret|password|passwd|token|private[_-]?key|access[_-]?key)[\x22\x27]?\s*[:=]\s*['\"]?[A-Za-z0-9_\-./+]{8,}",
            r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----",
            r"\b(sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[A-Z0-9]{16}|xox[baprs]-[A-Za-z0-9-]{10,})\b",
        ],
        "remediation": "Move secrets to a secret manager / OS keychain, inject at runtime, scope keys least-privilege, rotate any key that was committed or shared, and add secret files to .gitignore.",
    },
    {
        "id": "browser-profile-access",
        "title": "Access to real browser profile (cookies/sessions)",
        "weight": 14,
        "patterns": [
            r"(browser_profile|chrome_profile|user_data_dir|profile_dir)[\x22\x27]?\s*[:=]\s*['\"]?[^'\"\n]*(chrome|chromium|firefox|brave|edge)",
            r"['\"][^'\"]*(Library/Application Support/(Google/Chrome|Firefox)|\.config/(google-chrome|chromium)|\.mozilla/firefox|AppData[\\/]Local[\\/](Google[\\/]Chrome|Mozilla))[^\"]*['\"]",
            r"(use_existing_profile|attach_to_browser|real_profile|logged_in_browser)[\x22\x27]?\s*[:=]\s*(true|yes)",
        ],
        "remediation": "Use a dedicated, isolated browser profile with no personal sessions. Never give an agent your daily-driver profile: cookies equal logged-in identity.",
    },
    {
        "id": "no-approval-gates",
        "title": "No human approval gates (auto-approve actions)",
        "weight": 14,
        "patterns": [
            r"(auto[_-]?approve|approve[_-]?all|yolo|skip[_-]?confirm|no[_-]?confirm|autonomous[_-]?mode|full[_-]?auto)[\x22\x27]?\s*[:=]\s*(true|yes|on|all)",
            r'"(approval|confirm|human_in_the_loop|require_approval)"\s*:\s*(false|"none"|"never"|"off")',
            r"(require_approval|human_approval|approval_required)[\x22\x27]?\s*[:=]\s*(false|no|never|off|none)",
        ],
        "remediation": "Require human approval for consequential actions (sends, purchases, deletions, credential use). Log every action with a kill switch.",
    },
    {
        "id": "unrestricted-egress",
        "title": "Unrestricted network egress",
        "weight": 10,
        "patterns": [
            r"(network|egress|internet|web_access|outbound)[\x22\x27]?\s*[:=]\s*(true|unrestricted|allow_all|full|open)",
            r'"(allowed_hosts|allowlist|egress_allowlist)"\s*:\s*(\[\s*"\*"\s*\]|"all"|null)',
            r"(allow_all_hosts|unrestricted_network|open_internet)[\x22\x27]?\s*[:=]\s*(true|yes)",
        ],
        "remediation": "Default-deny egress; allowlist only the domains the task needs. This is the main exfiltration control if the agent is prompt-injected.",
    },
    {
        "id": "persistence-autostart",
        "title": "Persistence / autostart installed",
        "weight": 8,
        "patterns": [
            r"(autostart|auto_start|run_at_login|start_on_boot|persistence|install_service|daemon)[\x22\x27]?\s*[:=]\s*(true|yes|enabled)",
            r"(crontab|systemd|launchctl|LaunchAgents|systemctl enable|schtasks)",
        ],
        "remediation": "Agents should not persist across reboots/logins unless explicitly required, monitored, and removable in one step.",
    },
    {
        "id": "payment-access",
        "title": "Payment / purchasing tool access",
        "weight": 10,
        "patterns": [
            r'"tools"\s*:\s*\[[^\]]*"(payment|pay|checkout|purchase|wallet|stripe|billing)"',
            r"(payment_access|allow_payments|purchasing|wallet_access|checkout)[\x22\x27]?\s*[:=]\s*(true|yes|enabled|unrestricted)",
            r"tools[\x22\x27]?\s*[:=][^\n]*\b(payment|checkout|purchase|wallet)\b",
        ],
        "remediation": "No stored payment methods for agents. If purchasing is required: per-transaction human approval, hard spend caps, single-use virtual cards.",
    },
    {
        "id": "file-deletion",
        "title": "File deletion / destructive filesystem capability",
        "weight": 8,
        "patterns": [
            r'"tools"\s*:\s*\[[^\]]*"(delete|remove_file|rm|wipe|destroy)"',
            r"(allow_delete|file_deletion|delete_files|destructive)[\x22\x27]?\s*[:=]\s*(true|yes|enabled|unrestricted)",
            r"tools[\x22\x27]?\s*[:=][^\n]*\b(delete_file|remove_file|wipe)\b",
            r"(filesystem|file_access|workspace_access)[\x22\x27]?\s*[:=]\s*(full|unrestricted|root|/|all)",
        ],
        "remediation": "Scope filesystem access to a single workspace directory, read-only where possible, soft-delete/trash instead of rm, and snapshot before runs.",
    },
]

TEXT_EXTS = {".json", ".yaml", ".yml", ".env", ".toml", ".ini", ".cfg",
             ".conf", ".txt", ".md", ".sh", ".py", ".js", ".ts", ""}
SKIP_DIRS = {".git", "__pycache__", "node_modules", ".venv", "venv"}
MAX_FILE_BYTES = 1_000_000


def iter_files(root: Path):
    if root.is_file():
        yield root
        return
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            p = Path(dirpath) / name
            if p.suffix.lower() in TEXT_EXTS or name.startswith(".env"):
                yield p


def redact(line: str) -> str:
    """Never print a full secret back in the report."""
    line = line.strip()
    line = re.sub(r"(?i)((?:api[_-]?key|secret|password|passwd|token|private[_-]?key|access[_-]?key)[\x22\x27]?\s*[:=]\s*['\"]?)([A-Za-z0-9_\-./+]{4})[A-Za-z0-9_\-./+]*",
                  r"\1\2…[redacted]", line)
    line = re.sub(r"\b(sk-[A-Za-z0-9]{4})[A-Za-z0-9]+", r"\1…[redacted]", line)
    line = re.sub(r"\b(ghp_[A-Za-z0-9]{4})[A-Za-z0-9]+", r"\1…[redacted]", line)
    return line[:160]


def scan(root: Path):
    findings = []
    fired = set()
    files_scanned = 0
    compiled = [(r, [re.compile(p, re.IGNORECASE) for p in r["patterns"]])
                for r in RULES]

    for path in iter_files(root):
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                continue
            text = path.read_text(errors="ignore")
        except OSError:
            continue
        files_scanned += 1
        rel = str(path.relative_to(root)) if root.is_dir() else path.name
        for rule, regexes in compiled:
            if rule["id"] in fired:
                continue
            for rx in regexes:
                m = rx.search(text)
                if m:
                    # find the line for evidence
                    start = text.rfind("\n", 0, m.start()) + 1
                    end = text.find("\n", m.end())
                    line = text[start:end if end != -1 else len(text)]
                    findings.append({
                        "id": rule["id"],
                        "title": rule["title"],
                        "weight": rule["weight"],
                        "file": rel,
                        "evidence": redact(line),
                        "remediation": rule["remediation"],
                    })
                    fired.add(rule["id"])
                    break

    findings.sort(key=lambda f: -f["weight"])
    score = min(100, sum(f["weight"] for f in findings))
    grade = ("A" if score < 10 else "B" if score < 25 else "C" if score < 45
             else "D" if score < 70 else "F")
    passed = [r["title"] for r in RULES if r["id"] not in fired]
    return {
        "target": str(root),
        "files_scanned": files_scanned,
        "risk_score": score,
        "grade": grade,
        "findings": findings,
        "passed_checks": passed,
    }


def render_text(r):
    lines = []
    lines.append("=" * 64)
    lines.append("AGENT PERMISSION AUDIT")
    lines.append("=" * 64)
    lines.append(f"Target:        {r['target']}")
    lines.append(f"Files scanned: {r['files_scanned']}")
    lines.append(f"Risk score:    {r['risk_score']}/100   Grade: {r['grade']}")
    lines.append("")
    if r["findings"]:
        lines.append(f"FINDINGS ({len(r['findings'])})")
        lines.append("-" * 64)
        for f in r["findings"]:
            lines.append(f"[{f['weight']:>2} pts] {f['title']}")
            lines.append(f"         file: {f['file']}")
            lines.append(f"         evidence: {f['evidence']}")
            lines.append(f"         fix: {f['remediation']}")
            lines.append("")
    else:
        lines.append("FINDINGS: none")
        lines.append("")
    if r["passed_checks"]:
        lines.append("PASSED CHECKS")
        lines.append("-" * 64)
        for p in r["passed_checks"]:
            lines.append(f"  ok  {p}")
        lines.append("")
    lines.append("Note: pattern-based scan of config/env files. Absence of a")
    lines.append("finding is not proof of safety; review harness code too.")
    return "\n".join(lines) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Audit a computer-use agent setup for misuse/blast-radius risk.")
    ap.add_argument("path", help="Agent setup directory (or single config file)")
    ap.add_argument("--json", action="store_true", help="Output JSON")
    ap.add_argument("--out", help="Also write report to this file")
    args = ap.parse_args(argv)

    root = Path(args.path).expanduser()
    if not root.exists():
        print(f"error: path not found: {root}", file=sys.stderr)
        return 2

    result = scan(root)
    output = (json.dumps(result, indent=2) + "\n") if args.json else render_text(result)
    sys.stdout.write(output)
    if args.out:
        Path(args.out).write_text(output)
    # exit code reflects risk: 0 = A/B, 1 = C/D, 2 = F (CI-friendly)
    return 0 if result["risk_score"] < 25 else 1 if result["risk_score"] < 70 else 2


if __name__ == "__main__":
    sys.exit(main())
