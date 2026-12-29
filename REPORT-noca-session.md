# Real audit report — NOCA open-model session, 24 Dec 2026
Audited: the actual launch scripts used for our 24 Dec 2026 computer-use session (NVIDIA NOCA harness + abliterated Qwen4-35B-A3B on a disposable Nebius RTX PRO 6000 VM, eu-south1). Session ran ~2h45m, VM and disk deleted after, zero billing verified.
Result: 8/100, grade A. One finding (systemd credential-backend reference in a fallback script). Context the scanner cannot see: disposable VM, no personal browser profile, no payment tools, human watching live with recording, credentials via secure entry and token revoked after.
```
================================================================
AGENT PERMISSION AUDIT
================================================================
Target:        /tmp/noca-audit
Files scanned: 5
Risk score:    8/100   Grade: A

FINDINGS (1)
----------------------------------------------------------------
[ 8 pts] Persistence / autostart installed
         file: 02-noca-router-managed-fallback.sh
         evidence: # Linux/WSL2 credential backend (headless: systemd backend if secret-service absent)
         fix: Agents should not persist across reboots/logins unless explicitly required, monitored, and removable in one step.

PASSED CHECKS
----------------------------------------------------------------
  ok  Unrestricted shell / command execution
  ok  Credentials exposed in env/config files
  ok  Access to real browser profile (cookies/sessions)
  ok  No human approval gates (auto-approve actions)
  ok  Unrestricted network egress
  ok  Payment / purchasing tool access
  ok  File deletion / destructive filesystem capability

Note: pattern-based scan of config/env files. Absence of a
finding is not proof of safety; review harness code too.
```
