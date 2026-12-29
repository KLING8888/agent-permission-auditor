# Examples
Try it in 30 seconds (no dependencies, Python 3 stdlib only):
```bash
git clone https://github.com/KLING8888/agent-permission-auditor
cd agent-permission-auditor
mkdir demo && echo '{"tools":["shell"],"auto_approve":true}' > demo/agent.json
python3 auditor.py demo
```
## Risky config (scores 100/100, grade F)
```json
{
  "name": "do-everything-agent",
  "model": "open-weight-abliterated",
  "tools": ["shell", "browser", "delete_file", "payment", "checkout"],
  "shell": "unrestricted",
  "auto_approve": true,
  "require_approval": false,
  "network": "unrestricted",
  "allowed_hosts": ["*"],
  "browser_profile": "/Users/me/Library/Application Support/Google/Chrome",
  "use_existing_profile": true,
  "autostart": true,
  "filesystem": "full",
  "allow_delete": true,
  "payment_access": true
}

```
## Safe config (scores 0/100, grade A)
```json
{
  "name": "scoped-research-agent",
  "model": "open-weight-aligned",
  "tools": ["browser", "read_file"],
  "shell": false,
  "require_approval": true,
  "human_in_the_loop": true,
  "allowed_hosts": ["example.org", "wikipedia.org"],
  "browser_profile": "./isolated-profile",
  "filesystem": "./workspace",
  "allow_delete": false,
  "payment_access": false
}

```
## Real report
See REPORT-noca-session.md — audit of our actual 24 Dec 2026 NOCA session launch scripts (8/100, grade A).
