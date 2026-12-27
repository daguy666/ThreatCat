# ThreatCat
AI slopped osint tool. <img src="https://cdn.simpleicons.org/claude/D97757" alt="Claude logo" width="16" height="16"> 


The web app is in [threatcat](threatcat/README.md). The rest of this repo is the tooling it builds on.

![ThreatCat's header and search bar](docs/screenshot.png)

## How it works

![Animated flowchart: an indicator is identified, sent to matching sources, and returned as a verdict with next steps](docs/flow.svg)

### Investigations

![Animated flowchart: several indicators are looked up one at a time, then compared and shown as a table, a graph and a list of connections](docs/investigation.svg)

More: [how it works](docs/how-it-works.md) · [usage](docs/usage.md)

## threat-intel

Repeatable threat-intel briefs: search terms in, prioritised mitigations + HTML dashboard out.

- `server/`  MCP server (OTX, CISA KEV, EPSS, NVD) + dataset builder + report renderer. Read-only.
- `.claude/skills/threat-intel/`  the skill that drives the workflow.
- `.mcp.json`  project-scoped MCP registration (approve it on first launch in this folder).
- `tests/`  offline tests (`test_offline.py`, fake OTX) and a stdio smoke test (`test_stdio.py`).
- `reports/`  generated output. `reports/demo/` holds sample output built from FAKE data.

## Setup

1. Get a free key: otx.alienvault.com > Settings > OTX Key.
2. Set it as a user environment variable (never paste it into chat or commit it):
   `[Environment]::SetEnvironmentVariable("OTX_API_KEY", "<key>", "User")`, then restart Claude Code.
   Optional: `NVD_API_KEY` for higher NVD rate limits.
3. Open Claude Code in this folder, approve the `threat-intel` MCP server, then ask:
   `/threat-intel "Scattered Spider" "healthcare ransomware"`.

## Tests

```
.venv\Scripts\python.exe -I tests\test_offline.py
.venv\Scripts\python.exe -I tests\test_stdio.py
```

## Notes

- OTX search/pulse endpoints require the key; indicator lookups work without one but at lower limits.
- Responses are cached in `.cache/` (30-60 min for OTX, 6 h KEV, 12 h EPSS, 24 h NVD).
- Indicators are defanged everywhere except `*-blocklist.txt` and the dataset JSON.
