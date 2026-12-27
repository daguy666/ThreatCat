# ThreatCat
AI slopped osint tool. <img src="https://cdn.simpleicons.org/claude/D97757" alt="Claude logo" width="16" height="16"> 


The web app is in [threatcat](threatcat/README.md). The rest of this repo is the tooling it builds on.

![ThreatCat's header and search bar](docs/screenshot.png)

## How it works

### Lookup

**What it does:** _checks one suspicious thing and tells you if it looks bad._

**How to use it:** _this is the home page. Paste in a link, website, IP address, email address, phone number,
file hash or hacker group name, then press **Look up**. You get a red, yellow or green circle, the reasons
for it, and what to do next._

![Animated flowchart: an indicator is identified, sent to matching sources, and returned as a verdict with next steps](docs/flow.svg)

### Investigations

**What it does:** _checks several things at once and shows whether they are connected._

**How to use it:** _click **Investigation** on the home page. Paste up to 10 things, or a link to an OTX report,
then press **Investigate**. You get a result for each one and a picture of how they link together. You can
save it all to Google Drive as a report._

![Animated flowchart: several indicators are looked up one at a time, then compared and shown as a table, a graph and a list of connections](docs/investigation.svg)

### API operations

**What it does:** _shows how busy ThreatCat has been and whether anything is going wrong._

**How to use it:** _click **API dashboard** on the home page and pick a time range, from 1 hour to 90 days.
You can see which outside services were used, what failed, how much of each limit is left, and which things
keep being looked up. Hover over a failed call to see why it failed._

![Animated diagram: calls and submissions are logged, then shown as graphs, limits, latest calls and repeat indicators](docs/operations.svg)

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
