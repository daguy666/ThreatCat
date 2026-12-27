# threatcat

Look up an IP address, domain, link, email address, phone number, file hash or threat actor across several threat-intel and OSINT sources.

**Docs:** [usage](../docs/usage.md) · [how it works](../docs/how-it-works.md)

## Run

From the `threat-intel` folder:

```powershell
.venv\Scripts\python.exe threatcat\app.py
```

Then open http://127.0.0.1:8765. It listens on this computer only.

To use it from a phone on your home network, add `THREATCAT_HOST=0.0.0.0` to `.env`, restart, allow
port 8765 through Windows Firewall for private networks, and open `http://<this PC's address>:8765`.
There is no password and no encryption, so only do this on a network you trust.

## Keys

Read from environment variables or `threat-intel\.env`, one `NAME=value` per line.

| Source | Variable | Needed? |
|---|---|---|
| AlienVault OTX | `OTX_API_KEY` | recommended |
| Shodan host | `SHODAN_API_KEY` | required for this source |
| VirusTotal | `VIRUSTOTAL_API_KEY` | required for this source |
| AbuseIPDB | `ABUSEIPDB_API_KEY` | required for this source |
| Pulsedive | `PULSEDIVE_API_KEY` | required for this source |
| urlscan.io | `URLSCAN_API_KEY` | optional |
| Shodan InternetDB, crt.sh, RDAP | none | |
| Malwarebytes (links, domains, email, phone) | none | |

Phone numbers without a country code are treated as US/Canada. The Malwarebytes check uses the
server behind its Claude connector, not a documented API, so it could stop working.

A link with a path or query is sent in full to Malwarebytes; the other sources get only its host.
Email addresses go to Malwarebytes only.

File hashes (MD5, SHA-1, SHA-256) are checked with OTX and VirusTotal. Only the hash is sent, never a file.

## VirusTotal free API rules

Checked against VirusTotal's docs ([public vs premium](https://docs.virustotal.com/reference/public-vs-premium-api),
[getting started](https://docs.virustotal.com/reference/getting-started), [errors](https://docs.virustotal.com/reference/errors)).
The full Terms of Service page could not be read, so read it yourself.

- **No commercial products or services, and no business workflows** that do not contribute new files.
- Not a substitute for antivirus, and not for any project that may harm the antivirus industry.
- One account only: do not register more to get around limits.
- Breaking the rules can get you permanently banned.
- Limits: 4 a minute, 500 a day (resets 00:00 UTC), 15,500 a month.

ThreatCat enforces the limits in `vt_quota.py`, never retries, and reuses answers for an hour.
It cannot enforce the usage rules, and it does not see requests other tools make with the same key.

## Recommendations

Flagged results show response steps. Edit the wording in `recommend.py`, then restart the server.

## Pulsedive

Only the plain lookup is used, never a scan. Free-plan limits are on your Pulsedive account page;
the card shows what is left. Their [terms](https://pulsedive.com/terms) restrict automated access and
reuse of content, so keep this to your own lookups.

## Add a source

Write a function in `sources.py` that takes `(kind, value, ips, key)` and returns `result(...)`,
then add it to `SOURCES`. The page needs no changes.

## Privacy

Whatever you search is sent to the sources above. Do not look up anything you are not allowed to share.

## Threat actors

Type a name or alias, such as `APT29`, `Cozy Bear` or `Scattered Spider`. ThreatCat shows the MITRE ATT&CK
profile (aliases, malware, techniques by tactic) and recent OTX reports that mention the actor.

Before searching, the name is checked against ATT&CK and the
[MISP threat actor list](https://github.com/MISP/misp-galaxy). If it is in neither, no source is queried:
you get close matches and a "Search anyway" button. The MISP names (about a 1.5 MB download) are kept in
`.cache/misp-actor-names.json`; delete it to refresh them.

The first actor search downloads ATT&CK Enterprise (about 55 MB, from
github.com/mitre-attack/attack-stix-data) and keeps a small index in `.cache/attack-actors.json`.
Delete that file to fetch a newer release.

## Save a report to Google Drive

Each result has a **Save report to Google Drive** button. It creates a Google Doc in the Drive of whoever signs
in. ThreatCat asks only for access to files it creates (`drive.file`). There is no client secret, and the sign-in
token is never sent to the ThreatCat server or written to disk. It works only in a browser on the PC running
ThreatCat, because Google does not accept sign-in from a network address such as `192.168.x.x`.

One-time setup, to get a client ID (a public identifier, not a password):

1. At https://console.cloud.google.com create a project.
2. Under **APIs & Services > Library**, enable **Google Drive API**.
3. Open **Google Auth Platform**, fill in the app name and your email, choose **External**, and under
   **Audience** add your Google account as a test user.
4. Under **Clients > Create client**, choose **Web application** and add both
   `http://127.0.0.1:8765` and `http://localhost:8765` as **Authorized JavaScript origins**.
5. Add the line `GOOGLE_CLIENT_ID=your-id.apps.googleusercontent.com` to `.env`, then restart ThreatCat.
   Do not copy the client secret or download the client JSON; ThreatCat does not use them.

## Before pushing to GitHub

`python tools/check_secrets.py` checks every commit for your keys, `.env` and credential files. To run it
automatically, put this in `.git/hooks/pre-push`:

    #!/bin/sh
    set -e
    .venv/Scripts/python.exe -I tools/check_secrets.py
    .venv/Scripts/python.exe -I tests/test_urlscan_private.py

## urlscan.io: private scans only

A lookup only searches existing urlscan.io scans. Results for an IP, domain or link also have a **Scan privately
with urlscan.io** button. It submits a private scan (links that could act on an account need a second press), and shows the screenshot (click it for full size), final address, page
details and verdict; the verdict is added to the TL;DR. It needs `URLSCAN_API_KEY` and works only on the PC
running ThreatCat.

A scan really visits the link, so never scan password reset, sign-in or unsubscribe links. A public scan would
show the page to everyone; `tests/test_urlscan_private.py` fails if a scan could be anything but private.

## Related actors and campaigns

Results for an IP, domain or file hash list any threat actors and malware the sources name, which groups MITRE
ATT&CK says use that malware, and OTX reports about them. Click an actor to look it up. These are leads, not
attribution: OTX reports are written by community members, and many groups share the same malware.

## Attack chains

- **File hash:** press **Show attack chain** for the process tree, ATT&CK stages, network connections, dropped
  files and registry keys that VirusTotal's sandboxes recorded. It uses one VirusTotal lookup. Nothing is
  uploaded or run.
- **Threat actor:** the MITRE card shows its known techniques by stage, and the OTX card lists indicators from the
  newest reports naming it. The stages cover all its recorded activity, not one particular attack.

## API dashboard

`http://127.0.0.1:8765/dashboard` graphs the calls ThreatCat makes to each service over 1, 12 or 24 hours and
7, 30 or 90 days. Click a service to remove it, or **only** to isolate it. It stores the time, service and
success of each call in `.cache/usage.db` for 91 days. Hover a failed call under **Latest calls** to see why;
the reason comes from the status code and rate-limit headers, not from the service's message. Counting starts when this
version first runs.
When a service says its limit is reached, ThreatCat leaves it alone for at least 30 minutes.

The dashboard also graphs submitted indicators by type, lists the most repeated ones (defanged, from
`.cache/history.db`, kept 91 days) and marks a **spike**: 3 or more submissions in 24 hours that is also over
3 times that indicator's average day in the 30 days before.

## Live feed

The home page (not the results; click the logo to get back) lists recent lookups: time, type, indicator and verdict. Indicators are defanged before they are
saved, nothing in the list is clickable, and logins and query strings are cut from links. The newest 200 are kept
in `.cache/history.db` on this PC. Anyone who can open ThreatCat can see the list. **Turn feed off** hides it in
that browser; lookups are still recorded. To erase the list, delete that file.

## Investigation

`/investigation` takes up to 10 indicators, pasted as CSV or typed one per line with Shift+Enter (Enter starts; defanged input is fine). An OTX pulse link brings in up to 10 of that report's indicators, looks each one up, and shows a summary table,
a relations graph and a list of what they share: addresses, domains, malware, actors, OTX reports and networks.
Longer lists pause for VirusTotal's 4-a-minute limit; you can skip the wait. These are leads, not proof.
**Test with 5 random from the feed** picks past indicators and runs them without counting them as new submissions.
The last 10 OTX pulses you investigate are listed there, ready to run again.
**Save investigation report to Google Drive** writes the summary, the graph, what connects them and what to do.
