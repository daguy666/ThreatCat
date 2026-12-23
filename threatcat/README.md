# threatcat

Look up an IP address, domain, link, email address, phone number or file hash across several threat-intel and OSINT sources.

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

The first actor search downloads ATT&CK Enterprise (about 55 MB, from
github.com/mitre-attack/attack-stix-data) and keeps a small index in `.cache/attack-actors.json`.
Delete that file to fetch a newer release.
