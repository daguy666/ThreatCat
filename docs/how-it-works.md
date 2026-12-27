# How ThreatCat works

ThreatCat is a small web app that runs on your own PC. You give it something suspicious, it asks several
threat-intel and OSINT sources about it, and it puts the answers on one page. No AI is involved in a lookup:
it is plain Python and JavaScript with fixed rules.

- [A single lookup](#a-single-lookup)
- [The verdict](#the-verdict)
- [An investigation](#an-investigation)
- [API operations](#api-operations)
- [Limits](#limits)
- [What leaves your PC](#what-leaves-your-pc)
- [What is stored](#what-is-stored)
- [Security](#security)
- [Where things are in the code](#where-things-are-in-the-code)

For how to use it, see [usage](usage.md).

## A single lookup

![Animated flowchart of a single lookup](flow.svg)

1. **Work out what you typed.** A file hash, email address, link, threat actor name, phone number, IP address
   or domain. Defanged input such as `hxxp` and `[.]` is accepted. Private and reserved addresses are refused.
2. **Resolve domains.** Your PC looks up the domain's address, so the address sources can be asked too.
3. **Ask the sources that handle that type,** all at the same time. One that fails or times out does not stop
   the others.
4. **Summarize.** A verdict at the top, one card per source below, then advice. Sources with nothing to say
   move to the bottom.

| You type | Sources asked |
|---|---|
| IP address or domain | AlienVault OTX, VirusTotal, AbuseIPDB, Pulsedive, Shodan (InternetDB, host, CVE database), urlscan.io (existing scans), crt.sh, RDAP. Domains also go to Malwarebytes. |
| Link | Malwarebytes gets the whole link. The rest are asked about its host. |
| File hash | AlienVault OTX, VirusTotal |
| Email address or phone number | Malwarebytes |
| Threat actor name | MITRE ATT&CK, AlienVault OTX reports |

Sources that need a key are skipped when you have not added one, and the page says which.

For an IP, domain or hash, ThreatCat also lists **related actors and malware** that the sources name. These are
leads, not attribution.

## The verdict

Each source that judges threats gets a colored circle. The overall circle follows these rules, in order:

| Overall | When |
|---|---|
| Red | Any source says it is bad |
| Green | A source lists it as known good |
| Yellow | Any source raises a warning |
| Yellow | A source that judges threats did not answer |
| Green | Nothing was found, and more sources could call it clean than had no opinion |
| Yellow | Nothing was found, but too few sources could judge it |

A threat actor gets a profile instead of a color. For a link, a "known good" mark on its host is ignored,
because a well-known site can still carry a bad page. Green never means proven safe.

A private urlscan.io scan can raise the color, but a clean scan never turns it green.

## An investigation

![Animated flowchart of an investigation](investigation.svg)

The Investigation page runs a normal lookup on each indicator, one at a time, then compares the results.

**What it notes for each indicator:** its domain and IP addresses, threat actors, malware, OTX reports and the
network it is on.

**What counts as a connection:**

- two or more indicators name the same thing;
- one indicator points at another, for example a link using a listed domain, or a domain resolving to a listed IP;
- one listed domain sits under another.

A shared network is drawn dashed and marked as a weak link, since many unrelated sites share one provider.
OTX reports are left out for anything listed as known good, because those reports are mostly noise.

The graph shows only what is shared, unless you tick **Show details that only one indicator has**.

**From an OTX pulse,** up to 10 of its indicators are taken, a mix of types with active ones first.

## API operations

![Animated diagram of the API operations page](operations.svg)

Every call ThreatCat makes to an outside service is logged with its time, service and outcome. Every indicator you look up
is counted in defanged form. The page at `/dashboard` turns both into graphs, so you can see what is being used, what is
failing and why, and whether one indicator is suddenly showing up more than usual.

## Limits

- **VirusTotal (free key):** 4 a minute, 500 a day, 15,500 a month. ThreatCat counts each request before
  sending it and holds it back rather than go over. An investigation waits for the next minute, or you can skip.
- **Any service that says its limit is used up** is left alone for at least 30 minutes, or longer if it asks.
  The dashboard shows those calls as "not sent".
- **Reuse:** many answers are kept for a while (usually an hour, a day for certificates and registration), so
  repeating a search costs fewer calls.

## What leaves your PC

- Each source above receives what you searched, under your key where it has one.
- A link with a path or query goes to Malwarebytes in full. Check it for passwords or tokens first.
- Email addresses and phone numbers go to Malwarebytes only.
- Only a file's hash is ever sent, never the file.
- A private urlscan.io scan **visits the link**. The result is visible only to your account.
- A report goes to the Google Drive of whoever signs in.
- Logos on the result cards load from each service's own site.

Do not look up anything you are not allowed to share.

## What is stored

Everything is in the `.cache` folder on your PC, which git ignores.

| What | Detail |
|---|---|
| Live feed | The newest 200 indicators, defanged, with logins and query strings cut from links |
| Submissions | Defanged indicators, kept 91 days, for the dashboard graphs |
| Investigation feed | The last 10 OTX pulses investigated |
| API calls | Time, service and outcome for 91 days, never what was searched |
| Saved answers | Replies from some sources, which can contain what you searched |
| Reference data | MITRE ATT&CK and threat actor names |

Deleting the folder erases all of it. It also resets the VirusTotal count and any 30-minute pause.

## Security

- It listens on your PC only, unless you set `THREATCAT_HOST=0.0.0.0`.
- There is **no password and no encryption**. Only open it up on a network you trust.
- Requests under other host names are refused, so another website cannot reach it through your browser.
- Private scans can only be started from the PC running ThreatCat.
- Keys stay in `.env` or environment variables. `tools/check_secrets.py` checks for them before a push.

## Where things are in the code

| File in `threatcat/` | Does |
|---|---|
| `app.py` | The web server and its routes |
| `lookup.py` | Works out the type, runs the sources, decides the verdict |
| `sources.py` | One function per source |
| `related.py`, `actors.py`, `behaviour.py` | Related actors, ATT&CK data, attack chains |
| `recommend.py` | The advice wording |
| `usage.py`, `vt_quota.py` | Call log, pauses and VirusTotal limits |
| `history.py` | The feeds and submission counts |
| `urlscan_scan.py`, `scan.js` | Private scans |
| `index.html`, `investigation.*`, `dashboard.*` | The three pages |
| `report.js` | Google Drive reports |

The request and caching helpers are shared with the tooling in `server/`.
