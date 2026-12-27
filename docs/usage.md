# Using ThreatCat

First-time setup, including keys, is in the [ThreatCat README](../threatcat/README.md).
For what happens behind the screen, see [how it works](how-it-works.md).

- [Start and stop](#start-and-stop)
- [Look something up](#look-something-up)
- [Investigate several at once](#investigate-several-at-once)
- [Live feed](#live-feed)
- [API dashboard](#api-dashboard)
- [When something looks wrong](#when-something-looks-wrong)

## Start and stop

From the `threat-intel` folder:

```powershell
threatcat\control.ps1
```

That opens a small window to start, stop or restart ThreatCat. A desktop shortcut to it works too.
Then open http://127.0.0.1:8765.

## Look something up

Type or paste one thing and press **Look up**.

| Type of thing | Example |
|---|---|
| IP address | `8.8.8.8` |
| Domain or link | `example.com`, `hxxps://example[.]com/login` |
| File hash (MD5, SHA-1, SHA-256) | `44d88612fea8a8f36de82e1278abb02f` (the harmless EICAR test file) |
| Email address | `someone@example.com` |
| Phone number | `+1 202 555 0143` (without a country code, US/Canada is assumed) |
| Threat actor | `APT29`, `Cozy Bear`, `Scattered Spider` |

**Reading the result**

1. **TL;DR** at the top: a red, yellow or green circle, and why each source says so. Hover a circle for the word.
2. **What to do**, shown when something is flagged.
3. **One card per source,** each with a link to the full report. Sources with nothing are at the bottom.

**Things you can ask for on a result**

| Button | What it does | Works for |
|---|---|---|
| **Scan privately with urlscan.io** | Visits the link from urlscan.io and shows a screenshot | IP, domain, link |
| **Show attack chain** | Process tree and ATT&CK stages from VirusTotal's sandboxes | File hash |
| **Save report to Google Drive** | Makes a Google Doc of the result | Everything |

> **A scan really visits the link.** Never scan password reset, sign-in or unsubscribe links.

Scans and Drive reports only work in a browser on the PC running ThreatCat.

## Investigate several at once

Open **Investigation** from the home page.

1. Put in up to 10 indicators, separated by commas or one per line (**Shift+Enter** for a new line).
   You can also paste an OTX pulse link, such as `https://otx.alienvault.com/pulse/<id>`.
2. Press **Enter** or **Investigate**. The cat shows how far along it is.
3. If VirusTotal's 4-a-minute limit is reached, it waits. **Skip VirusTotal and carry on** to move on
   without it.

**What you get**

- **At a glance:** each indicator's verdict and summary. **Full lookup** opens the whole result, and your
  browser's Back button returns to the investigation.
- **Relations graph:** hover a point to see its links, drag it to untangle. A ring shows the verdict.
- **What connects them:** the same links as a table.
- **Save investigation report to Google Drive:** all of the above, with what to do.

A connection is a lead, not proof. No connections does not prove the indicators are unrelated.

**Shortcuts**

- **Investigation feed:** the last 10 OTX pulses you investigated, ready to run again.
- **Test with 5 random from the feed:** tries the page on past lookups, without counting them as new ones.
- **Clear** empties the page. Opening Investigation again also starts empty.

## Live feed

The home page lists recent lookups: time, type, indicator and verdict. They are defanged and cannot be
clicked. Anyone who can open ThreatCat can see it. **Turn feed off** hides it in that browser.

## API dashboard

Open **API dashboard** from the home page.

- **Integration status:** every outside service, marked good, failed, paused, not set up or not used yet. It goes by
  the last call made. Hover one that is not good to see why.
- **Calls over time,** from 1 hour to 90 days. Click a service to remove it, or **only** to see it alone.
- **Latest calls:** hover one marked failed or not sent to see why.
- **Limits:** how much of each allowance is used.
- **Submissions and repeat indicators.** A **spike** is 3 or more submissions of one indicator in 24 hours,
  and over 3 times its usual day.

## When something looks wrong

| You see | It means | Do this |
|---|---|---|
| "Could not check" for a source | It did not answer | Hover the call on the dashboard for the reason |
| "Not sent" on the dashboard | The service's limit is used up, so ThreatCat is waiting | Try again after the time shown |
| A wait during an investigation | VirusTotal allows 4 a minute | Wait, or skip it |
| "ThreatCat was updated" | The server is running older code | Restart it |
| "Not set up yet" by the report button | No Google client ID | Follow the Drive steps in the README |
| "urlscan.io could not scan this website" | The page did not load for urlscan | The card lists the likely reasons |
