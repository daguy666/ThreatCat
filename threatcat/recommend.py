"""What to do about a flagged result, written for one person at home. Edit freely.

Each entry is a list of (heading, steps). The reporting addresses are US-oriented.
"""
from __future__ import annotations

PLAYBOOKS = {
    "ip": [
        ("Check", [
            "Look at how recent the reports are. Home, cloud and VPN addresses change hands often.",
            "Think about where you saw it: a router log, a security alert, a sign-in notice from an account?",
        ]),
        ("Protect yourself", [
            "If it signed in to one of your accounts, change that password, sign out all sessions and turn on MFA.",
            "If one of your devices was talking to it, run a full antivirus scan on that device.",
            "If your router lets you block addresses, block it. Keep the router's firmware up to date.",
        ]),
    ],
    "domain": [
        ("Check", [
            "Look at the registration date. A very new domain posing as a known company is a strong warning.",
        ]),
        ("Protect yourself", [
            "Don't visit it, and mark any email from it as phishing.",
            "If you entered a password there, change it everywhere you used it and turn on MFA.",
            "If you downloaded something from it, don't open it, and run a full antivirus scan.",
        ]),
        ("Report", ["https://safebrowsing.google.com/safebrowsing/report_phish/"]),
    ],
    "url": [
        ("If you have not clicked it", ["Don't. Delete the message it came in."]),
        ("If you clicked it", [
            "Close the page. Don't run anything it downloaded.",
            "If you typed a password, change it from another device, everywhere you reused it, and turn on MFA.",
            "If you entered card or bank details, call the bank using the number on your card.",
            "If a file ran, disconnect from Wi-Fi and run a full antivirus scan.",
        ]),
        ("Report", ["Forward phishing to reportphishing@apwg.org."]),
    ],
    "email": [
        ("If you only received it", [
            "Don't reply, click links or open attachments.",
            "Report it as phishing in your mail app, then block the sender.",
        ]),
        ("If you interacted", [
            "Opened an attachment: disconnect from Wi-Fi and run a full antivirus scan.",
            "Gave a password: change it, sign out all sessions, turn on MFA, and check your mail for forwarding rules you didn't make.",
            "Sent money: call your bank now.",
        ]),
        ("Report", ["reportphishing@apwg.org. If you lost money or data, https://www.ic3.gov"]),
    ],
    "phone": [
        ("If they called or texted", [
            "Don't call back, reply or tap links in the text.",
            "If they claim to be a company, call it on the number from its website or your card.",
            "Block the number. Caller ID can be faked, so the real owner may be innocent.",
        ]),
        ("If you shared something", [
            "A code or password: change the password now and check recent account activity.",
            "Card or bank details: call your bank.",
            "Let them control your computer: disconnect it, remove the remote access app and scan it.",
            "Social Security number or ID: start at https://www.identitytheft.gov",
        ]),
        ("Report", ["https://reportfraud.ftc.gov, and forward scam texts to 7726 (SPAM)."]),
    ],
    "hash": [
        ("Check", [
            "Don't open the file. A few generic detections can be a false positive; many named ones rarely are.",
            "Think about where it came from, and whether you ever ran it.",
        ]),
        ("If you never ran it", ["Delete it, empty the Recycle Bin and run a full antivirus scan."]),
        ("If you ran it", [
            "Disconnect from Wi-Fi and run a full scan, including Microsoft Defender's offline scan.",
            "From a different device, change your important passwords and sign out all sessions.",
            "If it steals passwords, gives remote access or is ransomware, consider reinstalling Windows.",
        ]),
    ],
    "exposure": [
        ("If it's your home connection", [
            "Update your router, and turn off remote administration and UPnP.",
            "Remove port forwards you don't need, and change default passwords.",
        ]),
        ("If it is not yours", ["Don't probe or test it."]),
    ],
}


def actor_advice() -> dict:
    """Most actors go after organisations, so this is the basic hygiene that blunts their usual ways in."""
    return {"lead": "Most tracked actors target organisations. These cover their common ways in.",
            "groups": [{"when": "At home", "steps": [
                "Turn on MFA for email, banking and password manager accounts; prefer passkeys or an app over SMS.",
                "Keep Windows, your browser, your phone and your router updated.",
                "Be wary of unexpected attachments, login links, job offers and support calls.",
                "Keep a backup that is not left connected to the PC.",
            ]}]}


def recommend(kind: str, verdict: dict[str, str]) -> dict | None:
    """Steps for a 'bad' or 'warn' verdict, otherwise None."""
    level = verdict.get("level")
    if level not in ("bad", "warn"):
        return None
    exposed = verdict.get("title", "").startswith("Exposed host")
    lead = ("Confirm before acting: a match is evidence, not proof." if level == "bad"
            else "This is a weaker signal. Verify it before blocking anything important.")
    return {"lead": lead,
            "groups": [{"when": when, "steps": steps}
                       for when, steps in PLAYBOOKS["exposure" if exposed else kind]]}
