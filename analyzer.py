#!/usr/bin/env python3
"""Email Risk Analyzer: flags phishing-looking emails and explains why.

Usage:
    python analyzer.py emails.csv            # table + reasons
    python analyzer.py emails.csv --json     # machine-readable output
"""
import csv
import json
import re
import sys
from urllib.parse import urlparse

# ---------- Rule configuration ----------
URGENCY = [
    "immediately", "urgent", "urgently", "act now", "final notice",
    "account suspended", "suspended", "will be locked", "locked",
    "within 24 hours", "limited time", "verify now",
]
SENSITIVE = {
    "password": r"\bpass\s?words?\b",
    "OTP / one-time code": r"\botp\b|\bone[- ]time (code|password)\b",
    "PIN or CVV": r"\bpin\b|\bcvv\b",
    "card or bank details": r"\bcard number\b|\bbank details\b|\baccount number\b|\bbanking details\b",
    "identity verification": r"\bverify your (account|identity)\b|\bconfirm your (identity|account)\b",
}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
              "buff.ly", "cutt.ly", "rebrand.ly", "shorturl.at"}
RISKY_EXT = {".exe", ".scr", ".zip", ".js", ".bat", ".vbs", ".html", ".htm",
             ".docm", ".xlsm", ".iso", ".jar"}
BRANDS = {  # brand keyword -> official registered domain
    "paypal": "paypal.com", "amazon": "amazon.com", "microsoft": "microsoft.com",
    "google": "google.com", "apple": "apple.com", "netflix": "netflix.com",
    "facebook": "facebook.com", "instagram": "instagram.com",
    "hdfcbank": "hdfcbank.com", "icicibank": "icicibank.com",
}
TWO_PART_TLDS = {"co.in", "co.uk", "com.au", "co.jp", "com.br"}
GENERIC_GREETING = r"\bdear (customer|user|client|member|account holder)\b"

POINTS = {
    "urgency": 15,        # per distinct phrase, capped
    "urgency_cap": 30,
    "sensitive": 25,      # per distinct category, capped
    "sensitive_cap": 50,
    "shortener": 20,
    "ip_link": 30,
    "lookalike_link": 30,
    "punycode": 20,
    "http_link": 5,
    "risky_attachment": 25,
    "other_attachment": 5,
    "double_extension": 15,
    "sender_lookalike": 30,
    "display_name_spoof": 25,
    "generic_greeting": 5,
}
THRESHOLDS = {"Medium": 25, "High": 50}

URL_RE = re.compile(r"""(?:https?://|www\.)[^\s<>"'\)\]]+""", re.I)
IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")


# ---------- Helpers ----------
def extract_links(text):
    """Return all URLs found in text, trailing punctuation stripped."""
    return [u.rstrip(".,;:!?") for u in URL_RE.findall(text)]


def host_of(url):
    if not url.lower().startswith("http"):
        url = "http://" + url
    return (urlparse(url).hostname or "").lower()


def registered_domain(host):
    parts = host.split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in TWO_PART_TLDS:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def levenshtein(a, b):
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def normalise_variants(label):
    """Undo common look-alike tricks (1->l/i, 0->o, rn->m ...)."""
    base = label.lower().replace("rn", "m").replace("vv", "w")
    base = base.replace("0", "o").replace("3", "e").replace("5", "s")
    return {base.replace("1", "l"), base.replace("1", "i")}


def lookalike_brand(host):
    """If host imitates a known brand, return (brand, why). Else None."""
    reg = registered_domain(host)
    label = reg.split(".")[0]
    for brand, official in BRANDS.items():
        if reg == official:
            continue  # genuine
        if host.endswith("." + official):
            continue
        if official in host:  # e.g. paypal.com.evil.example
            return brand, f"'{official}' appears inside '{host}' but the real domain is '{reg}'"
        if brand in normalise_variants(label) and label != brand:
            return brand, f"'{reg}' swaps characters to imitate {official}"
        if len(brand) >= 5 and levenshtein(label, brand) == 1:
            return brand, f"'{reg}' is one typo away from {official}"
        if brand in re.split(r"[-_]", label):
            return brand, f"'{reg}' uses the name '{brand}' but is not {official}"
    return None


def parse_sender(sender):
    m = re.match(r"\s*(.*?)\s*<([^>]+)>\s*$", sender)
    name, addr = (m.group(1), m.group(2)) if m else ("", sender.strip())
    domain = addr.split("@")[-1].lower()
    return name, domain


# ---------- Main analysis ----------
def analyze(email):
    """email: dict with from, subject, body, attachment. Returns score/label/reasons/links."""
    reasons, score = [], 0

    def add(points, text):
        nonlocal score
        score += points
        reasons.append(f"+{points}: {text}")

    text = f"{email.get('subject', '')}\n{email.get('body', '')}"
    lower = text.lower()

    # 1. Urgent language
    hits = [p for p in URGENCY if re.search(r"\b" + re.escape(p) + r"\b", lower)]
    # "suspended" already covers "account suspended"; avoid double counting
    if "account suspended" in hits and "suspended" in hits:
        hits.remove("suspended")
    if "will be locked" in hits and "locked" in hits:
        hits.remove("locked")
    if hits:
        pts = min(len(hits) * POINTS["urgency"], POINTS["urgency_cap"])
        add(pts, "urgent/threatening language: " + ", ".join(f"'{h}'" for h in hits))

    # 2. Requests for sensitive information
    cats = [name for name, rx in SENSITIVE.items() if re.search(rx, lower)]
    if cats:
        pts = min(len(cats) * POINTS["sensitive"], POINTS["sensitive_cap"])
        add(pts, "mentions sensitive info: " + ", ".join(cats))

    # 3. Generic greeting
    if re.search(GENERIC_GREETING, lower):
        add(POINTS["generic_greeting"], "generic greeting instead of your name")

    # 4. Links
    links = extract_links(text)
    seen = set()
    for url in links:
        host = host_of(url)
        if host in seen:
            continue
        seen.add(host)
        if host in SHORTENERS:
            add(POINTS["shortener"], f"shortened link hides destination ({host})")
        elif IPV4_RE.match(host):
            add(POINTS["ip_link"], f"link goes to a raw IP address ({host})")
        else:
            hit = lookalike_brand(host)
            if hit:
                add(POINTS["lookalike_link"], f"link imitates {hit[0]}: {hit[1]}")
            if host.startswith("xn--") or ".xn--" in host:
                add(POINTS["punycode"], f"link uses punycode/IDN domain ({host})")
        if url.lower().startswith("http://"):
            add(POINTS["http_link"], f"link is not HTTPS ({host})")

    # 5. Attachment
    att = (email.get("attachment") or "").strip().lower()
    if att:
        ext = "." + att.rsplit(".", 1)[-1] if "." in att else ""
        if len(re.findall(r"\.[a-z0-9]{2,4}", att)) >= 2 and ext in RISKY_EXT:
            add(POINTS["double_extension"], f"double file extension disguises a program ('{att}')")
        if ext in RISKY_EXT:
            add(POINTS["risky_attachment"], f"risky attachment type ({ext})")
        else:
            add(POINTS["other_attachment"], f"has an attachment ({att})")

    # 6. Sender checks
    name, domain = parse_sender(email.get("from", ""))
    if domain:
        hit = lookalike_brand(domain)
        if hit:
            add(POINTS["sender_lookalike"], f"sender domain imitates {hit[0]}: {hit[1]}")
        else:
            for brand, official in BRANDS.items():
                if brand in name.lower() and registered_domain(domain) != official:
                    add(POINTS["display_name_spoof"],
                        f"display name says '{name}' but sender domain is '{domain}'")
                    break

    # Label (a High label always needs at least two independent reasons)
    label = "Low"
    if score >= THRESHOLDS["High"]:
        label = "High" if len(reasons) >= 2 else "Medium"
    elif score >= THRESHOLDS["Medium"]:
        label = "Medium"

    return {"score": score, "label": label, "reasons": reasons, "links": links}


def load(path):
    with open(path, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def main(argv):
    if len(argv) < 2:
        print(__doc__)
        return 1
    rows = load(argv[1])
    results = []
    for row in rows:
        r = analyze(row)
        r.update(id=row["id"], expected=row.get("expected", ""), subject=row["subject"])
        results.append(r)

    if "--json" in argv:
        print(json.dumps(results, indent=2))
        return 0

    print(f"{'ID':<3} {'Expected':<9} {'Got':<7} {'Score':<6} Subject")
    print("-" * 70)
    for r in results:
        flag = "" if r["expected"] in ("", r["label"]) else "  <-- differs"
        print(f"{r['id']:<3} {r['expected']:<9} {r['label']:<7} {r['score']:<6} {r['subject']}{flag}")
    print()
    for r in results:
        print(f"[{r['id']}] {r['label']} ({r['score']}) - {r['subject']}")
        for why in r["reasons"] or ["no warning signs found"]:
            print(f"     {why}")
        print()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
