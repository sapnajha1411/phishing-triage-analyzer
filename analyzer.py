import email
import re
import sys
from email import policy
from difflib import SequenceMatcher

URGENCY_WORDS = ["24 hours", "urgent", "suspended", "verify now", "immediately", "within 24"]
TRUSTED_DOMAINS = ["labmentix.in", "gmail.com", "paypal.com", "indeed.com"]

def get_domain(address):
    match = re.search(r"@([\w.-]+)", address)
    return match.group(1).lower() if match else ""

def is_trusted(domain):
    return any(domain == d or domain.endswith("." + d) for d in TRUSTED_DOMAINS)

def is_lookalike(domain):
    for trusted in TRUSTED_DOMAINS:
        ratio = SequenceMatcher(None, domain, trusted).ratio()
        if domain != trusted and ratio > 0.8:
            return trusted
    return None

def analyze(path):
    with open(path, "rb") as f:
        msg = email.message_from_binary_file(f, policy=policy.default)

    score = 0
    reasons = []

    from_domain = get_domain(msg["From"] or "")
    reply_domain = get_domain(msg["Reply-To"] or "")

    if reply_domain and reply_domain != from_domain:
        score += 2
        reasons.append(f"From ({from_domain}) aur Reply-To ({reply_domain}) alag hain")

    auth = msg.get("Authentication-Results", "")
    for check in ["spf=fail", "dkim=none", "dmarc=fail"]:
        if check in auth:
            score += 2
            reasons.append(f"Authentication fail: {check}")

    lookalike = is_lookalike(from_domain)
    if lookalike:
        score += 3
        reasons.append(f"Lookalike domain: {from_domain} ~ {lookalike}")

    body = msg.get_body(preferencelist=("plain", "html"))
    text = body.get_content().lower() if body else ""

    for word in URGENCY_WORDS:
        if word in text or word in (msg["Subject"] or "").lower():
            score += 1
            reasons.append(f"Urgency word: '{word}'")

    for link in set(re.findall(r"https?://[^\s\)\"<>]+", text)):
        link_domain = re.sub(r"https?://", "", link).split("/")[0]
        if link_domain != from_domain and not is_trusted(link_domain):
            score += 2
            reasons.append(f"Suspicious link domain: {link_domain}")

    if score >= 6:
        verdict = "HIGH RISK"
    elif score >= 3:
        verdict = "MEDIUM RISK"
    else:
        verdict = "LOW RISK"

    print(f"File: {path}")
    print(f"Score: {score} -> {verdict}")
    for r in reasons:
        print(f"  - {r}")

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python analyzer.py <file.eml>")
    else:
        analyze(sys.argv[1])