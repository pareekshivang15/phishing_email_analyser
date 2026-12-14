import re
from urllib.parse import urlparse

SUSPICIOUS_KEYWORDS = {
    "urgent": 2, "immediately": 2, "verify your account": 3,
    "account suspended": 3, "password": 1, "reset your password": 2,
    "click here": 2, "limited time": 1, "payment failed": 2,
    "unusual activity": 2, "confirm your identity": 3,
    "gift card": 2, "wire transfer": 2, "invoice": 1,
    "bank account": 2, "security alert": 1
}

URL_PATTERN = re.compile(r'https?://[^\s<>"\']+|www\.[^\s<>"\']+', re.IGNORECASE)
EMAIL_PATTERN = re.compile(r'[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}')

def extract_urls(text):
    """Return unique URL-like strings found in the email."""
    return list(dict.fromkeys(URL_PATTERN.findall(text or "")))

def extract_email_addresses(text):
    return list(dict.fromkeys(EMAIL_PATTERN.findall(text or "")))

def get_domain(address):
    if "@" not in address:
        return ""
    return address.rsplit("@", 1)[1].lower().strip(" >")

def analyze_email(sender, subject, body):
    """Perform transparent heuristic checks; this is not a definitive verdict."""
    sender = (sender or "").strip()
    subject = (subject or "").strip()
    body = body or ""
    full_text = f"{subject}\n{body}"
    text_lower = full_text.lower()

    score = 0
    findings = []
    keyword_hits = []

    if not sender or not EMAIL_PATTERN.fullmatch(sender):
        score += 2
        findings.append("Sender field is missing or is not a simple email address.")

    sender_domain = get_domain(sender)
    free_mail_domains = {"gmail.com", "yahoo.com", "outlook.com", "hotmail.com"}
    if sender_domain in free_mail_domains:
        findings.append("Sender uses a common free-email provider; this is context, not proof of phishing.")

    for phrase, points in SUSPICIOUS_KEYWORDS.items():
        if phrase in text_lower:
            keyword_hits.append(phrase)
            score += points

    if keyword_hits:
        findings.append("Potentially suspicious wording: " + ", ".join(keyword_hits))

    urls = extract_urls(full_text)
    url_domains = []
    for raw_url in urls:
        candidate = raw_url.rstrip(".,);!?]")
        if candidate.lower().startswith("www."):
            candidate = "http://" + candidate
        try:
            parsed = urlparse(candidate)
            domain = (parsed.hostname or "").lower()
            if domain:
                url_domains.append(domain)
                if parsed.scheme != "https":
                    score += 1
                    findings.append(f"URL does not use HTTPS: {domain}")
                if domain.startswith("xn--") or ".xn--" in domain:
                    score += 2
                    findings.append(f"URL contains an internationalized/punycode domain: {domain}")
                if re.search(r'\d+\.\d+\.\d+\.\d+', domain):
                    score += 3
                    findings.append(f"URL uses an IP address instead of a domain name: {domain}")
                if len(domain) > 35:
                    score += 1
                    findings.append(f"Unusually long URL domain: {domain}")
        except ValueError:
            findings.append(f"Could not parse URL: {raw_url}")

    if not urls:
        findings.append("No URLs detected in the subject or body.")

    # A simple mismatch signal: sender domain differs from domains in links.
    if sender_domain and url_domains:
        mismatched = [d for d in url_domains if d != sender_domain and not d.endswith("." + sender_domain)]
        if mismatched:
            score += 2
            findings.append("Link domain differs from sender domain. This can be legitimate, but deserves review.")

    if score >= 7:
        risk = "High"
    elif score >= 3:
        risk = "Medium"
    else:
        risk = "Low"

    if not findings:
        findings.append("No obvious indicators were detected by the current rule set.")

    return {
        "sender": sender,
        "subject": subject,
        "risk": risk,
        "score": score,
        "urls": urls,
        "url_domains": url_domains,
        "keyword_hits": keyword_hits,
        "findings": findings,
        "disclaimer": "Heuristic result only. A low score does not guarantee that an email is safe."
    }
