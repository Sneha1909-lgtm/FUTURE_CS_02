import re
from urllib.parse import urlparse

URGENT_KEYWORDS = [
    "urgent", "immediately", "verify your account", "suspended",
    "unauthorized login", "click here", "confirm your password",
    "expire in 24 hours", "security alert", "act now", "wire transfer"
]

SUSPICIOUS_TLDS = (".xyz", ".top", ".tk", ".ml", ".ga", ".cf", ".gq", ".icu", ".buzz")

def analyze_email(sender, subject, body):
    score = 0
    flags = []

    # 1. Check for suspicious sender domain
    domain_match = re.search(r"@([A-Za-z0-9.-]+)", sender)
    sender_domain = domain_match.group(1).lower() if domain_match else ""
    if any(char.isdigit() for char in sender_domain) or sender_domain.endswith(SUSPICIOUS_TLDS):
        score += 30
        flags.append(f"Suspicious sender domain: '{sender_domain}'")

    # 2. Check for urgent / manipulative language
    combined_text = f"{subject} {body}".lower()
    matched_words = [kw for kw in URGENT_KEYWORDS if kw in combined_text]
    if matched_words:
        score += min(30, len(matched_words) * 10)
        flags.append(f"Urgent/social-engineering phrases: {', '.join(matched_words)}")

    # 3. Extract and inspect URLs
    urls = re.findall(r"https?://[^\s)>\"']+", body)
    for url in urls:
        parsed = urlparse(url)
        host = parsed.hostname or ""
        if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host):
            score += 35
            flags.append(f"Raw IP address used in URL: {url}")
        elif host.endswith(SUSPICIOUS_TLDS) or "login-" in host or "verify-" in host:
            score += 25
            flags.append(f"Deceptive/lookalike URL domain: {url}")
        elif sender_domain and sender_domain not in host:
            score += 20
            flags.append(f"Link domain '{host}' does not match sender '{sender_domain}'")

    # 4. Determine Risk Level
    if score >= 60:
        risk = "HIGH RISK (PHISHING)"
    elif score >= 30:
        risk = "MEDIUM RISK (SUSPICIOUS)"
    else:
        risk = "LOW RISK (LIKELY SAFE)"

    return risk, score, flags

SAMPLES = [
    {
        "name": "Sample 1: Fake Microsoft 365 Security Alert",
        "sender": "Microsoft Security <alert@micros0ft-verify.xyz>",
        "subject": "URGENT: Unauthorized login detected - Verify your account",
        "body": "We detected an unusual sign-in. Your account will be suspended in 24 hours unless you confirm your password immediately at http://login-micros0ft-security.xyz/auth"
    },
    {
        "name": "Sample 2: Fake Bank Wire / KYC Update",
        "sender": "HDFC Support <support@hdfc-kyc-update.top>",
        "subject": "Security Alert: Your netbanking will expire in 24 hours",
        "body": "Dear Customer, act now and click here to complete KYC verification: http://192.168.45.12/hdfc/login"
    },
    {
        "name": "Sample 3: Fake HR Payroll Bonus Attachment",
        "sender": "HR Payroll <payroll@company-hr-portal.com>",
        "subject": "Urgent: Confirm Q4 Bonus Bank Details",
        "body": "Please verify your account and submit updated wire transfer details before 5 PM today at http://verify-payroll-bonus.icu/form"
    },
    {
        "name": "Sample 4: Legitimate GitHub Notification",
        "sender": "GitHub <noreply@github.com>",
        "subject": "[GitHub] A new SSH key was added to your account",
        "body": "Hey Sneha1909-lgtm, a new SSH key was added to your account. You can review your settings at https://github.com/settings/keys"
    }
]

if __name__ == "__main__":
    print("=" * 65)
    print("   AUTOMATED PHISHING EMAIL DETECTION & RISK ANALYZER")
    print("=" * 65)
    for sample in SAMPLES:
        risk, score, flags = analyze_email(sample["sender"], sample["subject"], sample["body"])
        print(f"\n[{sample['name']}]")
        print(f"  Sender : {sample['sender']}")
        print(f"  Subject: {sample['subject']}")
        print(f"  Verdict: {risk} (Score: {score}/100)")
        if flags:
            print("  Red Flags Detected:")
            for flag in flags:
                print(f"    - {flag}")
        else:
            print("  Red Flags Detected: None")
    print("\n" + "=" * 65)
