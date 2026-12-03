"""Generate a realistic multi-domain email dataset with RFC-style headers and URLs.

Produces a mildly imbalanced dataset (~32% spam/phishing, ~68% ham) so that
F1-score, Precision, and Recall provide meaningful signal over raw accuracy.
"""

from __future__ import annotations

import random
from pathlib import Path
from typing import List, Dict

import pandas as pd

from src.config import DEFAULT_DATASET_PATH, RANDOM_STATE


_HAM_SENDERS = [
    ("notifications@github.com", "github.com", "pass", "pass", "pass"),
    ("billing@aws.amazon.com", "amazonses.com", "pass", "pass", "pass"),
    ("no-reply@accounts.google.com", "google.com", "pass", "pass", "pass"),
    ("support@stripe.com", "stripe.com", "pass", "pass", "pass"),
    ("hr@acmecorp.com", "acmecorp.com", "pass", "pass", "pass"),
    ("noreply@coursera.org", "coursera.org", "pass", "pass", "pass"),
    ("orders@amazon.in", "amazon.in", "pass", "pass", "pass"),
    ("advisor@university.edu", "university.edu", "pass", "pass", "pass"),
    ("alerts@hdfcbank.net", "hdfcbank.net", "pass", "pass", "pass"),
    ("digest@medium.com", "medium.com", "pass", "pass", "pass"),
]

_SPAM_SENDERS = [
    ("security@paypa1-verify.xyz", "mailer-unknown.top", "fail", "fail", "fail"),
    ("admin@account-update-alert.click", "bounce-99.biz", "softfail", "none", "fail"),
    ("support@micr0soft-auth.club", "relay-promo.info", "fail", "none", "none"),
    ("rewards@mega-jackpot-claim.win", "promo-bulk.xyz", "fail", "fail", "fail"),
    ("billing@netf1ix-renewal.work", "fastmail-bulk.tk", "softfail", "fail", "fail"),
    ("hr-payroll@docu-sign-login.icu", "send-server.gq", "fail", "none", "fail"),
    ("crypto-desk@airdrop-bonus.buzz", "node44.club", "none", "none", "fail"),
    ("noreply@bank-kyc-portal.top", "unknown-host.ml", "fail", "fail", "fail"),
    # Some spam with partially passing SPF to avoid trivial single-feature leakage
    ("offers@deals-express.info", "deals-express.info", "pass", "none", "none"),
    ("promo@flash-credit-hub.biz", "flash-credit-hub.biz", "pass", "pass", "none"),
]

_NAMES = [
    "Aarav", "Priya", "Rohan", "Ananya", "Vikram", "Sneha", "Karthik",
    "Meera", "Arjun", "Divya", "Rahul", "Neha", "Siddharth", "Pooja",
]

_PROJECTS = [
    "nlp-spam-classifier", "cloud-billing-api", "campus-portal",
    "analytics-dashboard", "mlops-pipeline", "mobile-auth-service",
]

_HAM_TEMPLATES: List[Dict[str, str]] = [
    {
        "subject": "Pull Request #{num} merged in {project}",
        "body": (
            "Hi {name},\n\nYour pull request #{num} ('Refactor TF-IDF tokenizer and add unit tests') "
            "has been reviewed and merged into main by the engineering team.\n"
            "View the build log and commit diff at https://github.com/org/{project}/pull/{num}.\n\n"
            "Best regards,\nGitHub Notifications"
        ),
    },
    {
        "subject": "Monthly cloud usage summary for {project}",
        "body": (
            "Hello {name},\n\nYour billing statement for {project} is now available. "
            "Total compute and storage charges for this cycle are $18.40, which matches your budget threshold.\n"
            "Download your PDF invoice from the console: https://console.aws.amazon.com/billing/home?region=ap-south-1\n\n"
            "Thank you for building with AWS."
        ),
    },
    {
        "subject": "Team sync rescheduled to Thursday 10:30 AM",
        "body": (
            "Hi {name},\n\nQuick update: our sprint planning and B.Tech capstone review has been moved "
            "to Thursday at 10:30 AM IST in Lab 304. Please review the agenda document before the meeting: "
            "https://docs.google.com/document/d/capstone-agenda-{num}/edit\n\nThanks,\nDr. Sharma"
        ),
    },
    {
        "subject": "Your order #{num} has been shipped",
        "body": (
            "Dear {name},\n\nGood news! Your package containing 'Designing Data-Intensive Applications' "
            "has shipped and is scheduled for delivery tomorrow by 8 PM.\n"
            "Track your shipment here: https://www.amazon.in/gp/your-account/order-details?orderID={num}\n\n"
            "Regards,\nAmazon Customer Service"
        ),
    },
    {
        "subject": "Security notice: New sign-in from your trusted device",
        "body": (
            "Hi {name},\n\nWe noticed a sign-in to your Google Account from Chrome on Windows in Bengaluru. "
            "If this was you, no action is needed. You can review recent security events anytime at "
            "https://myaccount.google.com/security-checkup.\n\nGoogle Security Team"
        ),
    },
    {
        "subject": "Payment receipt #{num} from Stripe",
        "body": (
            "Hello {name},\n\nWe received your payment of $12.00 for your developer sandbox subscription. "
            "No further action is required on your part. View receipt: https://dashboard.stripe.com/receipts/{num}\n\n"
            "Stripe Billing"
        ),
    },
    {
        "subject": "Weekly ML Engineering Digest — Issue #{num}",
        "body": (
            "Hi {name},\n\nTop reads this week:\n"
            "1. Precision vs Recall in imbalanced fraud detection\n"
            "2. Lightweight email header parsing in Python\n"
            "Read the full issue at https://medium.com/ml-engineering/issue-{num}.\n\n"
            "Unsubscribe anytime from your account preferences."
        ),
    },
    {
        "subject": "Reminder: Submit NLP project interim report by Friday",
        "body": (
            "Dear {name},\n\nPlease upload your interim report covering dataset splitting, TF-IDF vectorization, "
            "and F1-score evaluation metrics to the university portal before 5:00 PM Friday.\n"
            "Submission link: https://portal.university.edu/courses/cs402/assignments/{num}\n\n"
            "Best,\nDepartment of Computer Science"
        ),
    },
    {
        "subject": "Transaction alert: INR 1,450 debited via UPI",
        "body": (
            "Dear {name},\n\nYour account ending in 4821 was debited INR 1,450.00 at Metro Books. "
            "Available balance is updated in your mobile banking app. For legitimate statement inquiries, "
            "visit https://www.hdfcbank.net/personal/ways-to-bank/netbanking.\n\nHDFC Bank Alerts"
        ),
    },
    {
        "subject": "Re: API documentation for {project}",
        "body": (
            "Hey {name},\n\nI pushed the OpenAPI schema updates and fixed the async timeout bug we saw yesterday. "
            "Can you pull the latest branch and run pytest locally? Let me know if any test fails.\n\nCheers,\nRohan"
        ),
    },
    # Legitimate marketing/newsletter ham (has promo words & links, but clean domain & auth)
    {
        "subject": "Member exclusive: 25% discount on annual cloud developer plan #{num}",
        "body": (
            "Hi {name},\n\nAs a verified developer member, you can claim a 25% discount on your annual workspace "
            "renewal before Friday. No action needed if you prefer monthly billing.\n"
            "Manage your plan securely at https://billing.acmecorp.com/plans/offer-{num}.\n\n"
            "Unsubscribe anytime | AcmeCorp Cloud"
        ),
    },
    {
        "subject": "Action required: Review your semester course registration #{num}",
        "body": (
            "Dear {name},\n\nPlease confirm your elective choices for the upcoming semester before 5 PM. "
            "Log in via the campus SSO portal at https://portal.university.edu/student/verify?id={num}.\n\n"
            "Academic Office"
        ),
    },
]

_SPAM_TEMPLATES: List[Dict[str, str]] = [
    {
        "subject": "URGENT: Your PayPal account has been SUSPENDED!!",
        "body": (
            "Dear Customer,\n\nWe detected unauthorized login attempts on your account. "
            "Your access will be permanently terminated within 24 hours unless you verify your identity immediately!\n"
            "Click below to restore access now: http://192.168.45.12/paypal/login/verify.php?id={num}\n"
            "Failure to confirm your password and billing card will result in account closure."
        ),
    },
    {
        "subject": "CONGRATULATIONS! You Won a $1,000,000 Cash Prize #{num}",
        "body": (
            "CONGRATULATIONS {name}!!\n\nYour email was randomly selected in our international lottery draw! "
            "Claim your 100% FREE cash bonus of $1,000,000 USD today! Limited time offer — expires today!\n"
            "Claim your reward here: https://bit.ly/claim-prize-{num} or http://mega-jackpot-claim.win/winner?ref={num}\n"
            "Reply with your bank details for instant wire transfer."
        ),
    },
    {
        "subject": "Action Required: Microsoft 365 Password Expires Today",
        "body": (
            "Security Alert for {name},\n\nYour corporate mailbox quota is 99% full and your password expires today. "
            "Verify your credentials immediately to avoid losing incoming messages:\n"
            "http://micr0soft-auth.club/owa/login/auth?user={name}&token={num}\n"
            "IT Helpdesk Automated Notice"
        ),
    },
    {
        "subject": "Final Notice: Netflix Subscription Payment Failed",
        "body": (
            "Hi {name},\n\nYour last payment was declined. Update your credit card within 12 hours or your "
            "membership will be deactivated.\n"
            "Update billing now: https://tinyurl.com/netflix-fix-{num}\n"
            "Alternative link: http://netf1ix-renewal.work/account/confirm?id={num}"
        ),
    },
    {
        "subject": "Earn $5,000/week Passive Income with Crypto Arbitrage!",
        "body": (
            "Hello {name},\n\nGuaranteed 300% returns in 7 days! No experience needed, zero risk investment! "
            "Join our exclusive Bitcoin wallet airdrop before slots close in 2 hours.\n"
            "Connect your wallet now: http://airdrop-bonus.buzz/wallet/claim?code={num}\n"
            "Act now and receive a $500 instant bonus!"
        ),
    },
    {
        "subject": "KYC Update Mandatory — Account Locked Warning",
        "body": (
            "Dear Account Holder,\n\nYour bank KYC verification is overdue. Your debit card and UPI "
            "will be blocked tonight unless you submit your PAN and OTP immediately.\n"
            "Complete KYC: http://203.0.113.77/kyc-portal/verify-otp.html?ref={num}\n"
            "Customer Care Desk"
        ),
    },
    {
        "subject": "Unpaid Invoice #{num} — Immediate Wire Transfer Requested",
        "body": (
            "Hi {name},\n\nPlease find attached the overdue invoice #{num} for $4,850.00. "
            "Review and approve the DocuSign payment portal immediately to avoid late penalties:\n"
            "https://docu-sign-login.icu/invoice/view/secure-login?doc={num}\n"
            "Regards,\nAccounts Payable"
        ),
    },
    {
        "subject": "Instant Personal Loan Approved — No Credit Check Required!",
        "body": (
            "Good news {name}!\n\nYou are pre-approved for up to $25,000 cash loan at 0% interest for 12 months. "
            "No credit check, instant approval in 5 minutes!\n"
            "Apply here: https://rb.gy/fast-loan-{num} or http://flash-credit-hub.biz/apply/verify?id={num}"
        ),
    },
    {
        "subject": "Tax Rebate Refund Pending: $842.50 Ready to Claim",
        "body": (
            "Notice to Taxpayer,\n\nOur records indicate you are eligible for a tax rebate of $842.50. "
            "Submit your banking credentials on our secure portal within 24 hours:\n"
            "http://account-update-alert.click/refund/claim/login?id={num}"
        ),
    },
    {
        "subject": "Exclusive 90% Discount Luxury Watches — Today Only!!!",
        "body": (
            "LIMITED TIME FLASH SALE!\n\nGet designer watches at 90% OFF! 100% authentic guarantee, free worldwide shipping!\n"
            "Shop now before stock runs out: https://cutt.ly/watch-deal-{num}\n"
            "Use code FREE90 at http://deals-express.info/checkout?item={num}"
        ),
    },
    # Subtle / low-noise spear-phishing without ALL-CAPS or obvious lottery clichés
    {
        "subject": "Quick follow-up on document #{num}",
        "body": (
            "Hi {name},\n\nCould you review the updated statement and confirm your details when you get a minute? "
            "I shared it via https://docu-sign-login.icu/view/{num}. Thanks!"
        ),
    },
    {
        "subject": "Billing update needed for subscription #{num}",
        "body": (
            "Hello {name},\n\nWe noticed an issue processing your monthly renewal. Please update your payment "
            "method at https://bit.ly/billing-sync-{num} so your access continues uninterrupted."
        ),
    },
]


_HAM_CLOSINGS = [
    "Best regards,\nSupport Team",
    "Thanks,\nEngineering Operations",
    "Sent automatically — please do not reply directly.",
    "Let us know if you need any clarification.",
]

_SPAM_CLOSINGS = [
    "Respond immediately to avoid permanent suspension.",
    "Limited time window — act before midnight!",
    "Automated Security Verification Department",
    "Click the secure link above to proceed.",
]


def _build_raw_headers(
    from_addr: str,
    reply_to_domain: str,
    spf: str,
    dkim: str,
    dmarc: str,
    subject: str,
    hops: int,
    rng: random.Random,
) -> str:
    """Create realistic RFC-5322 email headers."""
    from_domain = from_addr.split("@")[1]
    reply_addr = f"bounce@{reply_to_domain}" if reply_to_domain != from_domain else from_addr
    return_path = f"<bounce-{rng.randint(100, 999)}@{reply_to_domain}>"
    received_lines = "\n".join(
        f"Received: from mail-relay-{i}.{reply_to_domain} (10.{rng.randint(1, 250)}.{rng.randint(1, 250)}.{i}) by mx.receiver.local; Tue, 25 Nov 2026 10:{10+i:02d}:00 +0000"
        for i in range(1, hops + 1)
    )
    return (
        f"From: {from_addr}\n"
        f"Reply-To: {reply_addr}\n"
        f"Return-Path: {return_path}\n"
        f"Subject: {subject}\n"
        f"Authentication-Results: mx.receiver.local; spf={spf}; dkim={dkim}; dmarc={dmarc}\n"
        f"Received-SPF: {spf}\n"
        f"{received_lines}"
    )


def generate_dataset(
    output_path: Path = DEFAULT_DATASET_PATH,
    num_samples: int = 1200,
    spam_ratio: float = 0.33,
    seed: int = RANDOM_STATE,
) -> pd.DataFrame:
    """Generate a realistic synthetic dataset of ham, spam, and phishing emails."""
    rng = random.Random(seed)
    n_spam = int(num_samples * spam_ratio)
    n_ham = num_samples - n_spam

    rows: List[Dict[str, object]] = []

    for i in range(n_ham):
        tpl = rng.choice(_HAM_TEMPLATES)
        name = rng.choice(_NAMES)
        project = rng.choice(_PROJECTS)
        num = rng.randint(1000, 99999)
        subject = tpl["subject"].format(name=name, project=project, num=num)
        body = tpl["body"].format(name=name, project=project, num=num)
        if rng.random() < 0.35:
            body = f"{body}\n{rng.choice(_HAM_CLOSINGS)}"
        from_addr, reply_dom, spf, dkim, dmarc = rng.choice(_HAM_SENDERS)
        hops = rng.randint(1, 3)
        # Occasionally omit headers (25% of records) or simulate forwarded/missing DKIM
        if rng.random() < 0.08:
            dkim = "none"
        raw_headers = (
            _build_raw_headers(from_addr, reply_dom, spf, dkim, dmarc, subject, hops, rng)
            if rng.random() > 0.25
            else ""
        )
        # 2.5% borderline/ambiguous marketing or forwarded mail noise
        label = 1 if rng.random() < 0.025 else 0
        rows.append(
            {
                "id": f"ham_{i+1:04d}",
                "subject": subject,
                "body": body,
                "raw_headers": raw_headers,
                "label": label,
                "category": "spam" if label == 1 else "ham",
            }
        )

    for i in range(n_spam):
        tpl = rng.choice(_SPAM_TEMPLATES)
        name = rng.choice(_NAMES)
        num = rng.randint(1000, 99999)
        subject = tpl["subject"].format(name=name, num=num)
        body = tpl["body"].format(name=name, num=num)
        if rng.random() < 0.35:
            body = f"{body}\n{rng.choice(_SPAM_CLOSINGS)}"
        from_addr, reply_dom, spf, dkim, dmarc = rng.choice(_SPAM_SENDERS)
        hops = rng.randint(2, 6)
        raw_headers = (
            _build_raw_headers(from_addr, reply_dom, spf, dkim, dmarc, subject, hops, rng)
            if rng.random() > 0.25
            else ""
        )
        category = "phishing" if any(k in subject.lower() or k in body.lower() for k in ("verify", "password", "kyc", "suspended", "docusign", "invoice")) else "spam"
        # 2.5% borderline false-negative simulation (e.g. cold outreach vs spam)
        label = 0 if rng.random() < 0.025 else 1
        rows.append(
            {
                "id": f"spam_{i+1:04d}",
                "subject": subject,
                "body": body,
                "raw_headers": raw_headers,
                "label": label,
                "category": category if label == 1 else "ham",
            }
        )

    rng.shuffle(rows)
    df = pd.DataFrame(rows)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    df.to_csv(output_path, index=False)
    return df


if __name__ == "__main__":
    generated = generate_dataset()
    print(f"Generated {len(generated)} emails at {DEFAULT_DATASET_PATH}")
    print(generated["label"].value_counts().to_dict())
