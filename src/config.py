"""Central configuration, constants, and domain heuristics."""

from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
ARTIFACTS_DIR = BASE_DIR / "artifacts"
DEFAULT_DATASET_PATH = DATA_DIR / "sample_emails.csv"
MODEL_PATH = ARTIFACTS_DIR / "spam_pipeline.joblib"
METRICS_PATH = ARTIFACTS_DIR / "metrics.json"

RANDOM_STATE = 42
TRAIN_RATIO = 0.70
VAL_RATIO = 0.15
TEST_RATIO = 0.15

URL_SHORTENERS = frozenset({
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "adf.ly", "cutt.ly", "rb.gy", "shorturl.at", "tiny.cc",
    "rebrand.ly", "soo.gd", "clk.im", "v.gd"
})

SUSPICIOUS_TLDS = frozenset({
    "xyz", "top", "club", "info", "biz", "click", "link", "work",
    "gq", "tk", "ml", "cf", "ga", "buzz", "loan", "win", "zip",
    "mov", "monster", "icu", "cam", "rest", "cfd", "sbs"
})

SUSPICIOUS_URL_KEYWORDS = frozenset({
    "login", "signin", "verify", "verification", "secure", "security",
    "update", "account", "banking", "confirm", "password", "credential",
    "wallet", "crypto", "claim", "reward", "gift", "invoice", "suspend",
    "unlock", "webscr", "paypal", "reset", "auth", "otp"
})

URGENCY_KEYWORDS = frozenset({
    "urgent", "immediately", "action required", "suspended", "verify now",
    "account locked", "expire", "expires today", "limited time", "act now",
    "final notice", "unauthorized", "unusual activity", "security alert",
    "click below", "confirm your identity", "last warning", "within 24 hours",
    "terminated", "deactivated"
})

FINANCIAL_PROMO_KEYWORDS = frozenset({
    "winner", "congratulations", "prize", "lottery", "free money", "cash",
    "wire transfer", "bitcoin", "crypto", "investment", "guaranteed",
    "100% free", "no credit check", "loan approved", "claim your",
    "bonus", "jackpot", "discount", "earn from home", "passive income",
    "refund", "tax rebate", "inheritance", "million dollars"
})
