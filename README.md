# MailShield AI — Real-World NLP Email Spam & Phishing Detection Pipeline

A modular, industry-inspired B.Tech NLP project for **Email Spam & Phishing Detection** combining:
- **URL Separation & Heuristic Scanning**: Separates URLs from body text so random URL hashes don't pollute natural-language TF-IDF, extracts URL-specific tokens for a dedicated URL TF-IDF vectorizer, and flags IP-based URLs, URL shorteners (`bit.ly`, `tinyurl.com`), high-risk TLDs (`.xyz`, `.click`, `.top`), unencrypted `http://`, `@` obfuscation, deep subdomains, and phishing path keywords (`login`, `verify`, `otp`).
- **Lightweight RFC-5322 Email Header Audit**: Parses `From`, `Reply-To`, `Return-Path`, `Authentication-Results` (`SPF`, `DKIM`, `DMARC`), `Received` hops, and Subject urgency/uppercase ratios — while working cleanly even when only plain text is supplied.
- **Dual TF-IDF + Numerical Feature Pipeline**: Uses scikit-learn's `ColumnTransformer` to convert cleaned body text and URL tokens into TF-IDF vectors alongside scaled URL, header, and lexical features.
- **Imbalanced-Aware Evaluation (F1-Score First)**: Stratified **70% Train / 15% Validation / 15% Test** split, comparing `LogisticRegression`, `CalibratedLinearSVC`, `ComplementNB`, and `RandomForest` using **Spam F1-Score**, **Macro F1**, **Precision**, **Recall**, **PR-AUC**, and **ROC-AUC** (rather than relying on misleading accuracy).
- **Calibrated Confidence Percentages**: Outputs exact **Confidence %**, **Spam Probability %**, **Risk Tier** (`LOW`, `SUSPICIOUS`, `HIGH`, `CRITICAL`), and top contributing TF-IDF tokens.
- **Async `aiohttp` Full-Stack App + Optional Free Gemini AI Analyst**: Serves both REST APIs (single scan, `.eml` upload, concurrent batch CSV scan) and a modern SOC dashboard UI, with optional asynchronous Google Gemini integration (`GEMINI_API_KEY`).

---

## Project Structure

```text
mockai/
├── data/
│   └── sample_emails.csv            # Generated starter dataset (ham, spam, phishing + headers/URLs)
├── artifacts/
│   ├── spam_pipeline.joblib         # Saved winning scikit-learn pipeline
│   └── metrics.json                 # Validation comparison & held-out Test F1 metrics
├── src/
│   ├── config.py                    # Constants, splits, URL & keyword threat lists
│   ├── data_generator.py            # Synthetic multi-domain dataset generator
│   ├── data_loader.py               # CSV / .eml loader & stratified train/val/test splitter
│   ├── features/
│   │   ├── text_cleaner.py          # HTML stripping & URL separation
│   │   ├── url_analyzer.py          # URL risk scanner & URL tokenizer
│   │   ├── header_analyzer.py       # RFC-5322 header spoofing & SPF/DKIM/DMARC parser
│   │   └── feature_extractor.py     # Unified sklearn Transformer & email inspector
│   ├── modeling/
│   │   ├── pipeline.py              # ColumnTransformer (Body TF-IDF + URL TF-IDF + MinMaxScaler)
│   │   ├── evaluate.py              # F1, Precision, Recall, PR-AUC, ROC-AUC, Confusion Matrix
│   │   ├── train.py                 # Train/Val/Test split & F1-based model selection
│   │   └── predictor.py             # Confidence % inference & token contribution explainability
│   └── server/
│       ├── gemini_advisor.py        # Async aiohttp client for free Google Gemini API
│       ├── app.py                   # aiohttp web server & concurrent batch endpoints
│       └── static/                  # HTML / CSS / JS SOC dashboard UI
├── scripts/
│   ├── train_pipeline.py            # Train, evaluate, and save model artifacts
│   └── run_server.py                # Launch aiohttp server
└── tests/                           # Pytest unit & async aiohttp integration tests
```

---

## Quick Start

### 1. Install Dependencies (if needed)
```bash
pip install -r requirements.txt
```

### 2. Train & Evaluate the Model (70/15/15 Split, F1 Selection)
```bash
python scripts/train_pipeline.py
```
To train on your own CSV dataset (any CSV with `body`/`text`/`message` and `label`/`spam` columns, plus optional `subject` and `raw_headers`):
```bash
python scripts/train_pipeline.py --dataset path/to/your_emails.csv
```

### 3. (Optional) Configure Free Gemini API Key
Copy `.env.example` to `.env` and add your free key from Google AI Studio:
```env
GEMINI_API_KEY=your_key_here
GEMINI_MODEL=gemini-2.5-flash
```
You can also paste the key directly inside the **Gemini API Key** drawer in the web UI. The local TF-IDF + ML + URL + Header pipeline works 100% offline even without a key.

### 4. Start the `aiohttp` Web App
```bash
python scripts/run_server.py
```
Open `http://127.0.0.1:8080` in your browser.

### 5. Run Tests
```bash
pytest -v
```
