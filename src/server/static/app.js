const state = {
  samples: [],
  geminiKey: sessionStorage.getItem("mailshield_gemini_key") || "",
  latestResult: null,
};

const $ = (id) => document.getElementById(id);

function escapeHtml(str) {
  return String(str ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

// ----------------- TABS -----------------
document.querySelectorAll(".tab-link").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".tab-link").forEach((b) => b.classList.remove("active"));
    document.querySelectorAll(".tab-panel").forEach((p) => p.classList.remove("active"));
    btn.classList.add("active");
    const target = $(`tab-${btn.dataset.tab}`);
    if (target) target.classList.add("active");
  });
});

// ----------------- CHARACTER COUNTERS -----------------
$("subjectInput").addEventListener("input", (e) => {
  $("subjectLenHint").textContent = `${e.target.value.length} chars`;
});

$("bodyInput").addEventListener("input", (e) => {
  const words = e.target.value.trim().split(/\s+/).filter(Boolean).length;
  $("bodyWordHint").textContent = `${words} words`;
});

// ----------------- GEMINI KEY DRAWER -----------------
$("geminiKeyBtn").addEventListener("click", () => {
  $("geminiDrawer").classList.toggle("hidden");
  $("geminiKeyInput").value = state.geminiKey;
});

$("saveGeminiKeyBtn").addEventListener("click", () => {
  state.geminiKey = $("geminiKeyInput").value.trim();
  if (state.geminiKey) {
    sessionStorage.setItem("mailshield_gemini_key", state.geminiKey);
    $("useGeminiToggle").checked = true;
    $("geminiBadgeText").textContent = "Gemini: Custom Key Active";
  } else {
    sessionStorage.removeItem("mailshield_gemini_key");
  }
  $("geminiDrawer").classList.add("hidden");
});

$("clearGeminiKeyBtn").addEventListener("click", () => {
  state.geminiKey = "";
  $("geminiKeyInput").value = "";
  sessionStorage.removeItem("mailshield_gemini_key");
  $("geminiBadgeText").textContent = "Gemini 2.5: Active (.env)";
});

function buildHeaders() {
  const headers = { "Content-Type": "application/json" };
  if (state.geminiKey) {
    headers["X-Gemini-Api-Key"] = state.geminiKey;
  }
  return headers;
}

// ----------------- INITIAL LOAD -----------------
async function loadHealthAndSamples() {
  try {
    const [healthRes, samplesRes] = await Promise.all([
      fetch("/api/health"),
      fetch("/api/samples"),
    ]);

    const health = await healthRes.json();
    $("modelStatusText").textContent = health.model_loaded
      ? `Engine: ${health.model_name}`
      : "Engine: Model Not Found";

    if (health.gemini_env_configured || state.geminiKey) {
      $("useGeminiToggle").checked = true;
      $("geminiLiveBadge").classList.remove("hidden");
      $("geminiBadgeText").textContent = "Gemini 2.5: Active";
    }

    const samplesData = await samplesRes.json();
    state.samples = samplesData.samples || [];
    renderPresets(state.samples);
  } catch (err) {
    $("modelStatusText").textContent = "Engine: Offline";
  }
}

function renderPresets(samples) {
  const container = $("presetButtons");
  container.innerHTML = "";

  const extraPresets = [
    {
      id: "office365_quota",
      title: "🔑 Microsoft 365 Harvester",
      subject: "Action Required: Microsoft 365 Password Expires Today",
      raw_headers: "From: admin@micr0soft-auth.club\nReply-To: support@relay-promo.info\nAuthentication-Results: mx.receiver.local; spf=fail; dkim=none; dmarc=none",
      body: "Security Alert for Corporate User,\n\nYour mailbox quota is 99% full and your credentials expire today. Verify your password immediately to avoid disruption:\nhttp://micr0soft-auth.club/owa/login/auth?user=employee&token=9912\n\nIT Automated Helpdesk",
    }
  ];

  const allPresets = [...samples, ...extraPresets];

  allPresets.forEach((s) => {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "preset-chip";
    btn.textContent = s.title;
    btn.addEventListener("click", () => {
      $("subjectInput").value = s.subject;
      $("bodyInput").value = s.body;
      $("headersInput").value = s.raw_headers || "";
      $("subjectLenHint").textContent = `${s.subject.length} chars`;
      $("bodyWordHint").textContent = `${s.body.trim().split(/\s+/).filter(Boolean).length} words`;
      if (s.raw_headers) $("headersCollapse").open = true;
      runAnalyze();
    });
    container.appendChild(btn);
  });
}

// ----------------- SINGLE ANALYZE -----------------
async function runAnalyze() {
  const subj = ($("subjectInput").value || "").trim();
  const body = ($("bodyInput").value || "").trim();
  const hdrs = ($("headersInput").value || "").trim();

  if (!subj && !body && !hdrs) {
    alert("Please enter an email subject or body, or click one of the Quick Demo Presets above.");
    return;
  }

  const btn = $("analyzeBtn");
  btn.disabled = true;
  btn.innerHTML = `<span class="sparkle">&#10022;</span> Running Forensics...`;

  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), 7000);

  try {
    const res = await fetch("/api/analyze", {
      method: "POST",
      headers: buildHeaders(),
      signal: controller.signal,
      body: JSON.stringify({
        subject: subj,
        body: body,
        raw_headers: hdrs,
        use_gemini: $("useGeminiToggle").checked,
      }),
    });
    clearTimeout(timeoutId);

    const data = await res.json();
    if (!res.ok) {
      alert(data.error || "Analysis failed.");
      return;
    }
    state.latestResult = data;
    renderAnalysis(data);
  } catch (err) {
    clearTimeout(timeoutId);
    if (err.name === "AbortError") {
      alert("Scan request timed out. Please try again or uncheck the Gemini toggle for instant 10ms local ML analysis.");
    } else {
      alert("Connection error: " + err.message);
    }
  } finally {
    btn.disabled = false;
    btn.innerHTML = `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/></svg><span>Run Threat Analysis</span>`;
  }
}

$("analyzeForm").addEventListener("submit", (e) => {
  e.preventDefault();
  runAnalyze();
});

// ----------------- FILE UPLOAD & PARSER -----------------
function formatFileSize(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

function parseEmailTextClientSide(text, filename) {
  const isCsv = filename.endsWith(".csv") || text.trim().startsWith(("id,", "subject,", "body,", "text,", "label,"));
  if (isCsv) {
    const lines = text.trim().split("\n");
    if (lines.length > 1) {
      const headerLine = lines[0].toLowerCase();
      const headers = headerLine.split(",").map(h => h.trim().replace(/^["']|["']$/g, ''));
      const rowLine = lines[1];
      // Basic CSV field parser
      const values = rowLine.split(",").map(v => v.trim().replace(/^["']|["']$/g, ''));
      const row = {};
      headers.forEach((h, i) => { row[h] = values[i] || ""; });
      const subj = row["subject"] || row["title"] || `CSV Email (${filename})`;
      const body = row["body"] || row["text"] || row["message"] || row["email"] || rowLine;
      const rawHdrs = row["raw_headers"] || row["headers"] || "";
      return {
        subject: subj,
        body: body,
        headers: rawHdrs,
        note: `Loaded Row 1 of ${lines.length - 1} from CSV. Tip: Use "Batch CSV Scanner" tab to scan all rows at once.`
      };
    }
  }

  // Check for RFC-5322 style headers
  let subject = "";
  let headers = [];
  let body = "";
  const lines = text.split("\n");
  let inHeader = true;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (inHeader && line.trim() === "") {
      inHeader = false;
      continue;
    }
    if (inHeader) {
      headers.push(line);
      const lower = line.toLowerCase();
      if (lower.startsWith("subject:") && !subject) {
        subject = line.substring(8).trim();
      }
    } else {
      body += (body ? "\n" : "") + line;
    }
  }

  // If no clear headers, treat entire content as body
  if (!body && !subject) {
    body = text.trim();
    subject = filename.replace(/\.[^/.]+$/, "");
  }

  return {
    subject: subject || filename.replace(/\.[^/.]+$/, ""),
    body: body || text.trim(),
    headers: headers.join("\n"),
    note: "Email parsed and loaded into inspector."
  };
}

async function processUploadedEmailFile(file) {
  if (!file) return;

  try {
    const text = await file.text();
    const parsed = parseEmailTextClientSide(text, file.name);

    // Show loaded banner
    $("loadedFileName").textContent = file.name;
    $("loadedFileMeta").textContent = `${formatFileSize(file.size)} • ${parsed.note}`;
    $("fileLoadedBanner").classList.remove("hidden");

    // Populate form inputs
    $("subjectInput").value = parsed.subject;
    $("bodyInput").value = parsed.body;
    $("headersInput").value = parsed.headers || "";
    if (parsed.headers) $("headersCollapse").open = true;

    // Update character counters
    $("subjectLenHint").textContent = `${parsed.subject.length} chars`;
    $("bodyWordHint").textContent = `${parsed.body.trim().split(/\s+/).filter(Boolean).length} words`;

    // Trigger analysis immediately
    runAnalyze();
  } catch (err) {
    alert("Could not read file: " + err.message);
  }
}

// Inspector Dropzone & Click Events
const fileDropzone = $("fileDropzone");
if (fileDropzone) {
  fileDropzone.addEventListener("click", () => $("generalFileInput").click());
  fileDropzone.addEventListener("dragover", (e) => {
    e.preventDefault();
    fileDropzone.classList.add("dragover");
  });
  fileDropzone.addEventListener("dragleave", () => fileDropzone.classList.remove("dragover"));
  fileDropzone.addEventListener("drop", (e) => {
    e.preventDefault();
    fileDropzone.classList.remove("dragover");
    if (e.dataTransfer.files && e.dataTransfer.files[0]) {
      processUploadedEmailFile(e.dataTransfer.files[0]);
    }
  });
}

$("generalFileInput").addEventListener("change", (e) => {
  if (e.target.files && e.target.files[0]) {
    processUploadedEmailFile(e.target.files[0]);
  }
});

$("emlFileInput").addEventListener("change", (e) => {
  if (e.target.files && e.target.files[0]) {
    processUploadedEmailFile(e.target.files[0]);
  }
});

$("removeFileBtn").addEventListener("click", () => {
  $("fileLoadedBanner").classList.add("hidden");
  $("generalFileInput").value = "";
  $("emlFileInput").value = "";
});

// Clear Form Handler
$("clearFormBtn").addEventListener("click", () => {
  $("subjectInput").value = "";
  $("bodyInput").value = "";
  $("headersInput").value = "";
  $("subjectLenHint").textContent = "0 chars";
  $("bodyWordHint").textContent = "0 words";
  $("fileLoadedBanner").classList.add("hidden");
  $("generalFileInput").value = "";
  $("emlFileInput").value = "";
  $("resultsStack").classList.add("hidden");
  $("emptyState").classList.remove("hidden");
  state.latestResult = null;
});

// ----------------- BATCH CSV SCANNER -----------------
const batchDropzone = $("batchDropzone");
if (batchDropzone) {
  batchDropzone.addEventListener("click", () => $("batchCsvInput").click());
  batchDropzone.addEventListener("dragover", (e) => {
    e.preventDefault();
    batchDropzone.classList.add("dragover");
  });
  batchDropzone.addEventListener("dragleave", () => batchDropzone.classList.remove("dragover"));
  batchDropzone.addEventListener("drop", (e) => {
    e.preventDefault();
    batchDropzone.classList.remove("dragover");
    if (e.dataTransfer.files && e.dataTransfer.files[0]) {
      handleBatchUpload(e.dataTransfer.files[0]);
    }
  });
}

const triggerBatchBtn = $("triggerBatchBrowseBtn");
if (triggerBatchBtn) {
  triggerBatchBtn.addEventListener("click", () => $("batchCsvInput").click());
}

$("batchCsvInput").addEventListener("change", (e) => {
  if (e.target.files && e.target.files[0]) {
    handleBatchUpload(e.target.files[0]);
  }
});

async function handleBatchUpload(file) {
  if (!file) return;

  $("batchFileName").textContent = file.name;
  $("batchFileMeta").textContent = `${formatFileSize(file.size)} • Uploading and scanning asynchronously...`;
  $("batchStatusPill").textContent = "Scanning...";
  $("batchLoadedBanner").classList.remove("hidden");

  const form = new FormData();
  form.append("file", file);

  try {
    const res = await fetch("/api/batch", { method: "POST", body: form });
    const data = await res.json();

    if (!res.ok) {
      alert(data.error || "Batch scan failed.");
      $("batchStatusPill").textContent = "Error";
      return;
    }

    $("batchStatusPill").textContent = `Done (${data.summary.total} emails)`;
    $("batchFileMeta").textContent = `${formatFileSize(file.size)} • Completed in aiohttp async pipeline`;
    $("batchKpis").classList.remove("hidden");
    $("batchTableWrap").classList.remove("hidden");

    $("kpiTotal").textContent = data.summary.total;
    $("kpiSpam").textContent = data.summary.spam_count;
    $("kpiHam").textContent = data.summary.ham_count;
    $("kpiAvgConf").textContent = `${data.summary.avg_confidence_pct}%`;

    $("batchTableBody").innerHTML = data.results
      .map(
        (r) => `
        <tr>
          <td style="font-family: var(--font-mono); font-size: 0.76rem;">${escapeHtml(r.id)}</td>
          <td>${escapeHtml(r.subject)}</td>
          <td><span class="badge verdict-badge ${r.label === "SPAM" ? "spam" : "ham"}">${escapeHtml(r.label)}</span></td>
          <td><strong>${r.confidence_pct.toFixed(1)}%</strong></td>
          <td><span class="badge risk-tier-badge ${r.risk_tier}">${escapeHtml(r.risk_tier)}</span></td>
          <td>${r.url_count}</td>
          <td>${r.url_risk_score}</td>
          <td>${r.header_risk_score}</td>
        </tr>`
      )
      .join("");
  } catch (err) {
    alert("Connection error: " + err.message);
  } finally {
    $("batchCsvInput").value = "";
  }
}

// ----------------- RENDER RESULTS -----------------
function renderAnalysis(data) {
  try {
    _renderAnalysisInternal(data);
  } catch (err) {
    console.error("Render error:", err);
    alert("Error displaying analysis: " + err.message);
  }
}

function _renderAnalysisInternal(data) {
  $("emptyState").classList.add("hidden");
  $("resultsStack").classList.remove("hidden");

  // Radial Gauge Animation
  const circumference = 2 * Math.PI * 50;
  const pct = Number(data.confidence_pct || 0);
  const offset = circumference - (pct / 100) * circumference;
  const fill = $("gaugeFill");

  fill.style.strokeDashoffset = offset;
  fill.style.stroke = data.is_spam ? "var(--rose)" : "var(--emerald)";

  $("confidencePct").textContent = `${pct.toFixed(1)}%`;
  $("confidencePct").style.color = data.is_spam ? "var(--rose)" : "var(--emerald)";

  // Badges & Title
  const badge = $("verdictBadge");
  badge.textContent = data.label === "SPAM" ? "SPAM / PHISHING" : "LEGITIMATE (HAM)";
  badge.className = `badge verdict-badge ${data.is_spam ? "spam" : "ham"}`;

  const riskBadge = $("riskBadge");
  riskBadge.textContent = `${data.risk_tier} RISK`;
  riskBadge.className = `badge risk-tier-badge ${data.risk_tier}`;

  $("verdictTitle").textContent = data.is_spam
    ? "Malicious or High-Risk Inbound Email Detected"
    : "Clean & Verified Inbound Communication";

  $("modelCaption").textContent = `Classifier: ${data.model_used} • Dual TF-IDF Vectorizer (Body + URL) + 27 Heuristics`;

  // Probabilities
  $("hamProbText").textContent = `${data.ham_probability_pct.toFixed(1)}%`;
  $("spamProbText").textContent = `${data.spam_probability_pct.toFixed(1)}%`;
  $("hamProbBar").style.width = `${data.ham_probability_pct}%`;
  $("spamProbBar").style.width = `${data.spam_probability_pct}%`;

  // Gemini Intelligence
  const gem = data.gemini_analysis;
  if (gem && (gem.summary || gem.error)) {
    $("geminiCard").classList.remove("hidden");
    $("geminiModelPill").textContent = gem.model || "gemini-2.5-flash";

    if (gem.summary) {
      $("geminiSummary").textContent = gem.summary;
      $("geminiActionText").textContent = gem.recommended_action || "Block sender domain and alert recipient.";
      $("geminiActionBox").classList.remove("hidden");
    } else {
      $("geminiSummary").textContent = gem.error;
      $("geminiActionBox").classList.add("hidden");
    }
  } else {
    $("geminiCard").classList.add("hidden");
  }

  // URL Forensics
  const urlInfo = data.url_analysis;
  $("urlScorePill").textContent = `Threat Index: ${urlInfo.url_risk_score} / 100 (${urlInfo.url_count} URLs)`;
  const urlList = $("urlListContainer");

  if (!urlInfo.urls || !urlInfo.urls.length) {
    urlList.innerHTML = `<p class="card-sub" style="padding: 10px 0;">No embedded hyperlinks identified in payload.</p>`;
  } else {
    urlList.innerHTML = urlInfo.urls
      .map((u) => {
        const isHigh = u.risk_score > 35;
        const flagsHtml = u.flags
          .map((f) => `<span class="flag-badge ${f === "Standard HTTPS link" ? "clean" : ""}">${escapeHtml(f)}</span>`)
          .join("");

        return `
          <div class="url-card-item">
            <div class="url-card-top">
              <span class="url-text-code">${escapeHtml(u.url)}</span>
              <span class="url-risk-pill ${isHigh ? "high" : "safe"}">Risk: ${u.risk_score}</span>
            </div>
            <div class="flag-chips">${flagsHtml}</div>
          </div>`;
      })
      .join("");
  }

  // Header Audit Matrix
  const hdr = data.header_analysis;
  $("headerScorePill").textContent = hdr.header_present
    ? `Spoofing Index: ${hdr.header_risk_score} / 100`
    : "No Headers Supplied (Body Only)";

  const authStatusClass = (s) => (s === "pass" ? "pass" : s === "fail" || s === "softfail" ? "fail" : "");

  $("authGrid").innerHTML = `
    <div class="auth-tile ${authStatusClass(hdr.spf_status)}">
      <span class="auth-tile-label">SPF Check</span>
      <strong>${escapeHtml(hdr.spf_status)}</strong>
    </div>
    <div class="auth-tile ${authStatusClass(hdr.dkim_status)}">
      <span class="auth-tile-label">DKIM Signature</span>
      <strong>${escapeHtml(hdr.dkim_status)}</strong>
    </div>
    <div class="auth-tile ${authStatusClass(hdr.dmarc_status)}">
      <span class="auth-tile-label">DMARC Policy</span>
      <strong>${escapeHtml(hdr.dmarc_status)}</strong>
    </div>
  `;

  const hdrFindings = hdr.findings && hdr.findings.length
    ? hdr.findings
    : ["No authentication anomalies or spoofing flags detected."];

  $("headerFindings").innerHTML = hdrFindings.map((f) => `<li>${escapeHtml(f)}</li>`).join("");

  // Keyword Chips & TF-IDF Vectors
  const allKw = [...(data.keywords.urgency || []), ...(data.keywords.financial_promo || [])];
  $("keywordChips").innerHTML = allKw.length
    ? allKw.map((k) => `<span class="trigger-chip">${escapeHtml(k)}</span>`).join("")
    : `<span class="card-sub">No known urgency or monetary incentive triggers found.</span>`;

  const feats = data.top_contributing_features || [];
  const maxImpact = Math.max(0.001, ...feats.map((f) => Math.abs(f.impact)));

  $("tfidfBars").innerHTML = feats
    .map((f) => {
      const widthPct = Math.min(100, Math.round((Math.abs(f.impact) / maxImpact) * 100));
      return `
        <div class="tfidf-row-item">
          <span class="tfidf-name-span" title="${escapeHtml(f.feature)}">${escapeHtml(f.feature)}</span>
          <div class="tfidf-bar-track">
            <div class="tfidf-bar-fill ${f.direction}" style="width: ${widthPct}%"></div>
          </div>
          <span style="font-family: var(--font-mono); font-size: 0.74rem;">${f.impact >= 0 ? "+" : ""}${f.impact.toFixed(3)}</span>
        </div>`;
    })
    .join("");
}

// ----------------- COPY REPORT -----------------
$("copySocReportBtn").addEventListener("click", () => {
  if (!state.latestResult) return;
  const d = state.latestResult;
  const text = `=== MAILSHIELD AI INCIDENT FORENSIC REPORT ===
Verdict: ${d.label} (${d.confidence_pct}% Confidence, ${d.risk_tier} Risk)
Model: ${d.model_used}
Spam Probability: ${d.spam_probability_pct}% | Ham Probability: ${d.ham_probability_pct}%

Gemini Threat Narrative:
${d.gemini_analysis?.summary || "N/A"}

Recommended Action:
${d.gemini_analysis?.recommended_action || "N/A"}

URL Analysis:
Count: ${d.url_analysis.url_count} | Risk Score: ${d.url_analysis.url_risk_score} / 100

Header Authentication:
SPF: ${d.header_analysis.spf_status} | DKIM: ${d.header_analysis.dkim_status} | DMARC: ${d.header_analysis.dmarc_status}
=================================================`;

  navigator.clipboard.writeText(text).then(() => {
    const btn = $("copySocReportBtn");
    const original = btn.innerHTML;
    btn.innerHTML = `&#10003; Copied!`;
    setTimeout(() => { btn.innerHTML = original; }, 2000);
  });
});

// ----------------- BENCHMARKS TAB -----------------
async function loadMetrics() {
  try {
    const res = await fetch("/api/metrics");
    if (!res.ok) return;

    const m = await res.json();
    $("bestModelPill").textContent = `Selected: ${m.best_model}`;
    $("metricNote").textContent = m.metric_note;

    const tm = m.test_metrics;
    $("testKpis").innerHTML = `
      <div class="stat-card safe">
        <span class="stat-label">Spam F1-Score</span>
        <strong class="stat-num">${(tm.f1_spam * 100).toFixed(2)}%</strong>
      </div>
      <div class="stat-card">
        <span class="stat-label">Macro F1</span>
        <strong class="stat-num">${(tm.f1_macro * 100).toFixed(2)}%</strong>
      </div>
      <div class="stat-card">
        <span class="stat-label">Precision</span>
        <strong class="stat-num">${(tm.precision_spam * 100).toFixed(2)}%</strong>
      </div>
      <div class="stat-card">
        <span class="stat-label">Recall</span>
        <strong class="stat-num">${(tm.recall_spam * 100).toFixed(2)}%</strong>
      </div>
      <div class="stat-card">
        <span class="stat-label">PR-AUC</span>
        <strong class="stat-num">${(tm.pr_auc * 100).toFixed(2)}%</strong>
      </div>
      <div class="stat-card">
        <span class="stat-label">ROC-AUC</span>
        <strong class="stat-num">${(tm.roc_auc * 100).toFixed(2)}%</strong>
      </div>
    `;

    const comp = m.validation_comparison || {};
    $("modelComparisonList").innerHTML = Object.entries(comp)
      .map(([name, val]) => {
        const isBest = name === m.best_model;
        return `
          <div class="tournament-item ${isBest ? "winner" : ""}">
            <div class="tournament-top">
              <strong>${escapeHtml(name)} ${isBest ? "&#9733; Selected" : ""}</strong>
              <span>Spam F1: <strong>${(val.f1_spam * 100).toFixed(2)}%</strong></span>
            </div>
            <div class="f1-track">
              <div class="f1-fill" style="width: ${(val.f1_spam * 100).toFixed(1)}%"></div>
            </div>
            <div class="tournament-subs">
              <span>Precision: ${(val.precision_spam * 100).toFixed(1)}%</span>
              <span>Recall: ${(val.recall_spam * 100).toFixed(1)}%</span>
              <span>PR-AUC: ${(val.pr_auc * 100).toFixed(1)}%</span>
              <span>Macro F1: ${(val.f1_macro * 100).toFixed(1)}%</span>
            </div>
          </div>`;
      })
      .join("");

    const cm = tm.confusion_matrix;
    $("confusionMatrixGrid").innerHTML = `
      <div class="cm-quadrant tn">
        <span class="cm-label">True Negative (Ham)</span>
        <span class="cm-val">${cm.tn}</span>
      </div>
      <div class="cm-quadrant fp">
        <span class="cm-label">False Positive (False Alarm)</span>
        <span class="cm-val">${cm.fp}</span>
      </div>
      <div class="cm-quadrant fn">
        <span class="cm-label">False Negative (Missed Spam)</span>
        <span class="cm-val">${cm.fn}</span>
      </div>
      <div class="cm-quadrant tp">
        <span class="cm-label">True Positive (Blocked Spam)</span>
        <span class="cm-val">${cm.tp}</span>
      </div>
    `;

    const ds = m.dataset;
    $("splitSummary").innerHTML = `
      <strong>Stratified Split:</strong> ${ds.total_samples} Emails (${ds.ham_samples} Ham, ${ds.spam_samples} Spam) &bull;
      Train: <strong>${ds.splits.train}</strong> | Val: <strong>${ds.splits.validation}</strong> | Test: <strong>${ds.splits.test}</strong><br/>
      <strong>Feature Dimensions:</strong> ${m.feature_space.body_tfidf_features} Body TF-IDF N-Grams + ${m.feature_space.url_tfidf_features} URL TF-IDF Tokens + ${m.feature_space.engineered_numeric_features} Engineering Heuristics.
    `;
  } catch (err) {
    // Ignore if metrics not ready
  }
}

// Start
loadHealthAndSamples();
loadMetrics();
