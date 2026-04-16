// NetGuardians Popup Script
// Handles all UI interactions, tab switching, data rendering, and AI features

document.addEventListener("DOMContentLoaded", () => {
  // ── State ──────────────────────────────────────────────────────────────
  let currentHostname = "";
  let currentAnalysis = null;
  let hasApiKey = false;

  // ── Tab navigation ──────────────────────────────────────────────────────
  const tabs = document.querySelectorAll(".tab");
  const tabContents = document.querySelectorAll(".tab-content");

  tabs.forEach((tab) => {
    tab.addEventListener("click", () => {
      tabs.forEach((t) => t.classList.remove("active"));
      tabContents.forEach((tc) => tc.classList.remove("active"));
      tab.classList.add("active");
      document.getElementById(`tab-${tab.dataset.tab}`).classList.add("active");
    });
  });

  // Settings button toggles to whitelist tab
  document.getElementById("settingsBtn").addEventListener("click", () => {
    tabs.forEach((t) => t.classList.remove("active"));
    tabContents.forEach((tc) => tc.classList.remove("active"));
    document.querySelector('[data-tab="whitelist"]').classList.add("active");
    document.getElementById("tab-whitelist").classList.add("active");
  });

  // ── Load analysis data ──────────────────────────────────────────────────
  chrome.tabs.query({ active: true, currentWindow: true }, (activeTabs) => {
    if (!activeTabs[0] || !activeTabs[0].url || activeTabs[0].url.startsWith("chrome://")) {
      showNoData();
      return;
    }

    try {
      currentHostname = new URL(activeTabs[0].url).hostname;
    } catch (e) {
      showNoData();
      return;
    }

    document.getElementById("siteHostname").textContent = currentHostname;
    document.getElementById("whitelistCurrentSite").textContent = currentHostname;

    // Check API key status
    chrome.runtime.sendMessage({ type: "GET_API_KEY" }, (key) => {
      hasApiKey = !!(key && key.trim());
      updateAiUi();
      if (hasApiKey) {
        document.getElementById("apiKeyInput").value = "••••••••••••••••";
        showApiKeyStatus("Key saved", true);
      }
    });

    chrome.runtime.sendMessage({ type: "GET_ANALYSIS" }, (data) => {
      if (data) {
        currentAnalysis = data;
        renderAnalysis(data);
      } else {
        setTimeout(() => {
          chrome.runtime.sendMessage({ type: "GET_ANALYSIS" }, (retryData) => {
            if (retryData) {
              currentAnalysis = retryData;
              renderAnalysis(retryData);
            } else {
              showNoData();
            }
          });
        }, 2000);
      }
    });
  });

  // ── AI UI Management ──────────────────────────────────────────────────
  function updateAiUi() {
    const warning = document.getElementById("aiKeyWarning");
    const badge = document.getElementById("aiBadge");
    const adviceCard = document.getElementById("aiAdviceCard");
    const policyCard = document.getElementById("aiPolicyCard");
    const trackerCard = document.getElementById("aiTrackerCard");

    if (hasApiKey) {
      warning.style.display = "none";
      badge.style.display = "flex";
      adviceCard.style.display = "block";
      policyCard.style.display = "block";
      trackerCard.style.display = "block";
    } else {
      warning.style.display = "block";
      badge.style.display = "none";
      adviceCard.style.display = "none";
      policyCard.style.display = "none";
      trackerCard.style.display = "none";
    }
  }

  function populateTrackerDropdown() {
    const select = document.getElementById("trackerSelectDropdown");
    // Clear existing options except the first
    while (select.options.length > 1) select.remove(1);

    if (!currentAnalysis || !currentAnalysis.trackers) return;

    const allTrackers = [
      ...(currentAnalysis.trackers.analytics || []),
      ...(currentAnalysis.trackers.advertising || []),
      ...(currentAnalysis.trackers.fingerprinting || [])
    ];

    allTrackers.forEach((t, i) => {
      const opt = document.createElement("option");
      opt.value = i;
      opt.textContent = `${t.company} (${t.type})`;
      opt.dataset.trackerJson = JSON.stringify(t);
      select.appendChild(opt);
    });
  }

  // Enable/disable Explain button based on dropdown selection
  document.getElementById("trackerSelectDropdown").addEventListener("change", (e) => {
    document.getElementById("getAiTrackerBtn").disabled = !e.target.value;
  });

  // ── AI Risk Advice ────────────────────────────────────────────────────
  document.getElementById("getAiAdviceBtn").addEventListener("click", () => {
    if (!currentAnalysis) return;

    const btn = document.getElementById("getAiAdviceBtn");
    const loading = document.getElementById("aiAdviceLoading");
    const result = document.getElementById("aiAdviceResult");

    btn.style.display = "none";
    loading.style.display = "flex";
    result.style.display = "none";

    chrome.runtime.sendMessage({
      type: "LLM_RISK_ADVICE",
      analysisData: {
        hostname: currentHostname,
        riskScore: currentAnalysis.riskScore,
        riskLevel: currentAnalysis.riskLevel,
        trackers: currentAnalysis.trackers,
        thirdPartyCount: currentAnalysis.thirdPartyCount,
        thirdPartyDomainCount: currentAnalysis.thirdPartyDomainCount,
        cookies: currentAnalysis.cookies,
        sessionReplay: currentAnalysis.sessionReplay,
        canvasFingerprinting: currentAnalysis.canvasFingerprinting,
        storage: currentAnalysis.storage
      }
    }, (response) => {
      loading.style.display = "none";
      result.style.display = "block";

      if (response && response.success) {
        result.className = "ai-result ai-result-success";
        result.innerHTML = formatAiResponse(response.text);
      } else {
        result.className = "ai-result ai-result-error";
        result.textContent = response?.error || "Something went wrong. Please try again.";
      }
      btn.style.display = "flex";
    });
  });

  // ── AI Privacy Policy Summarizer ──────────────────────────────────────
  document.getElementById("getAiPolicyBtn").addEventListener("click", () => {
    const btn = document.getElementById("getAiPolicyBtn");
    const loading = document.getElementById("aiPolicyLoading");
    const result = document.getElementById("aiPolicyResult");

    btn.style.display = "none";
    loading.style.display = "flex";
    result.style.display = "none";

    // First, try to find and fetch the privacy policy from the page
    chrome.tabs.query({ active: true, currentWindow: true }, (activeTabs) => {
      if (!activeTabs[0]) {
        showPolicyError("Could not access the current tab.");
        return;
      }

      chrome.scripting.executeScript({
        target: { tabId: activeTabs[0].id },
        func: () => {
          // Find privacy policy link on the page
          const links = document.querySelectorAll("a");
          const keywords = ["privacy policy", "privacy notice", "privacy", "data policy"];
          for (const link of links) {
            const text = (link.textContent || "").toLowerCase().trim();
            const href = (link.href || "").toLowerCase();
            if (keywords.some(kw => text.includes(kw) || href.includes(kw.replace(/\s/g, "-")) || href.includes(kw.replace(/\s/g, "")))) {
              return link.href;
            }
          }
          return null;
        }
      }, (results) => {
        const policyUrl = results && results[0] && results[0].result;

        if (policyUrl) {
          // Fetch the policy page
          fetch(policyUrl)
            .then(r => r.text())
            .then(html => {
              const parser = new DOMParser();
              const doc = parser.parseFromString(html, "text/html");
              // Remove scripts and styles
              doc.querySelectorAll("script, style, nav, header, footer").forEach(el => el.remove());
              const text = (doc.body ? doc.body.textContent : "").replace(/\s+/g, " ").trim();

              if (text.length < 100) {
                sendPolicyFallback();
                return;
              }

              chrome.runtime.sendMessage({
                type: "LLM_SUMMARIZE_POLICY",
                policyText: text,
                hostname: currentHostname
              }, handlePolicyResponse);
            })
            .catch(() => {
              sendPolicyFallback();
            });
        } else {
          sendPolicyFallback();
        }
      });
    });

    function sendPolicyFallback() {
      // Can't find/fetch policy — ask Claude to analyze based on what we know
      chrome.runtime.sendMessage({
        type: "LLM_SUMMARIZE_POLICY",
        policyText: `[Could not fetch privacy policy page. Based on the trackers detected: ${getAllTrackerNames()}. Please provide a general assessment of what privacy concerns are likely given these trackers.]`,
        hostname: currentHostname
      }, handlePolicyResponse);
    }

    function handlePolicyResponse(response) {
      loading.style.display = "none";
      result.style.display = "block";

      if (response && response.success) {
        result.className = "ai-result ai-result-success";
        result.innerHTML = formatAiResponse(response.text);
      } else {
        result.className = "ai-result ai-result-error";
        result.textContent = response?.error || "Something went wrong. Please try again.";
      }
      btn.style.display = "flex";
    }

    function showPolicyError(msg) {
      loading.style.display = "none";
      result.style.display = "block";
      result.className = "ai-result ai-result-error";
      result.textContent = msg;
      btn.style.display = "flex";
    }
  });

  // ── AI Tracker Explainer ──────────────────────────────────────────────
  document.getElementById("getAiTrackerBtn").addEventListener("click", () => {
    const select = document.getElementById("trackerSelectDropdown");
    const selectedOption = select.options[select.selectedIndex];
    if (!selectedOption || !selectedOption.dataset.trackerJson) return;

    const tracker = JSON.parse(selectedOption.dataset.trackerJson);
    const btn = document.getElementById("getAiTrackerBtn");
    const loading = document.getElementById("aiTrackerLoading");
    const result = document.getElementById("aiTrackerResult");

    btn.style.display = "none";
    loading.style.display = "flex";
    result.style.display = "none";

    chrome.runtime.sendMessage({
      type: "LLM_EXPLAIN_TRACKER",
      tracker: tracker,
      hostname: currentHostname
    }, (response) => {
      loading.style.display = "none";
      result.style.display = "block";

      if (response && response.success) {
        result.className = "ai-result ai-result-success";
        result.innerHTML = formatAiResponse(response.text);
      } else {
        result.className = "ai-result ai-result-error";
        result.textContent = response?.error || "Something went wrong. Please try again.";
      }
      btn.style.display = "flex";
    });
  });

  // ── AI Helpers ────────────────────────────────────────────────────────
  function formatAiResponse(text) {
    return text
      .replace(/\*\*(.*?)\*\*/g, "<strong>$1</strong>")
      .replace(/\n\n/g, "<br><br>")
      .replace(/\n/g, "<br>");
  }

  function getAllTrackerNames() {
    if (!currentAnalysis || !currentAnalysis.trackers) return "none detected";
    const all = [
      ...(currentAnalysis.trackers.analytics || []),
      ...(currentAnalysis.trackers.advertising || []),
      ...(currentAnalysis.trackers.fingerprinting || [])
    ];
    return all.map(t => `${t.company} (${t.type})`).join(", ") || "none detected";
  }

  // ── API Key Management ────────────────────────────────────────────────
  document.getElementById("saveApiKeyBtn").addEventListener("click", () => {
    const input = document.getElementById("apiKeyInput");
    const key = input.value.trim();

    if (!key || key === "••••••••••••••••") {
      showApiKeyStatus("Please enter a valid API key.", false);
      return;
    }

    chrome.runtime.sendMessage({ type: "SET_API_KEY", apiKey: key }, (resp) => {
      if (resp && resp.success) {
        hasApiKey = true;
        input.value = "••••••••••••••••";
        showApiKeyStatus("Key saved successfully!", true);
        updateAiUi();
      } else {
        showApiKeyStatus("Failed to save key.", false);
      }
    });
  });

  function showApiKeyStatus(msg, ok) {
    const el = document.getElementById("apiKeyStatus");
    el.textContent = msg;
    el.className = "api-key-status " + (ok ? "status-ok" : "status-error");
    el.style.display = "block";
    setTimeout(() => { el.style.display = "none"; }, 3000);
  }

  // ── Render functions ────────────────────────────────────────────────────

  function renderAnalysis(data) {
    document.getElementById("loadingState").style.display = "none";
    document.getElementById("mainContent").style.display = "block";

    renderSummary(data);
    renderTrackers(data);
    renderCredibility(data);
    populateTrackerDropdown();
    loadWhitelist();
    loadDemoMode();
  }

  function renderSummary(data) {
    const banner = document.getElementById("riskBanner");
    const icon = document.getElementById("riskIcon");
    const levelLabel = document.getElementById("riskLevelLabel");
    const scoreFill = document.getElementById("riskScoreFill");
    const scoreText = document.getElementById("riskScoreText");
    const headlineCard = document.getElementById("headlineCard");
    const headline = document.getElementById("riskHeadline");
    const rationale = document.getElementById("rationaleText");
    const recommendation = document.getElementById("recommendationText");
    const recCard = document.getElementById("recommendationCard");

    banner.className = `risk-banner risk-${data.riskColor}`;
    headlineCard.className = `card headline-card headline-${data.riskColor}`;
    recCard.className = `card recommendation-card rec-${data.riskColor}`;

    if (data.riskColor === "green") {
      icon.innerHTML = '<svg width="36" height="36" viewBox="0 0 24 24" fill="none" stroke="white" stroke-width="2"><path d="M22 11.08V12a10 10 0 11-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/></svg>';
    } else if (data.riskColor === "yellow") {
      icon.innerHTML = '<svg width="36" height="36" viewBox="0 0 24 24" fill="none" stroke="white" stroke-width="2"><path d="M10.29 3.86L1.82 18a2 2 0 001.71 3h16.94a2 2 0 001.71-3L13.71 3.86a2 2 0 00-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>';
    } else {
      icon.innerHTML = '<svg width="36" height="36" viewBox="0 0 24 24" fill="none" stroke="white" stroke-width="2"><circle cx="12" cy="12" r="10"/><line x1="15" y1="9" x2="9" y2="15"/><line x1="9" y1="9" x2="15" y2="15"/></svg>';
    }

    const levelMap = { low: "Low Risk", moderate: "Moderate Risk", high: "High Risk", whitelisted: "Trusted Site" };
    levelLabel.textContent = levelMap[data.riskLevel] || data.riskLevel;

    const score = data.riskScore || 0;
    scoreFill.style.width = `${score}%`;
    scoreFill.className = `risk-score-fill fill-${data.riskColor}`;
    scoreText.textContent = `Risk score: ${score}/100`;

    headline.textContent = data.headline;
    rationale.textContent = data.rationale;
    recommendation.textContent = data.recommendation;

    document.getElementById("statTrackers").textContent = data.trackers ? data.trackers.total : 0;
    document.getElementById("statCompanies").textContent = data.thirdPartyCount || 0;
    document.getElementById("statCookies").textContent = data.cookies ? data.cookies.total : 0;

    const replayCount = data.sessionReplay ? data.sessionReplay.length : 0;
    const replayStat = document.getElementById("statReplay");
    replayStat.textContent = replayCount > 0 ? "Active" : "None";
    if (replayCount > 0) replayStat.classList.add("stat-danger");
  }

  function renderTrackers(data) {
    const trackers = data.trackers || { analytics: [], advertising: [], fingerprinting: [], total: 0 };
    const sessionReplay = data.sessionReplay || [];
    const cookies = data.cookies || { total: 0, tracking: [] };

    let hasAny = false;

    hasAny = renderTrackerCategory("analytics", trackers.analytics, "analyticsSection", "analyticsList", "analyticsCount") || hasAny;
    hasAny = renderTrackerCategory("advertising", trackers.advertising, "advertisingSection", "advertisingList", "advertisingCount") || hasAny;
    hasAny = renderTrackerCategory("fingerprinting", trackers.fingerprinting, "fingerprintingSection", "fingerprintingList", "fingerprintingCount") || hasAny;

    const replaySection = document.getElementById("replaySection");
    const replayList = document.getElementById("replayList");
    const replayCountEl = document.getElementById("replayCount");
    if (sessionReplay.length > 0) {
      hasAny = true;
      replaySection.style.display = "block";
      replayCountEl.textContent = sessionReplay.length;
      replayList.innerHTML = sessionReplay.map((r) => `
        <div class="tracker-item">
          <div class="tracker-name">${escapeHtml(r.name)}</div>
          <div class="tracker-desc">${escapeHtml(r.description)}</div>
        </div>
      `).join("");
    } else {
      replaySection.style.display = "none";
    }

    const cookiesSection = document.getElementById("cookiesSection");
    const cookiesList = document.getElementById("cookiesList");
    const cookiesCountEl = document.getElementById("cookiesCount");
    if (cookies.tracking && cookies.tracking.length > 0) {
      hasAny = true;
      cookiesSection.style.display = "block";
      cookiesCountEl.textContent = cookies.tracking.length;
      cookiesList.innerHTML = cookies.tracking.map((c) => `
        <div class="tracker-item">
          <div class="tracker-name">${escapeHtml(c.company)} <code>${escapeHtml(c.cookieName)}</code></div>
          <div class="tracker-desc">${escapeHtml(c.description)}</div>
        </div>
      `).join("");
    } else {
      cookiesSection.style.display = "none";
    }

    document.getElementById("noTrackersMsg").style.display = hasAny ? "none" : "flex";
  }

  function renderTrackerCategory(category, items, sectionId, listId, countId) {
    const section = document.getElementById(sectionId);
    const list = document.getElementById(listId);
    const count = document.getElementById(countId);

    if (items && items.length > 0) {
      section.style.display = "block";
      count.textContent = items.length;
      list.innerHTML = items.map((t) => `
        <div class="tracker-item">
          <div class="tracker-name">${escapeHtml(t.company)} <span class="tracker-type">${escapeHtml(t.type)}</span></div>
          <div class="tracker-desc">${escapeHtml(t.description)}</div>
        </div>
      `).join("");
      return true;
    } else {
      section.style.display = "none";
      return false;
    }
  }

  function renderCredibility(data) {
    const cred = data.credibility || { score: 70, warnings: [], isEstablished: true };
    const gaugeFill = document.getElementById("credGaugeFill");
    const label = document.getElementById("credLabel");
    const warningsList = document.getElementById("credWarningsList");
    const noWarnings = document.getElementById("noWarningsMsg");

    const score = Math.max(0, Math.min(100, cred.score));
    gaugeFill.style.width = `${score}%`;

    if (score >= 70) {
      gaugeFill.className = "credibility-gauge-fill cred-good";
      label.textContent = `Credibility: Good (${score}/100)`;
      label.className = "credibility-label cred-text-good";
    } else if (score >= 40) {
      gaugeFill.className = "credibility-gauge-fill cred-moderate";
      label.textContent = `Credibility: Moderate (${score}/100)`;
      label.className = "credibility-label cred-text-moderate";
    } else {
      gaugeFill.className = "credibility-gauge-fill cred-poor";
      label.textContent = `Credibility: Poor (${score}/100)`;
      label.className = "credibility-label cred-text-poor";
    }

    if (cred.warnings && cred.warnings.length > 0) {
      noWarnings.style.display = "none";
      warningsList.style.display = "block";
      warningsList.innerHTML = cred.warnings.map((w) => `
        <div class="warning-item">
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="#ef4444" stroke-width="2"><path d="M10.29 3.86L1.82 18a2 2 0 001.71 3h16.94a2 2 0 001.71-3L13.71 3.86a2 2 0 00-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>
          <span>${escapeHtml(w)}</span>
        </div>
      `).join("");
    } else {
      warningsList.style.display = "none";
      noWarnings.style.display = "flex";
    }
  }

  // ── Whitelist management ────────────────────────────────────────────────

  function loadWhitelist() {
    chrome.runtime.sendMessage({ type: "GET_WHITELIST" }, (whitelist) => {
      renderWhitelist(whitelist || []);
    });
  }

  function renderWhitelist(whitelist) {
    const container = document.getElementById("whitelistItems");
    const empty = document.getElementById("whitelistEmpty");
    const addBtn = document.getElementById("addWhitelistBtn");

    const isWhitelisted = whitelist.includes(currentHostname);
    addBtn.textContent = isWhitelisted ? "Remove current site from whitelist" : "Add current site to whitelist";
    addBtn.className = isWhitelisted ? "btn btn-secondary" : "btn btn-primary";

    if (whitelist.length === 0) {
      empty.style.display = "block";
      container.querySelectorAll(".whitelist-entry").forEach((e) => e.remove());
      return;
    }

    empty.style.display = "none";
    container.querySelectorAll(".whitelist-entry").forEach((e) => e.remove());

    whitelist.forEach((hostname) => {
      const entry = document.createElement("div");
      entry.className = "whitelist-entry";
      entry.innerHTML = `
        <div class="whitelist-domain">
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="#22c55e" stroke-width="2"><path d="M12 2L3 7v6c0 5.25 3.83 10.15 9 11.25C17.17 23.15 21 18.25 21 13V7l-9-5z"/></svg>
          <span>${escapeHtml(hostname)}</span>
        </div>
        <button class="btn-remove" data-hostname="${escapeHtml(hostname)}" title="Remove">
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>
        </button>
      `;
      container.appendChild(entry);
    });

    container.querySelectorAll(".btn-remove").forEach((btn) => {
      btn.addEventListener("click", () => {
        const hostname = btn.dataset.hostname;
        chrome.runtime.sendMessage({ type: "REMOVE_FROM_WHITELIST", hostname }, () => {
          loadWhitelist();
        });
      });
    });
  }

  document.getElementById("addWhitelistBtn").addEventListener("click", () => {
    if (!currentHostname) return;

    chrome.runtime.sendMessage({ type: "GET_WHITELIST" }, (whitelist) => {
      if ((whitelist || []).includes(currentHostname)) {
        chrome.runtime.sendMessage({ type: "REMOVE_FROM_WHITELIST", hostname: currentHostname }, () => {
          loadWhitelist();
        });
      } else {
        chrome.runtime.sendMessage({ type: "ADD_TO_WHITELIST", hostname: currentHostname }, () => {
          loadWhitelist();
        });
      }
    });
  });

  // ── Demo mode toggle ────────────────────────────────────────────────────

  function loadDemoMode() {
    chrome.runtime.sendMessage({ type: "GET_DEMO_MODE" }, (enabled) => {
      document.getElementById("demoModeToggle").checked = enabled;
    });
  }

  document.getElementById("demoModeToggle").addEventListener("change", (e) => {
    chrome.runtime.sendMessage({ type: "SET_DEMO_MODE", enabled: e.target.checked });
  });

  // ── Utility ─────────────────────────────────────────────────────────────

  function showNoData() {
    document.getElementById("loadingState").style.display = "none";
    document.getElementById("noDataState").style.display = "flex";
  }

  function escapeHtml(text) {
    const div = document.createElement("div");
    div.textContent = text || "";
    return div.innerHTML;
  }
});
