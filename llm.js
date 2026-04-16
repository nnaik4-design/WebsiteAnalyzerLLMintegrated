// NetGuardians LLM Module
// Handles all Claude API interactions for tracker explanations,
// privacy policy summarization, and personalized risk advice.

const LLM = {
  MODEL: "claude-sonnet-4-20250514",
  MAX_TOKENS: 1024,

  // ── Core API call ───────────────────────────────────────────────────────
  async callClaude(apiKey, systemPrompt, userMessage) {
    const response = await fetch("https://api.anthropic.com/v1/messages", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-api-key": apiKey,
        "anthropic-version": "2023-06-01",
        "anthropic-dangerous-direct-browser-access": "true"
      },
      body: JSON.stringify({
        model: this.MODEL,
        max_tokens: this.MAX_TOKENS,
        system: systemPrompt,
        messages: [{ role: "user", content: userMessage }]
      })
    });

    if (!response.ok) {
      const err = await response.text();
      throw new Error(`Claude API error (${response.status}): ${err}`);
    }

    const data = await response.json();
    return data.content[0].text;
  },

  // ── Feature 1: Explain a specific tracker ──────────────────────────────
  async explainTracker(apiKey, tracker, siteHostname) {
    const system = `You are a privacy expert explaining website tracking to a non-technical user.
Be concise (3-4 sentences max). Use plain English — no jargon.
Focus on: what data this tracker collects, what the company does with it, and what it means for the user personally.
Be specific and actionable, not vague.`;

    const message = `The website "${siteHostname}" is using the following tracker:

Company: ${tracker.company}
Type: ${tracker.type}
Category: ${tracker.category}
Basic description: ${tracker.description}

Explain to a non-technical user what this tracker is doing, what specific data it likely collects about them, and whether they should be concerned. Keep it to 3-4 sentences.`;

    return this.callClaude(apiKey, system, message);
  },

  // ── Feature 2: Summarize privacy policy ────────────────────────────────
  async summarizePrivacyPolicy(apiKey, policyText, siteHostname) {
    const system = `You are a privacy policy analyst who translates legal documents into plain, understandable language for everyday users.
Structure your response with these exact sections using ** for bold:
**What they collect:** (1-2 sentences)
**Who they share it with:** (1-2 sentences)
**How long they keep it:** (1 sentence)
**Your rights:** (1-2 sentences)
**Bottom line:** (1 sentence plain-language verdict)

Be concise and specific. Avoid legal jargon entirely.`;

    // Truncate policy text to avoid token limits
    const truncated = policyText.substring(0, 8000);
    const message = `Here is the privacy policy (or a portion of it) from "${siteHostname}":

---
${truncated}
---

Summarize this privacy policy in plain language that a non-technical person can understand. Focus on what actually matters to the user.`;

    return this.callClaude(apiKey, system, message);
  },

  // ── Feature 3: Personalized risk advice ────────────────────────────────
  async generateRiskAdvice(apiKey, analysisData) {
    const system = `You are a cybersecurity advisor providing personalized, actionable privacy advice to non-technical users.
Based on the website analysis data provided, give specific advice tailored to THIS site.
Structure your response as:
**Risk Summary:** (2 sentences about what's happening on this specific site)
**What this means for you:** (2-3 sentences about real-world impact)
**What you should do:** (2-3 specific, actionable steps)

Be direct and specific — reference the actual trackers and companies found. No generic advice.`;

    const trackerList = [
      ...analysisData.trackers.analytics.map(t => `${t.company} (${t.type})`),
      ...analysisData.trackers.advertising.map(t => `${t.company} (${t.type})`),
      ...analysisData.trackers.fingerprinting.map(t => `${t.company} (${t.type})`)
    ].join(", ");

    const cookieList = (analysisData.cookies.tracking || [])
      .map(c => `${c.company}: ${c.cookieName}`)
      .join(", ");

    const replayList = (analysisData.sessionReplay || [])
      .map(r => r.name)
      .join(", ");

    const message = `Analyze this website and provide personalized privacy advice:

Website: ${analysisData.hostname}
Risk Score: ${analysisData.riskScore}/100 (${analysisData.riskLevel})

Trackers found (${analysisData.trackers.total}): ${trackerList || "None detected"}
Third-party companies: ${analysisData.thirdPartyCount}
External domains loaded: ${analysisData.thirdPartyDomainCount || "Unknown"}
Tracking cookies: ${cookieList || "None identified"}
Session replay: ${replayList || "None detected"}
Browser fingerprinting: ${analysisData.canvasFingerprinting ? "Yes" : "No"}
Total cookies: ${analysisData.cookies.total}
LocalStorage items: ${analysisData.storage?.localStorage || 0}

Provide specific, actionable advice for this user visiting this particular site.`;

    return this.callClaude(apiKey, system, message);
  }
};
