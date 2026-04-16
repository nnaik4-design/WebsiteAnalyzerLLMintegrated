// NetGuardians Content Script
// Runs on every page to detect trackers, analytics, session replay, and data collection signals
// Uses MutationObserver to catch dynamically injected scripts + scans all resource types

(function () {
  "use strict";

  // ── Known tracker / analytics / session-replay domains ────────────────────
  // Each entry can match against script src, img src, link href, iframe src, or inline script content
  const TRACKER_DB = {
    analytics: [
      { pattern: "google-analytics.com", company: "Google", type: "Analytics", description: "Tracks page views, user sessions, and behavioral events across your visit." },
      { pattern: "googletagmanager.com", company: "Google", type: "Tag Manager", description: "Loads and manages multiple tracking scripts dynamically on the page." },
      { pattern: "analytics.google.com", company: "Google", type: "Analytics", description: "Collects detailed browsing behavior and demographic data." },
      { pattern: "gtag/js", company: "Google", type: "Analytics (gtag)", description: "Google's global site tag collecting page views, events, and conversions." },
      { pattern: "ga.js", company: "Google", type: "Analytics (Legacy)", description: "Legacy Google Analytics tracker for page views and sessions." },
      { pattern: "plausible.io", company: "Plausible", type: "Analytics", description: "Privacy-focused analytics that tracks page views without personal data." },
      { pattern: "matomo", company: "Matomo", type: "Analytics", description: "Open-source analytics platform tracking visitor behavior." },
      { pattern: "piwik", company: "Matomo (Piwik)", type: "Analytics", description: "Open-source analytics platform (legacy name) tracking visitor behavior." },
      { pattern: "mixpanel.com", company: "Mixpanel", type: "Analytics", description: "Tracks user interactions and behavioral events in detail." },
      { pattern: "cdn.mxpnl.com", company: "Mixpanel", type: "Analytics", description: "Mixpanel CDN delivering analytics tracking code." },
      { pattern: "segment.com", company: "Segment", type: "Data Pipeline", description: "Collects user data and routes it to multiple third-party analytics services." },
      { pattern: "segment.io", company: "Segment", type: "Data Pipeline", description: "Collects user data and routes it to multiple third-party analytics services." },
      { pattern: "cdn.segment", company: "Segment", type: "Data Pipeline", description: "Segment CDN delivering data collection scripts." },
      { pattern: "amplitude.com", company: "Amplitude", type: "Analytics", description: "Product analytics platform tracking user behavior and engagement." },
      { pattern: "cdn.amplitude", company: "Amplitude", type: "Analytics", description: "Amplitude CDN delivering analytics code." },
      { pattern: "heap.io", company: "Heap", type: "Analytics", description: "Automatically captures all user interactions on the page." },
      { pattern: "heapanalytics.com", company: "Heap", type: "Analytics", description: "Automatically captures all user interactions on the page." },
      { pattern: "cdn.heapanalytics", company: "Heap", type: "Analytics", description: "Heap CDN delivering auto-capture analytics." },
      { pattern: "hotjar.com", company: "Hotjar", type: "Analytics + Session Replay", description: "Records user sessions and tracks mouse movements, clicks, and scrolling." },
      { pattern: "static.hotjar", company: "Hotjar", type: "Analytics + Session Replay", description: "Hotjar static assets for session recording." },
      { pattern: "clarity.ms", company: "Microsoft", type: "Session Replay", description: "Records your browsing session including mouse movements, clicks, and scrolls." },
      { pattern: "fullstory.com", company: "FullStory", type: "Session Replay", description: "Records complete user sessions including all interactions and page content." },
      { pattern: "logrocket.com", company: "LogRocket", type: "Session Replay", description: "Records user sessions and captures network requests and console logs." },
      { pattern: "mouseflow.com", company: "Mouseflow", type: "Session Replay", description: "Records mouse movements, clicks, scrolls, and form interactions." },
      { pattern: "crazyegg.com", company: "Crazy Egg", type: "Heatmap/Analytics", description: "Creates heatmaps of where users click and how far they scroll." },
      { pattern: "luckyorange.com", company: "Lucky Orange", type: "Session Replay", description: "Records visitor sessions and generates heatmaps." },
      { pattern: "newrelic.com", company: "New Relic", type: "Performance Monitoring", description: "Monitors page performance and captures browser errors and interactions." },
      { pattern: "nr-data.net", company: "New Relic", type: "Performance Monitoring", description: "New Relic data collection endpoint for performance telemetry." },
      { pattern: "js-agent.newrelic", company: "New Relic", type: "Performance Monitoring", description: "New Relic browser agent collecting performance data." },
      { pattern: "sentry.io", company: "Sentry", type: "Error Tracking", description: "Captures JavaScript errors and performance data from your browser." },
      { pattern: "browser.sentry", company: "Sentry", type: "Error Tracking", description: "Sentry browser SDK for error and performance monitoring." },
      { pattern: "chartbeat.com", company: "Chartbeat", type: "Analytics", description: "Real-time content analytics tracking reading behavior." },
      { pattern: "static.chartbeat", company: "Chartbeat", type: "Analytics", description: "Chartbeat CDN for real-time analytics." },
      { pattern: "optimizely.com", company: "Optimizely", type: "A/B Testing", description: "Runs experiments on page content and tracks which version you see." },
      { pattern: "cdn.optimizely", company: "Optimizely", type: "A/B Testing", description: "Optimizely CDN delivering experimentation code." },
      { pattern: "parsely.com", company: "Parse.ly", type: "Content Analytics", description: "Tracks content engagement and reading behavior for publishers." },
      { pattern: "parse.ly", company: "Parse.ly", type: "Content Analytics", description: "Tracks content engagement and reading behavior for publishers." },
      { pattern: "cdn.parsely", company: "Parse.ly", type: "Content Analytics", description: "Parse.ly CDN for content analytics." },
      { pattern: "quantserve.com", company: "Quantcast", type: "Audience Measurement", description: "Measures audience demographics and browsing patterns." },
      { pattern: "quantcount.com", company: "Quantcast", type: "Audience Measurement", description: "Quantcast audience measurement pixel." },
      { pattern: "scorecardresearch.com", company: "Comscore", type: "Audience Measurement", description: "Comscore measures internet usage and audience demographics." },
      { pattern: "sb.scorecardresearch", company: "Comscore", type: "Audience Measurement", description: "Comscore beacon tracking page views for audience measurement." },
      { pattern: "omtrdc.net", company: "Adobe", type: "Analytics", description: "Adobe Analytics (Omniture) tracking visitor behavior." },
      { pattern: "demdex.net", company: "Adobe", type: "Audience Manager", description: "Adobe Audience Manager collecting data for audience segmentation." },
      { pattern: "2o7.net", company: "Adobe", type: "Analytics (Legacy)", description: "Legacy Adobe/Omniture analytics data collection." },
      { pattern: "adobedtm.com", company: "Adobe", type: "Tag Manager", description: "Adobe Dynamic Tag Manager loading analytics and marketing scripts." },
      { pattern: "assets.adobedtm", company: "Adobe", type: "Tag Manager", description: "Adobe DTM assets for tag management." },
      { pattern: "b/ss/", company: "Adobe", type: "Analytics Beacon", description: "Adobe Analytics server-side beacon tracking page events." },
      { pattern: "kissmetrics.com", company: "Kissmetrics", type: "Analytics", description: "Tracks individual user behavior and conversion funnels." },
      { pattern: "pingdom.net", company: "Pingdom", type: "Performance Monitoring", description: "Monitors page load performance and availability." }
    ],
    advertising: [
      { pattern: "doubleclick.net", company: "Google", type: "Ad Network", description: "Serves targeted ads and tracks your browsing across millions of websites." },
      { pattern: "googlesyndication.com", company: "Google", type: "Ad Network", description: "Delivers Google ads and collects data for ad targeting." },
      { pattern: "googleadservices.com", company: "Google", type: "Ad Conversion", description: "Tracks whether you complete actions after clicking Google ads." },
      { pattern: "google.com/pagead", company: "Google", type: "Ad Platform", description: "Google's page-level ad serving and conversion tracking." },
      { pattern: "google.com/ads", company: "Google", type: "Ad Platform", description: "Google Ads platform for ad delivery and measurement." },
      { pattern: "googletag.pubads", company: "Google", type: "Publisher Ads", description: "Google Publisher Tag managing ad slots on the page." },
      { pattern: "securepubads", company: "Google", type: "Publisher Ads", description: "Secure Google Publisher ad delivery." },
      { pattern: "adservice.google", company: "Google", type: "Ad Service", description: "Google ad serving infrastructure for targeted advertising." },
      { pattern: "pagead2.googlesyndication", company: "Google", type: "Ad Network", description: "Google AdSense ad delivery system." },
      { pattern: "facebook.net", company: "Meta", type: "Social Tracking", description: "Tracks your browsing activity to target ads on Facebook and Instagram." },
      { pattern: "facebook.com/tr", company: "Meta", type: "Pixel Tracking", description: "Meta Pixel — reports your page visits and actions back to Facebook for ad targeting." },
      { pattern: "connect.facebook", company: "Meta", type: "Social Tracking", description: "Enables Facebook integration and tracks your activity for ad targeting." },
      { pattern: "fbcdn.net", company: "Meta", type: "Content Delivery", description: "Meta's CDN serving tracking and social scripts." },
      { pattern: "facebook.com/plugins", company: "Meta", type: "Social Plugin", description: "Facebook social plugins that track your interaction with embedded content." },
      { pattern: "ads-twitter.com", company: "X (Twitter)", type: "Ad Tracking", description: "Tracks your browsing to serve targeted ads on X/Twitter." },
      { pattern: "platform.twitter.com", company: "X (Twitter)", type: "Social Tracking", description: "Twitter platform scripts tracking embedded widget interactions." },
      { pattern: "static.ads-twitter", company: "X (Twitter)", type: "Ad Tracking", description: "Twitter ad tracking static assets." },
      { pattern: "t.co", company: "X (Twitter)", type: "Link Tracking", description: "Tracks clicks on links shared via X/Twitter." },
      { pattern: "amazon-adsystem.com", company: "Amazon", type: "Ad Network", description: "Serves Amazon ads and tracks browsing for product recommendations." },
      { pattern: "assoc-amazon.com", company: "Amazon", type: "Affiliate Tracking", description: "Amazon Associates affiliate tracking and commission attribution." },
      { pattern: "criteo.com", company: "Criteo", type: "Retargeting", description: "Tracks products you view to show retargeted ads across other websites." },
      { pattern: "criteo.net", company: "Criteo", type: "Retargeting", description: "Criteo retargeting network infrastructure." },
      { pattern: "outbrain.com", company: "Outbrain", type: "Content Ads", description: "Tracks your reading behavior to recommend sponsored content." },
      { pattern: "outbrainimg.com", company: "Outbrain", type: "Content Ads", description: "Outbrain image and tracking assets." },
      { pattern: "taboola.com", company: "Taboola", type: "Content Ads", description: "Tracks browsing to show sponsored content recommendations." },
      { pattern: "cdn.taboola", company: "Taboola", type: "Content Ads", description: "Taboola CDN delivering sponsored content scripts." },
      { pattern: "adnxs.com", company: "Xandr (Microsoft)", type: "Ad Exchange", description: "Programmatic ad exchange that tracks browsing across sites." },
      { pattern: "adsrvr.org", company: "The Trade Desk", type: "Ad Platform", description: "Programmatic advertising platform tracking users across the web." },
      { pattern: "rubiconproject.com", company: "Magnite", type: "Ad Exchange", description: "Automated ad marketplace that tracks user data for targeting." },
      { pattern: "prebid.org", company: "Prebid", type: "Header Bidding", description: "Real-time ad auction running in your browser before the page loads ads." },
      { pattern: "pubmatic.com", company: "PubMatic", type: "Ad Exchange", description: "Sells ad space using your browsing data for targeting." },
      { pattern: "openx.net", company: "OpenX", type: "Ad Exchange", description: "Programmatic ad exchange connecting advertisers with publishers." },
      { pattern: "casalemedia.com", company: "Index Exchange", type: "Ad Exchange", description: "Ad exchange facilitating real-time bidding for ad space." },
      { pattern: "indexww.com", company: "Index Exchange", type: "Ad Exchange", description: "Index Exchange wrapper for header bidding." },
      { pattern: "tiktok.com", company: "TikTok (ByteDance)", type: "Social Tracking", description: "Tracks browsing activity for ad targeting on TikTok." },
      { pattern: "analytics.tiktok", company: "TikTok (ByteDance)", type: "Social Tracking", description: "TikTok analytics and conversion tracking." },
      { pattern: "snap.com", company: "Snap Inc.", type: "Social Tracking", description: "Tracks browsing for ad targeting on Snapchat." },
      { pattern: "sc-static.net", company: "Snap Inc.", type: "Social Tracking", description: "Snapchat static tracking assets." },
      { pattern: "linkedin.com/px", company: "LinkedIn (Microsoft)", type: "Professional Tracking", description: "Tracks page visits for LinkedIn ad targeting and audience building." },
      { pattern: "ads.linkedin", company: "LinkedIn (Microsoft)", type: "Professional Tracking", description: "LinkedIn advertising pixel for conversion tracking." },
      { pattern: "licdn.com", company: "LinkedIn (Microsoft)", type: "Professional Tracking", description: "LinkedIn CDN delivering tracking and social scripts." },
      { pattern: "media.net", company: "Media.net (Yahoo/Bing)", type: "Ad Network", description: "Contextual ad network powered by Yahoo and Bing." },
      { pattern: "moatads.com", company: "Moat (Oracle)", type: "Ad Verification", description: "Verifies ad viewability and measures ad engagement." },
      { pattern: "adsafeprotected.com", company: "IAS", type: "Ad Verification", description: "Integral Ad Science verifying ad placements and measuring viewability." },
      { pattern: "bidswitch.net", company: "Bidswitch (IPONWEB)", type: "Ad Exchange", description: "Routes bid requests between ad exchanges and demand-side platforms." },
      { pattern: "sharethrough.com", company: "Sharethrough", type: "Native Ads", description: "Native advertising platform serving in-feed sponsored content." },
      { pattern: "spotxchange.com", company: "SpotX (Magnite)", type: "Video Ads", description: "Video ad marketplace serving targeted video advertisements." },
      { pattern: "teads.tv", company: "Teads", type: "Video Ads", description: "Outstream video advertising tracking and delivery." },
      { pattern: "3lift.com", company: "TripleLift", type: "Native Ads", description: "Native programmatic advertising platform." },
      { pattern: "sonobi.com", company: "Sonobi", type: "Ad Platform", description: "Ad technology platform for programmatic advertising." },
      { pattern: "yieldmo.com", company: "Yieldmo", type: "Ad Platform", description: "Mobile ad platform optimizing ad placements." },
      { pattern: "pinterest.com/ct", company: "Pinterest", type: "Social Tracking", description: "Pinterest conversion tracking pixel for ad targeting." },
      { pattern: "pinimg.com", company: "Pinterest", type: "Social Tracking", description: "Pinterest image and tracking CDN." },
      { pattern: "ads.yahoo.com", company: "Yahoo", type: "Ad Network", description: "Yahoo advertising network for targeted ad delivery." },
      { pattern: "consent.cookiebot", company: "Cookiebot", type: "Consent Management", description: "Cookie consent management platform (tracks consent choices)." },
      { pattern: "onetrust.com", company: "OneTrust", type: "Consent Management", description: "Privacy consent management tracking your cookie preferences." },
      { pattern: "cookielaw.org", company: "OneTrust", type: "Consent Management", description: "OneTrust cookie consent framework." },
      { pattern: "trustarc.com", company: "TrustArc", type: "Consent Management", description: "Privacy consent and compliance management." },
      { pattern: "evidon.com", company: "Crownpeak (Evidon)", type: "Consent Management", description: "Ad and privacy consent management platform." }
    ],
    fingerprinting: [
      { pattern: "fingerprintjs", company: "FingerprintJS", type: "Browser Fingerprinting", description: "Creates a unique identifier for your browser without using cookies — very difficult to block." },
      { pattern: "fpjs.io", company: "FingerprintJS", type: "Browser Fingerprinting", description: "Advanced browser fingerprinting that can identify you even in incognito mode." },
      { pattern: "arkoselabs.com", company: "Arkose Labs", type: "Bot Detection / Fingerprinting", description: "Advanced bot detection that fingerprints browser and device characteristics." },
      { pattern: "perimeterx.net", company: "PerimeterX (HUMAN)", type: "Bot Detection / Fingerprinting", description: "Bot detection system that fingerprints your browser environment." },
      { pattern: "datadome.co", company: "DataDome", type: "Bot Detection / Fingerprinting", description: "Bot protection that collects browser fingerprint data." }
    ]
  };

  // ── First-party / platform-specific tracking patterns ─────────────────────
  // These sites bundle tracking into their own domains — we detect them by
  // matching inline script behaviors and known first-party tracking endpoints
  const FIRST_PARTY_TRACKING = [
    // Temu / Pinduoduo
    { hostPattern: "temu.com", indicators: ["_bee", "bgw.temu", "aimg.kwai", "pixel/sync", "reportSdk", "track.temu", "log.byteoversea"], company: "Temu (PDD Holdings)", type: "First-Party Tracking", description: "Temu's built-in tracking system collects browsing behavior, clicks, and session data using its own analytics infrastructure." },
    // AliExpress
    { hostPattern: "aliexpress.com", indicators: ["goldlog", "aeu.alicdn", "beacon.aliexpress", "gj.mmstat", "mmstat.com", "arms-retcode", "alog.umeng"], company: "AliExpress (Alibaba)", type: "First-Party Tracking", description: "AliExpress tracks browsing, product views, and purchase behavior through Alibaba's proprietary analytics network." },
    // Amazon
    { hostPattern: "amazon.", indicators: ["fls-na.amazon", "unagi.amazon", "uedata", "images-na.ssl-images-amazon", "completion.amazon", "aax-us-iad"], company: "Amazon", type: "First-Party Tracking", description: "Amazon's extensive first-party tracking monitors product views, search queries, scrolling behavior, and purchase intent." },
    // eBay
    { hostPattern: "ebay.", indicators: ["rover.ebay", "vi.vipr.ebaydesc", "pulsar.ebay", "track.ebay", "paypalobjects"], company: "eBay", type: "First-Party Tracking", description: "eBay tracks browsing patterns, search behavior, and bidding activity through its own analytics system." },
    // Walmart
    { hostPattern: "walmart.", indicators: ["beacon.walmart", "px.walmart", "b.wal.co", "analytics.walmart"], company: "Walmart", type: "First-Party Tracking", description: "Walmart's internal tracking monitors product interactions, search, and shopping behavior." },
    // Wish
    { hostPattern: "wish.com", indicators: ["canary.wish", "track.wish", "merchant.wish", "sweeper.wish"], company: "Wish (ContextLogic)", type: "First-Party Tracking", description: "Wish tracks product interactions and browsing behavior through its own analytics and tracking scripts." },
    // Shein
    { hostPattern: "shein.", indicators: ["sheinsz.ltwebstatic", "shein-analytics", "bi-tracker", "ltwebstatic.com"], company: "Shein", type: "First-Party Tracking", description: "Shein collects detailed browsing, interaction, and shopping behavior data through built-in tracking." },
    // TikTok
    { hostPattern: "tiktok.com", indicators: ["mon.tiktokv", "mssdk.tiktok", "log-sdk.tiktok", "analytics-sg.tiktok", "lf16-tiktok"], company: "TikTok (ByteDance)", type: "First-Party Tracking", description: "TikTok's extensive tracking monitors watch time, interactions, scroll behavior, and device information." },
    // Reddit
    { hostPattern: "reddit.com", indicators: ["events.reddit", "gql.reddit", "sendbird.reddit", "redd.it/pixel"], company: "Reddit", type: "First-Party Tracking", description: "Reddit tracks your viewing, voting, and engagement patterns through its own analytics pipeline." },
    // CNN
    { hostPattern: "cnn.com", indicators: ["cnn.io", "zn.cnn", "smetrics.cnn", "data.cnn", "search.api.cnn"], company: "CNN (Warner Bros. Discovery)", type: "First-Party Tracking", description: "CNN tracks article reads, scroll depth, and engagement through internal analytics." },
    // ESPN
    { hostPattern: "espn.com", indicators: ["a]espn", "api-app.espn", "watch.graph.espn", "registerdisney", "smetrics.espn"], company: "ESPN (Disney)", type: "First-Party Tracking", description: "ESPN tracks sports content engagement, video views, and browsing behavior through Disney's analytics platform." }
  ];

  // ── Deduplication helper ──────────────────────────────────────────────────
  const seenTrackers = new Set();

  function dedupeKey(tracker) {
    return `${tracker.company}::${tracker.type}`;
  }

  // ── Detection functions ───────────────────────────────────────────────────

  function scanSource(src) {
    const found = [];
    if (!src) return found;
    const lower = src.toLowerCase();

    for (const category of Object.keys(TRACKER_DB)) {
      for (const tracker of TRACKER_DB[category]) {
        if (lower.includes(tracker.pattern.toLowerCase())) {
          const key = dedupeKey(tracker);
          if (!seenTrackers.has(key)) {
            seenTrackers.add(key);
            found.push({ ...tracker, category, source: src });
          }
        }
      }
    }
    return found;
  }

  // Detect first-party tracking based on the current site
  function detectFirstPartyTracking() {
    const hostname = window.location.hostname.toLowerCase();
    const found = [];

    for (const fp of FIRST_PARTY_TRACKING) {
      if (!hostname.includes(fp.hostPattern)) continue;

      // This IS a known tracking platform — flag it regardless
      // But also scan for indicators to enrich the description
      let matchCount = 0;
      const allText = collectPageText();

      for (const indicator of fp.indicators) {
        if (allText.includes(indicator.toLowerCase())) {
          matchCount++;
        }
      }

      const key = dedupeKey(fp);
      if (!seenTrackers.has(key)) {
        seenTrackers.add(key);
        const desc = matchCount > 0
          ? fp.description + ` (${matchCount} tracking indicator${matchCount > 1 ? 's' : ''} detected)`
          : fp.description;
        found.push({
          company: fp.company,
          type: fp.type,
          description: desc,
          category: "analytics",
          source: "first-party"
        });
      }
    }

    return found;
  }

  // Collect all page text sources for scanning
  function collectPageText() {
    const parts = [];
    document.querySelectorAll("script[src]").forEach((el) => parts.push(el.getAttribute("src") || ""));
    document.querySelectorAll("script:not([src])").forEach((el) => {
      const t = el.textContent || "";
      if (t.length < 100000) parts.push(t);
    });
    document.querySelectorAll("img[src]").forEach((el) => parts.push(el.getAttribute("src") || ""));
    document.querySelectorAll("link[href]").forEach((el) => parts.push(el.getAttribute("href") || ""));
    document.querySelectorAll("iframe[src]").forEach((el) => parts.push(el.getAttribute("src") || ""));
    return parts.join(" ").toLowerCase();
  }

  // Count unique third-party domains loaded on the page
  function countThirdPartyDomains() {
    const currentHost = window.location.hostname;
    const currentBase = currentHost.split('.').slice(-2).join('.');
    const domains = new Set();

    const selectors = [
      { sel: "script[src]", attr: "src" },
      { sel: "img[src]", attr: "src" },
      { sel: "link[href]", attr: "href" },
      { sel: "iframe[src]", attr: "src" }
    ];

    for (const { sel, attr } of selectors) {
      document.querySelectorAll(sel).forEach((el) => {
        const val = el.getAttribute(attr) || "";
        try {
          const url = new URL(val, window.location.href);
          const base = url.hostname.split('.').slice(-2).join('.');
          if (base && base !== currentBase && url.protocol.startsWith("http")) {
            domains.add(base);
          }
        } catch (e) { /* skip */ }
      });
    }

    return domains;
  }

  function detectAllResources() {
    const found = [];

    // 1. Script tags (src attribute)
    document.querySelectorAll("script[src]").forEach((el) => {
      found.push(...scanSource(el.getAttribute("src")));
    });

    // 2. Inline scripts — scan content for tracker references
    document.querySelectorAll("script:not([src])").forEach((el) => {
      const text = el.textContent || "";
      // Only scan inline scripts that are reasonably sized (skip huge bundles)
      if (text.length > 0 && text.length < 50000) {
        found.push(...scanSource(text));
      }
    });

    // 3. Image pixels (tracking pixels are commonly 1x1 images)
    document.querySelectorAll("img[src]").forEach((el) => {
      found.push(...scanSource(el.getAttribute("src")));
    });

    // 4. Link tags (preconnect, prefetch, dns-prefetch, stylesheet)
    document.querySelectorAll("link[href]").forEach((el) => {
      found.push(...scanSource(el.getAttribute("href")));
    });

    // 5. Iframes
    document.querySelectorAll("iframe[src]").forEach((el) => {
      found.push(...scanSource(el.getAttribute("src")));
    });

    // 6. Noscript tags (often contain tracking pixels)
    document.querySelectorAll("noscript").forEach((el) => {
      found.push(...scanSource(el.textContent || ""));
    });

    return found;
  }

  function detectCookies() {
    const cookies = document.cookie.split(";").map((c) => c.trim()).filter(Boolean);
    const knownTrackerCookies = [
      { name: "_ga", company: "Google Analytics", description: "Identifies unique visitors across sessions." },
      { name: "_gid", company: "Google Analytics", description: "Identifies unique visitors for 24 hours." },
      { name: "_gat", company: "Google Analytics", description: "Throttles request rate to Google Analytics." },
      { name: "_gac_", company: "Google Ads", description: "Stores campaign information for Google Ads conversion tracking." },
      { name: "__gads", company: "Google Ads", description: "Google advertising cookie for ad personalization." },
      { name: "__gpi", company: "Google", type: "Ad Personalization", description: "Google ad personalization identifier." },
      { name: "_fbp", company: "Meta (Facebook)", description: "Tracks visitors across websites for Facebook ad targeting." },
      { name: "_fbc", company: "Meta (Facebook)", description: "Stores Facebook click identifiers for conversion tracking." },
      { name: "fr", company: "Meta (Facebook)", description: "Facebook ad delivery and measurement cookie." },
      { name: "_gcl", company: "Google Ads", description: "Stores Google Ads click information for conversion tracking." },
      { name: "IDE", company: "Google DoubleClick", description: "Used for targeted advertising across Google's ad network." },
      { name: "NID", company: "Google", description: "Stores preferences and information for Google ads." },
      { name: "_tt_", company: "TikTok", description: "Tracks visitor activity for TikTok ad targeting." },
      { name: "li_sugr", company: "LinkedIn", description: "LinkedIn browser identifier for ad targeting." },
      { name: "_uetsid", company: "Microsoft/Bing", description: "Bing Ads universal event tracking session ID." },
      { name: "_uetvid", company: "Microsoft/Bing", description: "Bing Ads visitor tracking across sessions." },
      { name: "__qca", company: "Quantcast", description: "Quantcast audience measurement cookie." },
      { name: "_quantcount", company: "Quantcast", description: "Quantcast audience measurement." },
      { name: "MUID", company: "Microsoft", description: "Microsoft user identifier for tracking across Microsoft services." },
      { name: "_clck", company: "Microsoft Clarity", description: "Microsoft Clarity session recording identifier." },
      { name: "_clsk", company: "Microsoft Clarity", description: "Microsoft Clarity session replay tracking." },
      { name: "sc_at", company: "Snapchat", description: "Snapchat ad targeting and conversion tracking." },
      { name: "_pin_unauth", company: "Pinterest", description: "Pinterest tracking cookie for unauthenticated users." },
      { name: "DSID", company: "Google DoubleClick", description: "DoubleClick ad targeting cookie syncing across Google services." },
      { name: "test_cookie", company: "Google DoubleClick", description: "DoubleClick test cookie checking if browser accepts cookies." },
      { name: "cto_bundle", company: "Criteo", description: "Criteo retargeting cookie bundle." },
      { name: "cto_bidrdr", company: "Criteo", description: "Criteo bidder redirect tracking." },
      { name: "_rdt_uuid", company: "Reddit", description: "Reddit conversion tracking pixel identifier." },
      { name: "OTZ", company: "Google", description: "Google analytics cookie for aggregate analysis of website visitors." },
      { name: "1P_JAR", company: "Google", description: "Google cookie for advertising and analytics." },
      { name: "ANID", company: "Google", description: "Google advertising cookie used to remember ad preferences." },
      { name: "s_cc", company: "Adobe Analytics", description: "Adobe Analytics cookie checking if cookies are enabled." },
      { name: "s_sq", company: "Adobe Analytics", description: "Adobe Analytics click tracking for activity map." },
      { name: "s_vi", company: "Adobe Analytics", description: "Adobe Analytics unique visitor ID." }
    ];

    const detectedCookies = [];
    const totalCount = cookies.length;

    cookies.forEach((cookie) => {
      const name = cookie.split("=")[0].trim();
      const match = knownTrackerCookies.find(
        (tc) => name.startsWith(tc.name) || name === tc.name
      );
      if (match) {
        detectedCookies.push({ ...match, cookieName: name });
      }
    });

    return { total: totalCount, tracking: detectedCookies };
  }

  function detectSessionReplay() {
    const indicators = [];
    const seen = new Set();

    const replayPatterns = [
      { pattern: "hotjar", name: "Hotjar", description: "This site records your mouse movements, clicks, scrolling, and may capture form inputs." },
      { pattern: "clarity.ms", name: "Microsoft Clarity", description: "This site records your browsing session including mouse movements and clicks." },
      { pattern: "fullstory", name: "FullStory", description: "This site records your complete session including all interactions." },
      { pattern: "logrocket", name: "LogRocket", description: "This site records your session and captures network activity." },
      { pattern: "mouseflow", name: "Mouseflow", description: "This site records mouse movements, clicks, and form interactions." },
      { pattern: "smartlook", name: "Smartlook", description: "This site records your screen and user interactions." },
      { pattern: "luckyorange", name: "Lucky Orange", description: "This site records visitor sessions and generates interaction heatmaps." },
      { pattern: "rrweb", name: "rrweb", description: "This site uses session recording technology to replay your browsing." },
      { pattern: "inspectlet", name: "Inspectlet", description: "This site records your session including mouse movements, scrolls, and key presses." }
    ];

    // Scan all scripts (src + inline)
    document.querySelectorAll("script").forEach((script) => {
      const content = ((script.src || "") + " " + (script.textContent || "")).toLowerCase();
      for (const rp of replayPatterns) {
        if (content.includes(rp.pattern) && !seen.has(rp.name)) {
          seen.add(rp.name);
          indicators.push(rp);
        }
      }
    });

    // Also scan link/img tags
    document.querySelectorAll("link[href], img[src]").forEach((el) => {
      const src = (el.getAttribute("href") || el.getAttribute("src") || "").toLowerCase();
      for (const rp of replayPatterns) {
        if (src.includes(rp.pattern) && !seen.has(rp.name)) {
          seen.add(rp.name);
          indicators.push(rp);
        }
      }
    });

    return indicators;
  }

  function detectStorageBehavior() {
    const results = { localStorage: 0, sessionStorage: 0, indexedDB: false };

    try { results.localStorage = localStorage.length; } catch (e) { /* blocked */ }
    try { results.sessionStorage = sessionStorage.length; } catch (e) { /* blocked */ }
    try { if (window.indexedDB) { results.indexedDB = true; } } catch (e) { /* blocked */ }

    return results;
  }

  function detectCanvasFingerprinting() {
    const scripts = document.querySelectorAll("script:not([src])");
    let detected = false;
    const patterns = ["toDataURL", "getImageData", "fingerprint", "canvas2d"];

    scripts.forEach((script) => {
      const text = script.textContent || "";
      if (text.length > 200000) return; // skip huge bundles
      let matchCount = 0;
      patterns.forEach((p) => { if (text.includes(p)) matchCount++; });
      if (matchCount >= 2) detected = true;
    });

    return detected;
  }

  function detectThirdPartyIframes() {
    const iframes = document.querySelectorAll("iframe");
    const currentHost = window.location.hostname;
    const thirdParty = [];

    iframes.forEach((iframe) => {
      const src = iframe.getAttribute("src") || "";
      try {
        const url = new URL(src, window.location.href);
        if (url.hostname && !url.hostname.includes(currentHost) && url.hostname !== "") {
          thirdParty.push({
            src: url.hostname,
            fullSrc: src,
            hidden: iframe.offsetWidth === 0 || iframe.offsetHeight === 0
              || iframe.style.display === "none" || iframe.style.visibility === "hidden"
              || (iframe.width === "0" || iframe.width === "1")
              || (iframe.height === "0" || iframe.height === "1")
          });
        }
      } catch (e) { /* invalid URL */ }
    });

    return thirdParty;
  }

  // ── Assemble and send results ─────────────────────────────────────────────

  function runAnalysis() {
    seenTrackers.clear();

    const trackers = detectAllResources();
    const firstParty = detectFirstPartyTracking();
    const allTrackers = [...trackers, ...firstParty];
    const cookies = detectCookies();
    const sessionReplay = detectSessionReplay();
    const storage = detectStorageBehavior();
    const canvasFingerprinting = detectCanvasFingerprinting();
    const thirdPartyIframes = detectThirdPartyIframes();
    const thirdPartyDomains = countThirdPartyDomains();

    const analyticTrackers = allTrackers.filter((t) => t.category === "analytics");
    const adTrackers = allTrackers.filter((t) => t.category === "advertising");
    const fpTrackers = allTrackers.filter((t) => t.category === "fingerprinting");

    const analysisResult = {
      url: window.location.href,
      hostname: window.location.hostname,
      timestamp: Date.now(),
      trackers: {
        analytics: analyticTrackers,
        advertising: adTrackers,
        fingerprinting: fpTrackers,
        total: allTrackers.length
      },
      cookies: cookies,
      sessionReplay: sessionReplay,
      storage: storage,
      canvasFingerprinting: canvasFingerprinting,
      thirdPartyIframes: thirdPartyIframes,
      thirdPartyCount: new Set(allTrackers.map((t) => t.company)).size,
      thirdPartyDomainCount: thirdPartyDomains.size,
      thirdPartyDomainList: [...thirdPartyDomains].slice(0, 30)
    };

    chrome.runtime.sendMessage(
      { type: "ANALYSIS_RESULT", data: analysisResult },
      (response) => { /* stored by background */ }
    );
  }

  // ── MutationObserver to catch dynamically injected scripts ────────────────
  let analysisTimeout = null;
  let analysisCount = 0;
  const MAX_ANALYSES = 5; // Cap re-analyses to avoid infinite loops

  function scheduleReanalysis() {
    if (analysisCount >= MAX_ANALYSES) return;
    if (analysisTimeout) clearTimeout(analysisTimeout);
    analysisTimeout = setTimeout(() => {
      analysisCount++;
      runAnalysis();
    }, 800);
  }

  const observer = new MutationObserver((mutations) => {
    let shouldRescan = false;
    for (const mutation of mutations) {
      for (const node of mutation.addedNodes) {
        if (node.nodeName === "SCRIPT" || node.nodeName === "IFRAME" ||
            node.nodeName === "IMG" || node.nodeName === "LINK") {
          shouldRescan = true;
          break;
        }
        // Also check children of added nodes (e.g., div containing scripts)
        if (node.querySelectorAll) {
          const nested = node.querySelectorAll("script, iframe, img[src], link[href]");
          if (nested.length > 0) { shouldRescan = true; break; }
        }
      }
      if (shouldRescan) break;
    }
    if (shouldRescan) scheduleReanalysis();
  });

  // Start observing after initial scan
  function init() {
    // Initial scan with a delay to let page load
    setTimeout(() => {
      analysisCount++;
      runAnalysis();

      // Start observing for dynamic changes
      observer.observe(document.documentElement, {
        childList: true,
        subtree: true
      });

      // Second pass after more time (catches late-loading scripts)
      setTimeout(() => {
        if (analysisCount < MAX_ANALYSES) {
          analysisCount++;
          runAnalysis();
        }
      }, 3000);
    }, 1200);
  }

  init();
})();
