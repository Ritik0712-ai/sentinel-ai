(() => {
  "use strict";

  const invoke = window.__TAURI__?.core?.invoke;
  const listen = window.__TAURI__?.event?.listen;
  const isTauri = typeof invoke === "function";

  const DEFAULT_HOSTED = {
    api_url: "https://sentinel-ai-api-13do.onrender.com/api/v1/endpoint/ingest",
    dashboard_url: "https://sentinel-ai-beta-wheat.vercel.app",
  };
  const DEFAULT_LOCAL = {
    api_url: "http://127.0.0.1:4000/api/v1/endpoint/ingest",
    dashboard_url: "http://127.0.0.1:3000",
  };

  const state = {
    boot: null,
    activeTab: "overview",
    doctorFilter: "all",
    networkQuery: "",
    processQuery: "",
    busyAction: null,
    lastRawOutput: "No command executed yet.",
    previewNotice: false,
    wizard: {
      open: false,
      step: 1,
      mode: "hosted",
      consent: false,
      apiUrl: DEFAULT_HOSTED.api_url,
      dashboardUrl: DEFAULT_HOSTED.dashboard_url,
      deviceId: "",
      token: "",
      reachability: null,
      enrollResult: null,
      busy: false,
    },
    confirmCallback: null,
    refreshTimer: null,
  };

  const ICONS = {
    shield: '<svg class="icon" viewBox="0 0 24 24"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="M9 12l2 2 4-4"/></svg>',
    laptop: '<svg class="icon icon-lg" viewBox="0 0 24 24"><rect x="2" y="3" width="20" height="14" rx="2"/><line x1="2" y1="20" x2="22" y2="20"/></svg>',
    play: '<svg class="icon" viewBox="0 0 24 24"><polygon points="5 3 19 12 5 21 5 3"/></svg>',
    stop: '<svg class="icon" viewBox="0 0 24 24"><rect x="6" y="6" width="12" height="12" rx="1"/></svg>',
    refresh: '<svg class="icon" viewBox="0 0 24 24"><polyline points="23 4 23 10 17 10"/><polyline points="1 20 1 14 7 14"/><path d="M3.51 9a9 9 0 0 1 14.85-3.36L23 10M1 14l4.64 4.36A9 9 0 0 0 20.49 15"/></svg>',
    pause: '<svg class="icon" viewBox="0 0 24 24"><rect x="6" y="4" width="4" height="16"/><rect x="14" y="4" width="4" height="16"/></svg>',
    bell: '<svg class="icon" viewBox="0 0 24 24"><path d="M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9"/><path d="M13.73 21a2 2 0 0 1-3.46 0"/></svg>',
    check: '<svg class="icon" viewBox="0 0 24 24"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/></svg>',
    warn: '<svg class="icon" viewBox="0 0 24 24"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>',
    info: '<svg class="icon" viewBox="0 0 24 24"><circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/></svg>',
    ext: '<svg class="icon" viewBox="0 0 24 24"><path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/><polyline points="15 3 21 3 21 9"/><line x1="10" y1="14" x2="21" y2="3"/></svg>',
    trash: '<svg class="icon" viewBox="0 0 24 24"><polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/><path d="M10 11v6M14 11v6"/><path d="M9 6V4a1 1 0 0 1 1-1h4a1 1 0 0 1 1 1v2"/></svg>',
    pulse: '<svg class="icon" viewBox="0 0 24 24"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/></svg>',
  };

  function esc(v) {
    return String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  }

  function applyTheme(pref) {
    const t = pref === "light" || pref === "dark"
      ? pref
      : (window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark");
    document.documentElement.setAttribute("data-theme", t);
  }

  function toast(kind, message) {
    const wrap = document.getElementById("toast-container");
    const el = document.createElement("div");
    el.className = `toast toast-${kind}`;
    const ic = kind === "ok" ? ICONS.check : kind === "err" ? ICONS.warn : ICONS.info;
    el.innerHTML = `${ic}<span>${esc(message)}</span>`;
    wrap.appendChild(el);
    setTimeout(() => { el.remove(); }, 4800);
  }

  function openConfirm(title, body, onConfirm) {
    document.getElementById("modal-title").textContent = title;
    document.getElementById("modal-body").textContent = body;
    state.confirmCallback = onConfirm;
    document.getElementById("confirm-modal").classList.remove("hidden");
  }

  function closeConfirm() {
    state.confirmCallback = null;
    document.getElementById("confirm-modal").classList.add("hidden");
  }

  function formatAgo(iso) {
    if (!iso) return "Never";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return String(iso);
    const diff = Math.max(0, Math.floor((Date.now() - d.getTime()) / 1000));
    if (diff < 60) return `${diff}s ago`;
    if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
    if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`;
    return `${Math.floor(diff / 86400)}d ago`;
  }

  function parseJsonSafe(raw) {
    try { return JSON.parse(raw); } catch { return null; }
  }

  function getActiveMode() {
    return state.boot?.config?.active_mode || "hosted";
  }

  function getActiveProfile() {
    const mode = getActiveMode();
    return state.boot?.config?.[mode] || DEFAULT_HOSTED;
  }

  function getMonitoringState() {
    const st = state.boot?.agent_status;
    if (!st) return { label: "Unavailable", tone: "", active: false, detail: "Agent status has not loaded yet." };
    if (!st.enrolled) return { label: "Not Enrolled", tone: "warn", active: false, detail: "Complete enrollment to begin reporting." };
    if (st.paused) return { label: "Paused", tone: "warn", active: false, detail: "Collection is paused by user." };
    if (st.agent_running) {
      const h = st.health || {};
      if (String(h.last_status || "").startsWith("auth_rejected")) {
        return { label: "Auth Error", tone: "err", active: false, detail: `Server rejected token (${h.last_status}).` };
      }
      if (h.last_status === "offline_buffered") {
        return { label: "Buffering Offline", tone: "warn", active: true, detail: `PID ${st.pid} running; ${st.queued_events || 0} event(s) queued.` };
      }
      return { label: "Active", tone: "ok", active: true, detail: `Running (PID ${st.pid}) · every ${st.interval_seconds || 60}s` };
    }
    return { label: "Stopped", tone: "", active: false, detail: "Enrolled, background monitor is stopped." };
  }

  function sanitizeRaw(val) {
    const s = typeof val === "string" ? val : JSON.stringify(val, null, 2);
    return s.replace(/snt_dev_[A-Za-z0-9_-]{8,}/g, "snt_dev_[REDACTED]");
  }

  async function callCmd(cmd, args) {
    if (!isTauri) {
      throw new Error(`Preview mode: native command '${cmd}' requires the packaged Sentinel AI desktop app.`);
    }
    const res = await invoke(cmd, args);
    state.lastRawOutput = sanitizeRaw(res);
    return res;
  }

  async function loadBootstrap() {
    if (!isTauri) {
      const preview = window.__SENTINEL_PREVIEW_BOOTSTRAP__;
      if (preview) {
        state.boot = preview;
        state.previewNotice = true;
      } else {
        state.boot = {
          config: {
            active_mode: "hosted",
            onboarding_completed: false,
            theme: "dark",
            hosted: { ...DEFAULT_HOSTED, telemetry_consent: false, device_id: null },
            local: { ...DEFAULT_LOCAL, telemetry_consent: true, device_id: null },
          },
          preflight: { python_available: false, python_version: null, agent_available: false, agent_source: "browser_preview", os_name: "preview" },
          keychain_present_hosted: false,
          keychain_present_local: false,
          state_dir: "~/.sentinel-desktop/state/hosted",
          agent_status: null,
          doctor_latest: null,
          snapshot_latest: null,
          recovery_note: null,
        };
      }
    } else {
      state.boot = await invoke("get_bootstrap_state");
    }
    applyTheme(state.boot?.config?.theme || "system");
    if (state.boot?.recovery_note) {
      toast("info", state.boot.recovery_note);
    }
    if (!state.boot?.config?.onboarding_completed && !state.wizard.open) {
      openWizard(1);
    } else {
      renderWizard();
    }
    render();
  }

  function openWizard(startStep = 1) {
    const mode = getActiveMode();
    const prof = state.boot?.config?.[mode] || (mode === "hosted" ? DEFAULT_HOSTED : DEFAULT_LOCAL);
    state.wizard = {
      open: true,
      step: startStep,
      mode,
      consent: Boolean(prof.telemetry_consent),
      apiUrl: prof.api_url || (mode === "hosted" ? DEFAULT_HOSTED.api_url : DEFAULT_LOCAL.api_url),
      dashboardUrl: prof.dashboard_url || (mode === "hosted" ? DEFAULT_HOSTED.dashboard_url : DEFAULT_LOCAL.dashboard_url),
      deviceId: prof.device_id || "",
      token: "",
      reachability: null,
      enrollResult: null,
      busy: false,
    };
    renderWizard();
  }

  function renderWizard() {
    const ov = document.getElementById("onboarding-overlay");
    const shell = document.getElementById("app-shell");
    if (!state.wizard.open) {
      ov.classList.add("hidden");
      shell.classList.remove("hidden");
      return;
    }
    ov.classList.remove("hidden");
    shell.classList.add("hidden");

    const w = state.wizard;
    document.getElementById("wizard-step-label").textContent = `Step ${w.step} of 5`;
    document.getElementById("wizard-progress").innerHTML = [1, 2, 3, 4, 5]
      .map((i) => `<div class="wizard-dot ${i < w.step ? "done" : i === w.step ? "current" : ""}"></div>`)
      .join("");

    const body = document.getElementById("wizard-body");
    const foot = document.getElementById("wizard-foot");
    const pf = state.boot?.preflight || {};

    if (w.step === 1) {
      body.innerHTML = `
        <div>
          <h2 class="wizard-title" id="wizard-heading">Welcome to Sentinel AI</h2>
          <p class="wizard-sub">Connect your MacBook to Sentinel AI for continuous, non-root security posture monitoring, deterministic Security Doctor checks, and local notifications — with zero shell commands required.</p>
        </div>
        <div class="checklist" style="margin-top:14px;">
          <div class="checklist-item">
            <span><strong>Python 3 runtime</strong><br><span class="muted small">${esc(pf.python_version || "Not detected")}</span></span>
            <span class="badge ${pf.python_available ? "badge-ok" : "badge-err"}">${pf.python_available ? "Ready" : "Missing"}</span>
          </div>
          <div class="checklist-item">
            <span><strong>Bundled endpoint agent</strong><br><span class="muted small">${esc(pf.agent_source === "bundled" ? "Packaged inside Sentinel AI.app" : pf.agent_source || "Unavailable")}</span></span>
            <span class="badge ${pf.agent_available ? "badge-ok" : "badge-err"}">${pf.agent_available ? "Ready" : "Missing"}</span>
          </div>
          <div class="checklist-item">
            <span><strong>Strict least-privilege bridge</strong><br><span class="muted small">Allowlisted actions only · OS Keychain credential storage</span></span>
            <span class="badge badge-accent">Enabled</span>
          </div>
        </div>
        <p class="muted small" style="margin-top:12px;">Note (B15): This local Apple Silicon build is unsigned (₹0 budget). Never disable macOS Gatekeeper or SmartScreen.</p>
      `;
      foot.innerHTML = `
        <button type="button" class="btn btn-ghost" id="wiz-skip">${state.boot?.config?.onboarding_completed ? "Close" : "Skip to App"}</button>
        <button type="button" class="btn btn-primary" id="wiz-next" ${(!pf.python_available || !pf.agent_available) && isTauri ? "disabled" : ""}>Get Started</button>
      `;
    } else if (w.step === 2) {
      body.innerHTML = `
        <div>
          <h2 class="wizard-title" id="wizard-heading">Choose Operating Mode</h2>
          <p class="wizard-sub">Local and Hosted modes use completely isolated credentials, state directories, and event queues — they are never mixed.</p>
        </div>
        <div class="mode-options" style="margin-top:14px;">
          <button type="button" class="mode-option ${w.mode === "hosted" ? "selected" : ""}" id="wiz-mode-hosted">
            <span class="badge badge-accent badge-nodot" style="width:fit-content;">Recommended</span>
            <strong>Mode A: Hosted HTTPS Beta</strong>
            <span>Connects directly to your Sentinel HTTPS backend. No local Docker, PostgreSQL, or Ollama required. Sends metadata-only host inventory, ports, processes, and config posture.</span>
          </button>
          <button type="button" class="mode-option ${w.mode === "local" ? "selected" : ""}" id="wiz-mode-local">
            <span class="badge badge-nodot" style="width:fit-content;">Loopback Only</span>
            <strong>Mode B: Local Self-Hosted</strong>
            <span>Connects strictly to http://127.0.0.1:4000. Requires local PostgreSQL &amp; Ollama (not bundled). Telemetry and AI stay completely on this machine.</span>
          </button>
        </div>
        <label class="consent-box" style="margin-top:14px;">
          <input type="checkbox" id="wiz-consent" ${w.consent ? "checked" : ""} />
          <span><strong>Privacy &amp; authorization consent:</strong> I understand Sentinel collects metadata only (never passwords, tokens, cookies, private file contents, keystrokes, or browser histories) and I own or am authorized to monitor this device.</span>
        </label>
      `;
      foot.innerHTML = `
        <button type="button" class="btn btn-secondary" id="wiz-back">Back</button>
        <button type="button" class="btn btn-primary" id="wiz-next" ${w.mode === "hosted" && !w.consent ? "disabled" : ""}>Continue</button>
      `;
    } else if (w.step === 3) {
      const r = w.reachability;
      body.innerHTML = `
        <div>
          <h2 class="wizard-title" id="wizard-heading">Confirm Backend Connection</h2>
          <p class="wizard-sub">${w.mode === "hosted" ? "Hosted Mode strictly enforces HTTPS." : "Local Mode strictly permits loopback addresses (127.0.0.1 / localhost)."}</p>
        </div>
        <div class="stack" style="margin-top:14px;gap:12px;">
          <div class="field">
            <label for="wiz-api-url">Endpoint Ingestion API URL</label>
            <input id="wiz-api-url" class="input mono" type="url" value="${esc(w.apiUrl)}" />
          </div>
          <div class="field">
            <label for="wiz-dash-url">Web Dashboard URL</label>
            <input id="wiz-dash-url" class="input mono" type="url" value="${esc(w.dashboardUrl)}" />
          </div>
          <div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap;">
            <button type="button" class="btn btn-secondary" id="wiz-test-conn" ${w.busy ? "disabled" : ""}>
              ${w.busy ? '<span class="spinner"></span> Testing…' : `${ICONS.pulse} Test Connection`}
            </button>
            ${r ? `<span class="badge ${r.reachable ? "badge-ok" : "badge-err"}">${r.reachable ? `Reachable (HTTP ${r.status_code})` : "Unreachable"}</span>` : ""}
          </div>
          ${r ? `<div class="banner ${r.reachable ? "banner-ok" : "banner-warn"}" style="margin:0;">${r.reachable ? ICONS.check : ICONS.warn}<div><strong>${esc(r.health_url)}</strong><br><span class="small">${esc(r.detail)}</span></div></div>` : ""}
        </div>
      `;
      foot.innerHTML = `
        <button type="button" class="btn btn-secondary" id="wiz-back">Back</button>
        <button type="button" class="btn btn-primary" id="wiz-next" ${w.busy ? "disabled" : ""}>Next: Enroll Device</button>
      `;
    } else if (w.step === 4) {
      const errBanner = w.enrollResult && !w.enrollResult.ok
        ? `<div class="banner banner-err" style="margin:12px 0 0;">${ICONS.warn}<div><strong>${esc(w.enrollResult.message)}</strong>${w.enrollResult.detail ? `<br><span class="small">${esc(w.enrollResult.detail)}</span>` : ""}</div></div>`
        : "";
      body.innerHTML = `
        <div>
          <h2 class="wizard-title" id="wizard-heading">Enroll This Device</h2>
          <p class="wizard-sub">Open your Sentinel dashboard, go to <strong>Endpoints &amp; Devices</strong>, enroll this MacBook, and paste the one-time Device ID and <span class="mono">snt_dev_*</span> token below. Credentials are saved directly in your OS Keychain and never displayed or logged.</p>
        </div>
        <div style="margin-top:12px;">
          <button type="button" class="btn btn-secondary" id="wiz-open-dash">${ICONS.ext} Open Endpoints &amp; Devices in Browser</button>
        </div>
        <div class="stack" style="margin-top:14px;gap:12px;">
          <div class="field">
            <label for="wiz-device-id">Device ID (UUID)</label>
            <input id="wiz-device-id" class="input mono" type="text" placeholder="e.g. 541cb9a8-ebc1-4979-bcfb-1ee72158419c" value="${esc(w.deviceId)}" autocomplete="off" />
          </div>
          <div class="field">
            <label for="wiz-token">Scoped Device Token (snt_dev_*)</label>
            <input id="wiz-token" class="input mono" type="password" placeholder="snt_dev_..." value="${esc(w.token)}" autocomplete="off" />
          </div>
        </div>
        ${errBanner}
      `;
      foot.innerHTML = `
        <button type="button" class="btn btn-secondary" id="wiz-back" ${w.busy ? "disabled" : ""}>Back</button>
        <button type="button" class="btn btn-primary" id="wiz-enroll" ${w.busy ? "disabled" : ""}>
          ${w.busy ? '<span class="spinner"></span> Enrolling &amp; Verifying…' : `${ICONS.shield} Enroll &amp; Verify Telemetry`}
        </button>
      `;
    } else if (w.step === 5) {
      const r = w.enrollResult || {};
      body.innerHTML = `
        <div style="display:flex;align-items:center;gap:12px;">
          <span class="badge badge-ok" style="padding:5px 12px;font-size:12px;">Verified</span>
          <span class="muted small">${esc(w.mode === "hosted" ? "Mode A: Hosted HTTPS" : "Mode B: Local Loopback")}</span>
        </div>
        <div style="margin-top:8px;">
          <h2 class="wizard-title" id="wizard-heading">Your MacBook is Connected</h2>
          <p class="wizard-sub">${esc(r.message || "Authenticated telemetry ingestion verified.")}</p>
        </div>
        <div class="checklist" style="margin-top:14px;">
          <div class="checklist-item"><span>OS Keychain credential storage</span><span class="badge badge-ok">Stored</span></div>
          <div class="checklist-item"><span>Real telemetry delivery test</span><span class="badge badge-ok">${esc(r.sent || 0)} event(s) sent</span></div>
          <div class="checklist-item"><span>Device ID</span><span class="mono muted">${esc(r.device_id || "—")}</span></div>
        </div>
      `;
      foot.innerHTML = `
        <button type="button" class="btn btn-secondary" id="wiz-finish-only">Open Companion</button>
        <button type="button" class="btn btn-primary" id="wiz-finish-start">${ICONS.play} Start Monitoring &amp; Open</button>
      `;
    }

    // Bind wizard handlers
    document.getElementById("wiz-skip")?.addEventListener("click", () => {
      state.wizard.open = false;
      renderWizard();
      render();
    });
    document.getElementById("wiz-back")?.addEventListener("click", () => {
      state.wizard.step = Math.max(1, state.wizard.step - 1);
      renderWizard();
    });
    document.getElementById("wiz-mode-hosted")?.addEventListener("click", () => {
      w.mode = "hosted";
      const p = state.boot?.config?.hosted || DEFAULT_HOSTED;
      w.apiUrl = p.api_url || DEFAULT_HOSTED.api_url;
      w.dashboardUrl = p.dashboard_url || DEFAULT_HOSTED.dashboard_url;
      w.consent = Boolean(p.telemetry_consent);
      w.deviceId = p.device_id || "";
      w.reachability = null;
      renderWizard();
    });
    document.getElementById("wiz-mode-local")?.addEventListener("click", () => {
      w.mode = "local";
      const p = state.boot?.config?.local || DEFAULT_LOCAL;
      w.apiUrl = p.api_url || DEFAULT_LOCAL.api_url;
      w.dashboardUrl = p.dashboard_url || DEFAULT_LOCAL.dashboard_url;
      w.consent = true;
      w.deviceId = p.device_id || "";
      w.reachability = null;
      renderWizard();
    });
    document.getElementById("wiz-consent")?.addEventListener("change", (e) => {
      w.consent = Boolean(e.target.checked);
      const next = document.getElementById("wiz-next");
      if (next && w.mode === "hosted") next.disabled = !w.consent;
    });
    document.getElementById("wiz-api-url")?.addEventListener("input", (e) => { w.apiUrl = e.target.value; });
    document.getElementById("wiz-dash-url")?.addEventListener("input", (e) => { w.dashboardUrl = e.target.value; });
    document.getElementById("wiz-device-id")?.addEventListener("input", (e) => { w.deviceId = e.target.value; });
    document.getElementById("wiz-token")?.addEventListener("input", (e) => { w.token = e.target.value; });
    document.getElementById("wiz-test-conn")?.addEventListener("click", async () => {
      w.busy = true;
      w.reachability = null;
      renderWizard();
      try {
        w.reachability = await callCmd("check_backend_reachability", { mode: w.mode, apiUrl: w.apiUrl });
      } catch (err) {
        w.reachability = { reachable: false, status_code: null, health_url: w.apiUrl, detail: String(err) };
      }
      w.busy = false;
      renderWizard();
    });
    document.getElementById("wiz-open-dash")?.addEventListener("click", async () => {
      try {
        await callCmd("open_full_dashboard", { url: w.dashboardUrl });
        toast("ok", "Opened Sentinel dashboard in your browser.");
      } catch (err) {
        toast("err", String(err));
      }
    });
    document.getElementById("wiz-enroll")?.addEventListener("click", async () => {
      w.busy = true;
      w.enrollResult = null;
      renderWizard();
      try {
        const res = await callCmd("complete_guided_enrollment", {
          mode: w.mode,
          apiUrl: w.apiUrl,
          dashboardUrl: w.dashboardUrl,
          deviceId: w.deviceId.trim(),
          token: w.token.trim(),
          telemetryConsent: w.consent,
        });
        w.enrollResult = res;
        if (res.ok) {
          w.token = ""; // clear from memory immediately
          w.step = 5;
          await loadBootstrapQuiet();
        }
      } catch (err) {
        w.enrollResult = { ok: false, message: String(err), detail: null };
      }
      w.busy = false;
      renderWizard();
    });
    document.getElementById("wiz-next")?.addEventListener("click", () => {
      w.step = Math.min(5, w.step + 1);
      renderWizard();
    });
    document.getElementById("wiz-finish-only")?.addEventListener("click", async () => {
      w.open = false;
      state.activeTab = "overview";
      await loadBootstrapQuiet();
      renderWizard();
      render();
    });
    document.getElementById("wiz-finish-start")?.addEventListener("click", async () => {
      try {
        await callCmd("agent_start");
        toast("ok", "Continuous background monitoring started.");
      } catch (err) {
        toast("err", String(err));
      }
      w.open = false;
      state.activeTab = "overview";
      await loadBootstrapQuiet();
      renderWizard();
      render();
    });
  }

  async function loadBootstrapQuiet() {
    if (!isTauri) return;
    try {
      state.boot = await invoke("get_bootstrap_state");
    } catch { /* ignore transient poll failure */ }
  }

  function renderSidebar() {
    const mode = getActiveMode();
    const mon = getMonitoringState();
    const st = state.boot?.agent_status || {};
    document.getElementById("sidebar-mode-label").textContent = mode === "hosted" ? "Mode A: Hosted" : "Mode B: Local";
    const badge = document.getElementById("sidebar-conn-badge");
    badge.textContent = mon.label;
    badge.className = `badge ${mon.tone ? `badge-${mon.tone}` : ""}`;
    document.getElementById("sidebar-host-label").textContent = st.hostname || st.host?.hardware_model || "This device";
    document.querySelectorAll(".nav-item").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.tab === state.activeTab);
    });
  }

  function renderOverview() {
    const st = state.boot?.agent_status || {};
    const host = st.host || state.boot?.snapshot_latest?.host || {};
    const doc = state.boot?.doctor_latest;
    const snap = state.boot?.snapshot_latest;
    const mon = getMonitoringState();
    const scoreText = doc ? (doc.score === null ? "Unassessed" : `${doc.score}/100${doc.assessment_status === "partial" ? "*" : ""}`) : "Not run";
    const scoreTone = !doc || doc.score === null ? "" : doc.assessment_status === "partial" ? "kpi-warn" : doc.score >= 75 ? "kpi-ok" : "kpi-err";
    const exposedCount = (snap?.listening_ports || []).filter((p) => p.bind_scope !== "loopback").length;
    const findings = (doc?.checks || []).filter((c) => c.status === "fail" || c.status === "stale");

    return `
      <div class="page-header">
        <div>
          <h1 class="page-title">Security Overview</h1>
          <p class="page-sub">Real-time status for this device from the allowlisted local Sentinel agent. Zero fabricated metrics.</p>
        </div>
        <div class="page-actions">
          <button type="button" class="btn btn-secondary" data-action="once" ${state.busyAction ? "disabled" : ""}>
            ${state.busyAction === "once" ? '<span class="spinner"></span> Syncing…' : `${ICONS.refresh} Collect Once`}
          </button>
          <button type="button" class="btn btn-primary" data-action="doctor" ${state.busyAction ? "disabled" : ""}>
            ${state.busyAction === "doctor" ? '<span class="spinner"></span> Checking…' : `${ICONS.shield} Run Security Check`}
          </button>
        </div>
      </div>

      ${state.previewNotice ? `<div class="banner banner-info">${ICONS.info}<div><strong>UI Preview Mode:</strong> Viewing captured agent snapshots in browser. Run the packaged <span class="mono">Sentinel AI.app</span> for live controls.</div></div>` : ""}
      ${doc?.coverage_warning ? `<div class="banner banner-warn">${ICONS.warn}<div><strong>${doc.assessment_status === "unassessed" ? "Unassessed" : "Partial Assessment"}:</strong> ${esc(doc.coverage_warning)}</div></div>` : ""}

      <div class="stack">
        <div class="card device-strip">
          <div class="device-meta">
            <div class="device-icon">${ICONS.laptop}</div>
            <div>
              <div class="device-name">${esc(st.hostname || snap?.hostname || "This MacBook")}</div>
              <div class="device-specs">${esc([host.os_version, host.hardware_model, host.architecture, host.memory_gb ? `${host.memory_gb} GB RAM` : null].filter(Boolean).join(" · ") || "Run Collect Once or Security Check to populate host inventory.")}</div>
            </div>
          </div>
          <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
            <span class="badge ${mon.tone ? `badge-${mon.tone}` : ""}">${esc(mon.label)}</span>
            ${mon.active
              ? `<button type="button" class="btn btn-secondary btn-sm" data-action="pause">${ICONS.pause} Pause</button>
                 <button type="button" class="btn btn-secondary btn-sm" data-action="stop">${ICONS.stop} Stop</button>`
              : (st.paused
                ? `<button type="button" class="btn btn-primary btn-sm" data-action="resume">${ICONS.play} Resume</button>`
                : `<button type="button" class="btn btn-primary btn-sm" data-action="start" ${!st.enrolled ? "disabled" : ""}>${ICONS.play} Start Monitoring</button>`)}
          </div>
        </div>

        <div class="kpi-grid">
          <div class="kpi ${mon.tone ? `kpi-${mon.tone}` : ""}">
            <div class="kpi-label">Monitoring Status</div>
            <div class="kpi-value" style="font-size:19px;">${esc(mon.label)}</div>
            <div class="kpi-foot">${esc(mon.detail)}</div>
          </div>
          <div class="kpi ${scoreTone}">
            <div class="kpi-label">Doctor Verified Score</div>
            <div class="kpi-value">${esc(scoreText)}</div>
            <div class="kpi-foot">${doc ? `${doc.coverage_pct}% coverage (${doc.verified_count}/${doc.total_checks} verified)` : "Run Security Check to assess"}</div>
          </div>
          <div class="kpi ${exposedCount > 0 ? "kpi-warn" : ""}">
            <div class="kpi-label">Listening Ports</div>
            <div class="kpi-value">${snap ? snap.listening_ports.length : "—"}</div>
            <div class="kpi-foot">${snap ? `${exposedCount} non-loopback exposed` : "Refresh Network Activity"}</div>
          </div>
          <div class="kpi">
            <div class="kpi-label">Last Verified Sync</div>
            <div class="kpi-value" style="font-size:19px;">${esc(formatAgo(st.health?.last_heartbeat_ok_at))}</div>
            <div class="kpi-foot">${st.queued_events || 0} queued · ${esc(st.health?.last_status || "idle")}</div>
          </div>
        </div>

        <div class="grid-2">
          <div class="card">
            <div class="card-header">
              <h2 class="card-title">Priority Findings</h2>
              <button type="button" class="btn btn-ghost btn-sm" data-nav="doctor">View All</button>
            </div>
            ${!doc
              ? `<div class="empty"><h3>No assessment yet</h3><p>Click <strong>Run Security Check</strong> to inspect firewall, disk encryption, Gatekeeper, listening ports, and scanner readiness.</p></div>`
              : findings.length === 0
                ? `<div class="empty">${ICONS.check}<h3>No failing verified checks</h3><p>All ${doc.verified_count} verified check(s) passed. Review unverified checks in Security Doctor for remaining blind spots.</p></div>`
                : findings.map((f) => `
                  <div class="list-row">
                    <div>
                      <div style="font-weight:600;">${esc(f.title)}</div>
                      <div class="muted small">${esc(f.evidence)}</div>
                    </div>
                    <span class="badge ${f.status === "stale" ? "badge-warn" : "badge-err"}">${esc(f.severity)}</span>
                  </div>`).join("")}
          </div>

          <div class="card">
            <div class="card-header">
              <h2 class="card-title">Connection &amp; Quick Actions</h2>
              <button type="button" class="btn btn-ghost btn-sm" data-nav="settings">Configure</button>
            </div>
            <div class="list-row">
              <div><div style="font-weight:600;">Active Mode</div><div class="muted small mono">${esc(getActiveProfile().api_url)}</div></div>
              <span class="badge badge-accent badge-nodot">${getActiveMode() === "hosted" ? "Hosted HTTPS" : "Local"}</span>
            </div>
            <div class="list-row">
              <div><div style="font-weight:600;">Device ID</div><div class="muted small mono">${esc(st.device_id || getActiveProfile().device_id || "Not enrolled")}</div></div>
              <span class="badge ${(state.boot?.keychain_present_hosted && getActiveMode() === "hosted") || (state.boot?.keychain_present_local && getActiveMode() === "local") ? "badge-ok" : "badge-warn"}">Keychain</span>
            </div>
            <div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:12px;">
              <button type="button" class="btn btn-secondary btn-sm" data-action="snapshot">${ICONS.refresh} Refresh Telemetry</button>
              <button type="button" class="btn btn-secondary btn-sm" data-action="notify">${ICONS.bell} Test Notification</button>
              <button type="button" class="btn btn-secondary btn-sm" data-action="open-dash">${ICONS.ext} Web Dashboard</button>
            </div>
          </div>
        </div>
      </div>
    `;
  }

  function renderDoctor() {
    const doc = state.boot?.doctor_latest;
    const checks = (doc?.checks || []).filter((c) => state.doctorFilter === "all" || c.status === state.doctorFilter);
    const filters = ["all", "fail", "pass", "stale", "inaccessible", "unknown", "unsupported"];

    return `
      <div class="page-header">
        <div>
          <h1 class="page-title">Security Doctor</h1>
          <p class="page-sub">Deterministic, non-root host assessment. Unknown, inaccessible, unsupported, and stale checks are never counted as passing.</p>
        </div>
        <div class="page-actions">
          <button type="button" class="btn btn-primary" data-action="doctor" ${state.busyAction ? "disabled" : ""}>
            ${state.busyAction === "doctor" ? '<span class="spinner"></span> Running…' : `${ICONS.shield} Run Security Check`}
          </button>
        </div>
      </div>

      ${!doc ? `<div class="empty">${ICONS.shield}<h3>No Security Doctor report yet</h3><p>Click <strong>Run Security Check</strong> above to evaluate this MacBook deterministically.</p></div>` : `
        ${doc.coverage_warning ? `<div class="banner banner-warn">${ICONS.warn}<div><strong>${doc.assessment_status === "unassessed" ? "Unassessed" : "Partial Assessment"}:</strong> ${esc(doc.coverage_warning)}</div></div>` : ""}
        <div class="kpi-grid" style="margin-bottom:16px;">
          <div class="kpi ${doc.score === null ? "" : doc.assessment_status === "partial" ? "kpi-warn" : "kpi-ok"}">
            <div class="kpi-label">${doc.assessment_status === "partial" ? "Verified Subset Score" : "Verified Score"}</div>
            <div class="kpi-value">${doc.score === null ? "Unassessed" : `${doc.score}/100${doc.assessment_status === "partial" ? "*" : ""}`}</div>
            <div class="kpi-foot">${doc.grade ? `Grade ${esc(doc.grade)}` : "No grade below 75% coverage"}</div>
          </div>
          <div class="kpi">
            <div class="kpi-label">Assessment Coverage</div>
            <div class="kpi-value">${doc.coverage_pct}%</div>
            <div class="kpi-foot">${doc.verified_count}/${doc.total_checks} verified</div>
          </div>
          <div class="kpi kpi-ok">
            <div class="kpi-label">Passed</div>
            <div class="kpi-value">${doc.passed_count}</div>
            <div class="kpi-foot">${doc.failed_count} failed</div>
          </div>
          <div class="kpi">
            <div class="kpi-label">Unverified</div>
            <div class="kpi-value">${doc.unknown_count + doc.inaccessible_count + doc.unsupported_count + doc.stale_count}</div>
            <div class="kpi-foot">${doc.unknown_count} unknown · ${doc.inaccessible_count} blocked · ${doc.stale_count} stale</div>
          </div>
        </div>

        <div class="filter-row">
          ${filters.map((f) => `<button type="button" class="chip ${state.doctorFilter === f ? "active" : ""}" data-doc-filter="${f}">${f === "all" ? `All (${doc.checks.length})` : f}</button>`).join("")}
        </div>

        <div class="stack" style="gap:10px;">
          ${checks.length === 0 ? `<div class="empty"><p>No checks match filter <strong>${esc(state.doctorFilter)}</strong>.</p></div>` : checks.map((c) => {
            const tone = c.status === "pass" ? "badge-ok" : c.status === "fail" ? "badge-err" : c.status === "stale" ? "badge-warn" : "";
            return `
              <div class="check-card">
                <div class="check-head">
                  <div class="check-title">${esc(c.title)}</div>
                  <div style="display:flex;gap:6px;align-items:center;">
                    <span class="mono muted">${esc(c.check_code)}</span>
                    <span class="badge ${tone}">${esc(c.status)}</span>
                  </div>
                </div>
                <div class="muted small">${esc(c.evidence)}</div>
                <div class="check-grid">
                  <div><strong>Why it matters</strong>${esc(c.explanation)}</div>
                  <div><strong>Remediation</strong>${esc(c.remediation)}</div>
                </div>
              </div>
            `;
          }).join("")}
        </div>
        <p class="muted small" style="margin-top:14px;">${esc(doc.methodology)} · Assessed ${esc(formatAgo(doc.assessed_at))}.</p>
      `}
    `;
  }

  function renderNetwork() {
    const snap = state.boot?.snapshot_latest;
    const q = state.networkQuery.trim().toLowerCase();
    const ports = (snap?.listening_ports || []).filter((p) => !q || `${p.process_name} ${p.port} ${p.bind_address}`.toLowerCase().includes(q));
    const conns = (snap?.connections || []).filter((c) => !q || `${c.process_name} ${c.local_endpoint} ${c.remote_endpoint}`.toLowerCase().includes(q));

    return `
      <div class="page-header">
        <div>
          <h1 class="page-title">Network Activity</h1>
          <p class="page-sub">Real listening sockets and active established TCP connections observed as your non-root user.</p>
        </div>
        <div class="page-actions">
          <button type="button" class="btn btn-primary" data-action="snapshot" ${state.busyAction ? "disabled" : ""}>
            ${state.busyAction === "snapshot" ? '<span class="spinner"></span> Collecting…' : `${ICONS.refresh} Refresh Snapshot`}
          </button>
        </div>
      </div>

      ${!snap ? `<div class="empty"><h3>No network snapshot yet</h3><p>Click <strong>Refresh Snapshot</strong> to inspect live listening ports and active TCP connections.</p></div>` : `
        <div class="search-bar">
          <input class="input" id="network-search" type="search" placeholder="Filter by process, port, or address…" value="${esc(state.networkQuery)}" />
          <span class="muted small">Captured ${esc(formatAgo(snap.collected_at))}</span>
        </div>
        <div class="stack">
          <div class="card">
            <div class="card-header"><h2 class="card-title">Listening Ports (${ports.length})</h2></div>
            <div class="table-wrap">
              <table>
                <thead><tr><th>Process</th><th>Port</th><th>Bind Address</th><th>Scope</th><th>PID</th></tr></thead>
                <tbody>
                  ${ports.length === 0 ? `<tr><td colspan="5" class="muted">No matching listeners.</td></tr>` : ports.map((p) => `
                    <tr>
                      <td><strong>${esc(p.process_name)}</strong></td>
                      <td class="mono">${esc(p.port)}</td>
                      <td class="mono">${esc(p.bind_address)}</td>
                      <td><span class="badge ${p.bind_scope === "loopback" ? "badge-ok" : "badge-warn"}">${esc(p.bind_scope)}</span></td>
                      <td class="mono muted">${esc(p.pid ?? "—")}</td>
                    </tr>`).join("")}
                </tbody>
              </table>
            </div>
          </div>

          <div class="card">
            <div class="card-header"><h2 class="card-title">Active Established TCP Connections (${conns.length})</h2></div>
            <div class="table-wrap">
              <table>
                <thead><tr><th>Process</th><th>Local Endpoint</th><th>Remote Endpoint</th><th>Scope</th></tr></thead>
                <tbody>
                  ${conns.length === 0 ? `<tr><td colspan="4" class="muted">No matching active connections.</td></tr>` : conns.slice(0, 60).map((c) => `
                    <tr>
                      <td><strong>${esc(c.process_name)}</strong></td>
                      <td class="mono">${esc(c.local_endpoint)}</td>
                      <td class="mono">${esc(c.remote_endpoint)}</td>
                      <td><span class="badge ${c.is_loopback ? "badge-ok" : "badge-info"}">${c.is_loopback ? "loopback" : "external"}</span></td>
                    </tr>`).join("")}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      `}
    `;
  }

  function renderProcesses() {
    const snap = state.boot?.snapshot_latest;
    const q = state.processQuery.trim().toLowerCase();
    const procs = (snap?.processes || []).filter((p) => !q || `${p.name} ${p.executable_path} ${p.pid}`.toLowerCase().includes(q));

    return `
      <div class="page-header">
        <div>
          <h1 class="page-title">Processes</h1>
          <p class="page-sub">Periodic process snapshot without raw command lines or environment variables.</p>
        </div>
        <div class="page-actions">
          <button type="button" class="btn btn-primary" data-action="snapshot" ${state.busyAction ? "disabled" : ""}>
            ${state.busyAction === "snapshot" ? '<span class="spinner"></span> Collecting…' : `${ICONS.refresh} Refresh Snapshot`}
          </button>
        </div>
      </div>

      <div class="banner banner-info">${ICONS.info}<div>Periodic non-root snapshot only — not kernel EndpointSecurity <span class="mono">execve</span> tracing. Short-lived processes between intervals may not appear.</div></div>

      ${!snap ? `<div class="empty"><h3>No process snapshot yet</h3><p>Click <strong>Refresh Snapshot</strong> to inspect running processes.</p></div>` : `
        <div class="search-bar">
          <input class="input" id="process-search" type="search" placeholder="Filter by process name, PID, or path…" value="${esc(state.processQuery)}" />
          <span class="muted small">${procs.length} shown · Captured ${esc(formatAgo(snap.collected_at))}</span>
        </div>
        <div class="card">
          <div class="table-wrap">
            <table>
              <thead><tr><th>Name</th><th>PID</th><th>Privilege</th><th>CPU %</th><th>Mem %</th><th>Path</th></tr></thead>
              <tbody>
                ${procs.map((p) => `
                  <tr>
                    <td><strong>${esc(p.name)}</strong></td>
                    <td class="mono">${esc(p.pid)}</td>
                    <td><span class="badge ${p.privilege === "root" ? "badge-warn" : ""}">${esc(p.privilege)}</span></td>
                    <td class="mono">${Number(p.cpu_percent || 0).toFixed(1)}</td>
                    <td class="mono">${Number(p.mem_percent || 0).toFixed(1)}</td>
                    <td class="mono muted truncate" style="max-width:260px;">${esc(p.executable_path)}</td>
                  </tr>`).join("")}
              </tbody>
            </table>
          </div>
        </div>
      `}
    `;
  }

  function renderVulnerabilities() {
    const snap = state.boot?.snapshot_latest;
    const scanners = snap?.scanners || state.boot?.doctor_latest?.scanners || [];
    const sw = snap?.software || [];

    return `
      <div class="page-header">
        <div>
          <h1 class="page-title">Vulnerabilities &amp; Software</h1>
          <p class="page-sub">Installed Homebrew inventory and on-demand local scanner readiness. Advisory CVE lookups run inside Sentinel's web workspace.</p>
        </div>
        <div class="page-actions">
          <button type="button" class="btn btn-secondary" data-action="snapshot">${ICONS.refresh} Refresh Inventory</button>
          <button type="button" class="btn btn-primary" data-action="open-dash">${ICONS.ext} Open Vulnerabilities in Web</button>
        </div>
      </div>

      <div class="stack">
        <div class="card">
          <div class="card-header"><h2 class="card-title">Optional On-Demand Scanners</h2><span class="badge badge-nodot">Zero background daemons</span></div>
          ${scanners.length === 0 ? `<p class="muted small">Run <strong>Security Check</strong> or <strong>Refresh Inventory</strong> to detect installed scanners.</p>` : `
            <div class="checklist">
              ${scanners.map((s) => `
                <div class="checklist-item">
                  <span><strong>${esc(s.binary)}</strong> <span class="muted small">(${esc(s.source)})</span><br><span class="muted small mono">${esc(s.path || "Not installed")}</span></span>
                  <span class="badge ${s.status === "available" ? "badge-ok" : ""}">${s.status === "available" ? "Available" : "Optional"}</span>
                </div>`).join("")}
            </div>`}
        </div>

        <div class="card">
          <div class="card-header"><h2 class="card-title">Homebrew Packages (${sw.length})</h2></div>
          ${sw.length === 0 ? `<div class="empty"><p>No Homebrew software snapshot captured yet. Click <strong>Refresh Inventory</strong>.</p></div>` : `
            <div class="table-wrap">
              <table>
                <thead><tr><th>Package</th><th>Installed Version</th><th>Ecosystem</th></tr></thead>
                <tbody>
                  ${sw.slice(0, 120).map((p) => `<tr><td><strong>${esc(p.package_name || p.name)}</strong></td><td class="mono">${esc(p.installed_version || p.version)}</td><td class="muted">${esc(p.ecosystem || "Homebrew")}</td></tr>`).join("")}
                </tbody>
              </table>
            </div>`}
        </div>
      </div>
    `;
  }

  function renderMonitoring() {
    const st = state.boot?.agent_status || {};
    const mon = getMonitoringState();
    const h = st.health || {};
    const busy = Boolean(state.busyAction);

    return `
      <div class="page-header">
        <div>
          <h1 class="page-title">Monitoring &amp; Agent Health</h1>
          <p class="page-sub">All actions invoke the allowlisted Python agent bridge (no shell execution). Status reflects the real running PID and recent health record.</p>
        </div>
        <div class="page-actions">
          <button type="button" class="btn btn-secondary" data-action="status" ${busy ? "disabled" : ""}>${ICONS.refresh} Check Health</button>
        </div>
      </div>

      <div class="stack">
        <div class="kpi-grid">
          <div class="kpi ${mon.tone ? `kpi-${mon.tone}` : ""}">
            <div class="kpi-label">Actual State</div>
            <div class="kpi-value" style="font-size:19px;">${esc(mon.label)}</div>
            <div class="kpi-foot">${st.agent_running ? `Live PID ${st.pid}` : "No agent process running"}</div>
          </div>
          <div class="kpi">
            <div class="kpi-label">Cycles Recorded</div>
            <div class="kpi-value">${h.cycles_total ?? 0}</div>
            <div class="kpi-foot">${h.consecutive_failures ?? 0} consecutive failures</div>
          </div>
          <div class="kpi">
            <div class="kpi-label">Queued Events</div>
            <div class="kpi-value">${st.queued_events ?? 0}</div>
            <div class="kpi-foot">${Math.round((st.queue_bytes || 0) / 1024)} KB buffered</div>
          </div>
          <div class="kpi">
            <div class="kpi-label">Last Delivery</div>
            <div class="kpi-value" style="font-size:19px;">${esc(h.last_status || "idle")}</div>
            <div class="kpi-foot">${esc(formatAgo(h.last_heartbeat_ok_at))}</div>
          </div>
        </div>

        ${h.last_error && h.last_status !== "ok" ? `<div class="banner banner-warn">${ICONS.warn}<div><strong>Last delivery issue:</strong> <span class="mono">${esc(h.last_error)}</span>. ${String(h.last_error).startsWith("auth_rejected") ? "Re-enroll or rotate your device token in Settings." : "Events remain safely buffered locally until connectivity returns."}</div></div>` : ""}

        <div class="card">
          <div class="card-header"><h2 class="card-title">Lifecycle Controls</h2><span class="muted small">Mode: ${getActiveMode() === "hosted" ? "Hosted HTTPS" : "Local Loopback"}</span></div>
          <div class="controls-grid">
            <button type="button" class="control-tile" data-action="start" ${busy || !st.enrolled ? "disabled" : ""}><strong>${ICONS.play} Start</strong><span>Launch background monitor</span></button>
            <button type="button" class="control-tile" data-action="stop" ${busy || !st.agent_running ? "disabled" : ""}><strong>${ICONS.stop} Stop</strong><span>Graceful SIGTERM shutdown</span></button>
            <button type="button" class="control-tile" data-action="restart" ${busy || !st.enrolled ? "disabled" : ""}><strong>${ICONS.refresh} Restart</strong><span>Stop and relaunch agent</span></button>
            <button type="button" class="control-tile" data-action="${st.paused ? "resume" : "pause"}" ${busy ? "disabled" : ""}><strong>${st.paused ? ICONS.play : ICONS.pause} ${st.paused ? "Resume" : "Pause"}</strong><span>${st.paused ? "Resume telemetry collection" : "Temporarily pause collection"}</span></button>
            <button type="button" class="control-tile" data-action="once" ${busy ? "disabled" : ""}><strong>${ICONS.pulse} Collect Once</strong><span>Run one collection &amp; sync</span></button>
            <button type="button" class="control-tile" data-action="doctor" ${busy ? "disabled" : ""}><strong>${ICONS.shield} Security Doctor</strong><span>Run deterministic host check</span></button>
            <button type="button" class="control-tile" data-action="notify" ${busy ? "disabled" : ""}><strong>${ICONS.bell} Test Notification</strong><span>Send native macOS alert</span></button>
            <button type="button" class="control-tile danger" data-action="uninstall" ${busy ? "disabled" : ""}><strong>${ICONS.trash} Uninstall Agent</strong><span>Remove local state &amp; token</span></button>
          </div>
        </div>
      </div>
    `;
  }

  function renderSettings() {
    const cfg = state.boot?.config || { active_mode: "hosted", theme: "system", hosted: DEFAULT_HOSTED, local: DEFAULT_LOCAL };
    const mode = cfg.active_mode;
    const prof = cfg[mode] || DEFAULT_HOSTED;
    const pf = state.boot?.preflight || {};

    return `
      <div class="page-header">
        <div>
          <h1 class="page-title">Settings &amp; Diagnostics</h1>
          <p class="page-sub">Manage isolated Hosted/Local mode profiles, credentials, onboarding, appearance, and optional developer diagnostics.</p>
        </div>
        <div class="page-actions">
          <button type="button" class="btn btn-primary" data-action="open-wizard">${ICONS.shield} Launch Setup Wizard</button>
        </div>
      </div>

      <div class="stack">
        <div class="card">
          <div class="card-header"><h2 class="card-title">Operating Modes (Strictly Isolated)</h2></div>
          <div class="mode-options">
            <button type="button" class="mode-option ${mode === "hosted" ? "selected" : ""}" data-switch-mode="hosted">
              <div style="display:flex;justify-content:space-between;align-items:center;"><strong>Mode A: Hosted HTTPS</strong><span class="badge ${state.boot?.keychain_present_hosted ? "badge-ok" : ""}">${state.boot?.keychain_present_hosted ? "Keychain Saved" : "Unenrolled"}</span></div>
              <span class="mono">${esc(cfg.hosted?.api_url)}</span>
              <span>Separate state &amp; queue. No local Docker or Ollama needed.</span>
            </button>
            <button type="button" class="mode-option ${mode === "local" ? "selected" : ""}" data-switch-mode="local">
              <div style="display:flex;justify-content:space-between;align-items:center;"><strong>Mode B: Local Loopback</strong><span class="badge ${state.boot?.keychain_present_local ? "badge-ok" : ""}">${state.boot?.keychain_present_local ? "Keychain Saved" : "Unenrolled"}</span></div>
              <span class="mono">${esc(cfg.local?.api_url)}</span>
              <span>Separate state &amp; queue. Requires local PostgreSQL &amp; Ollama (not bundled).</span>
            </button>
          </div>
          <div class="grid-2" style="margin-top:14px;">
            <div class="field"><label for="set-api-url">Active Ingestion API URL</label><input id="set-api-url" class="input mono" value="${esc(prof.api_url)}" /></div>
            <div class="field"><label for="set-dash-url">Active Dashboard URL</label><input id="set-dash-url" class="input mono" value="${esc(prof.dashboard_url)}" /></div>
          </div>
          <label class="consent-box" style="margin-top:12px;">
            <input type="checkbox" id="set-consent" ${prof.telemetry_consent ? "checked" : ""} />
            <span>I authorize metadata-only telemetry collection for this device under the selected mode.</span>
          </label>
          <div style="display:flex;gap:8px;margin-top:12px;flex-wrap:wrap;">
            <button type="button" class="btn btn-primary btn-sm" id="btn-save-settings">Save Active Mode Settings</button>
            <button type="button" class="btn btn-secondary btn-sm" id="btn-test-settings">${ICONS.pulse} Test Backend</button>
            <button type="button" class="btn btn-secondary btn-sm" data-action="open-wizard">Re-enroll / Rotate Token</button>
          </div>
        </div>

        <div class="grid-2">
          <div class="card">
            <div class="card-header"><h2 class="card-title">Appearance</h2></div>
            <div class="field">
              <label for="set-theme">Theme</label>
              <select id="set-theme" class="select">
                <option value="system" ${cfg.theme === "system" ? "selected" : ""}>System Default</option>
                <option value="dark" ${cfg.theme === "dark" ? "selected" : ""}>Graphite Dark</option>
                <option value="light" ${cfg.theme === "light" ? "selected" : ""}>Neutral Light</option>
              </select>
            </div>
          </div>

          <div class="card">
            <div class="card-header"><h2 class="card-title">Runtime &amp; Signing Status</h2></div>
            <div class="list-row"><span class="muted">Python 3</span><span class="mono">${esc(pf.python_version || "Missing")}</span></div>
            <div class="list-row"><span class="muted">Endpoint Agent</span><span class="badge ${pf.agent_available ? "badge-ok" : "badge-err"}">${esc(pf.agent_source || "missing")}</span></div>
            <div class="list-row"><span class="muted">Distribution (B15)</span><span class="badge badge-warn">Unsigned dev build</span></div>
            <p class="muted small" style="margin-top:8px;">Apple Developer signing ($99/yr) is blocked under strict ₹0 budget. Never disable macOS Gatekeeper.</p>
          </div>
        </div>

        <details class="dev-details">
          <summary><span>Developer Diagnostics (Raw JSON)</span><span class="muted small">Optional troubleshooting view</span></summary>
          <pre class="dev-pre mono" id="raw-json-view">${esc(state.lastRawOutput)}</pre>
        </details>
      </div>
    `;
  }

  function render() {
    renderSidebar();
    const main = document.getElementById("main-content");
    if (state.activeTab === "overview") main.innerHTML = renderOverview();
    else if (state.activeTab === "doctor") main.innerHTML = renderDoctor();
    else if (state.activeTab === "network") main.innerHTML = renderNetwork();
    else if (state.activeTab === "processes") main.innerHTML = renderProcesses();
    else if (state.activeTab === "vulnerabilities") main.innerHTML = renderVulnerabilities();
    else if (state.activeTab === "monitoring") main.innerHTML = renderMonitoring();
    else if (state.activeTab === "settings") main.innerHTML = renderSettings();
    bindMainHandlers();
  }

  async function runAction(action) {
    if (action === "open-wizard") {
      openWizard(1);
      return;
    }
    if (action === "uninstall") {
      openConfirm(
        "Uninstall Local Agent State?",
        `This stops the ${getActiveMode()} mode agent, deletes its local state directory, and removes its stored OS Keychain credential. Other mode data and cloud workspace records remain untouched.`,
        async () => {
          closeConfirm();
          await runConfirmed("uninstall");
        }
      );
      return;
    }
    await runConfirmed(action);
  }

  async function runConfirmed(action) {
    state.busyAction = action;
    render();
    try {
      if (action === "open-dash") {
        await callCmd("open_full_dashboard", { url: getActiveProfile().dashboard_url });
        toast("ok", "Opened Sentinel web dashboard in your browser.");
      } else if (action === "notify") {
        const res = await callCmd("send_local_notification", { title: "Sentinel AI", message: "Desktop local notifications are working." });
        toast(res === "sent" ? "ok" : "info", res === "sent" ? "Test notification sent." : `Notification status: ${res}`);
      } else if (action === "status") {
        const res = await callCmd("agent_status");
        const parsed = parseJsonSafe(res.stdout);
        if (parsed) state.boot.agent_status = parsed;
        toast(res.ok ? "ok" : "err", res.ok ? "Agent health refreshed." : (res.stderr || "Status check failed."));
      } else if (action === "doctor") {
        const res = await callCmd("run_security_doctor");
        const parsed = parseJsonSafe(res.stdout);
        if (res.ok && parsed) {
          state.boot.doctor_latest = parsed;
          state.activeTab = "doctor";
          toast("ok", `Security Doctor finished (${parsed.coverage_pct}% coverage).`);
        } else {
          toast("err", res.stderr || "Security Doctor failed.");
        }
      } else if (action === "snapshot") {
        const res = await callCmd("collect_device_snapshot");
        const parsed = parseJsonSafe(res.stdout);
        if (res.ok && parsed) {
          state.boot.snapshot_latest = parsed;
          toast("ok", `Collected ${parsed.listening_ports.length} ports and ${parsed.processes.length} processes.`);
        } else {
          toast("err", res.stderr || "Snapshot failed.");
        }
      } else if (action === "once") {
        const res = await callCmd("agent_run_once");
        const parsed = parseJsonSafe(res.stdout);
        if (res.ok && parsed?.status === "ok") {
          toast("ok", `Synced ${parsed.sent} telemetry event(s) to Sentinel.`);
        } else if (parsed?.status === "offline_buffered") {
          toast("info", `Offline: buffered ${parsed.collected} event(s) locally.`);
        } else if (String(parsed?.status || "").startsWith("auth_rejected")) {
          toast("err", "Backend rejected device credential (401/403). Re-enroll in Settings.");
        } else {
          toast("info", parsed?.status || res.stderr || "Collection completed.");
        }
        await loadBootstrapQuiet();
      } else if (action === "start") {
        const res = await callCmd("agent_start");
        toast(res.ok ? "ok" : "err", res.ok ? "Background monitoring started." : (res.stderr || "Could not start agent."));
        await loadBootstrapQuiet();
      } else if (action === "stop") {
        const res = await callCmd("agent_stop");
        toast(res.ok ? "ok" : "err", res.ok ? "Background monitoring stopped." : (res.stderr || "Could not stop agent."));
        await loadBootstrapQuiet();
      } else if (action === "restart") {
        const res = await callCmd("agent_restart");
        toast(res.ok ? "ok" : "err", res.ok ? "Background monitoring restarted." : (res.stderr || "Could not restart agent."));
        await loadBootstrapQuiet();
      } else if (action === "pause") {
        const res = await callCmd("agent_pause");
        toast(res.ok ? "ok" : "err", res.ok ? "Monitoring paused." : (res.stderr || "Pause failed."));
        await loadBootstrapQuiet();
      } else if (action === "resume") {
        const res = await callCmd("agent_resume");
        toast(res.ok ? "ok" : "err", res.ok ? "Monitoring resumed." : (res.stderr || "Resume failed."));
        await loadBootstrapQuiet();
      } else if (action === "uninstall") {
        const res = await callCmd("agent_uninstall", { confirm: true, clearKeychain: true });
        toast(res.ok ? "ok" : "err", res.ok ? "Local agent state and Keychain token removed." : (res.stderr || "Uninstall failed."));
        await loadBootstrapQuiet();
      }
    } catch (err) {
      toast("err", String(err));
    } finally {
      state.busyAction = null;
      render();
    }
  }

  function bindMainHandlers() {
    document.querySelectorAll("[data-action]").forEach((el) => {
      el.addEventListener("click", () => void runAction(el.dataset.action));
    });
    document.querySelectorAll("[data-nav]").forEach((el) => {
      el.addEventListener("click", () => { state.activeTab = el.dataset.nav; render(); });
    });
    document.querySelectorAll("[data-doc-filter]").forEach((el) => {
      el.addEventListener("click", () => { state.doctorFilter = el.dataset.docFilter; render(); });
    });
    document.getElementById("network-search")?.addEventListener("input", (e) => {
      state.networkQuery = e.target.value;
      const pos = e.target.selectionStart;
      render();
      const inp = document.getElementById("network-search");
      if (inp) { inp.focus(); inp.setSelectionRange(pos, pos); }
    });
    document.getElementById("process-search")?.addEventListener("input", (e) => {
      state.processQuery = e.target.value;
      const pos = e.target.selectionStart;
      render();
      const inp = document.getElementById("process-search");
      if (inp) { inp.focus(); inp.setSelectionRange(pos, pos); }
    });
    document.querySelectorAll("[data-switch-mode]").forEach((el) => {
      el.addEventListener("click", async () => {
        const target = el.dataset.switchMode;
        const prof = state.boot.config[target] || (target === "hosted" ? DEFAULT_HOSTED : DEFAULT_LOCAL);
        if (target === "hosted" && !prof.telemetry_consent) {
          state.wizard.mode = "hosted";
          openWizard(2);
          toast("info", "Please confirm Hosted mode telemetry disclosure before switching.");
          return;
        }
        try {
          await callCmd("save_desktop_config", {
            activeMode: target,
            apiUrl: prof.api_url,
            dashboardUrl: prof.dashboard_url,
            telemetryConsent: target === "local" ? true : Boolean(prof.telemetry_consent),
            theme: state.boot.config.theme,
            onboardingCompleted: state.boot.config.onboarding_completed,
          });
          toast("ok", `Switched to ${target === "hosted" ? "Mode A: Hosted HTTPS" : "Mode B: Local Loopback"}.`);
          await loadBootstrapQuiet();
          render();
        } catch (err) {
          toast("err", String(err));
        }
      });
    });
    document.getElementById("btn-save-settings")?.addEventListener("click", async () => {
      const mode = getActiveMode();
      try {
        await callCmd("save_desktop_config", {
          activeMode: mode,
          apiUrl: document.getElementById("set-api-url").value.trim(),
          dashboardUrl: document.getElementById("set-dash-url").value.trim(),
          telemetryConsent: document.getElementById("set-consent").checked,
          theme: document.getElementById("set-theme").value,
          onboardingCompleted: true,
        });
        toast("ok", "Settings saved.");
        await loadBootstrapQuiet();
        applyTheme(state.boot.config.theme);
        render();
      } catch (err) {
        toast("err", String(err));
      }
    });
    document.getElementById("btn-test-settings")?.addEventListener("click", async () => {
      const mode = getActiveMode();
      try {
        const r = await callCmd("check_backend_reachability", {
          mode,
          apiUrl: document.getElementById("set-api-url").value.trim(),
        });
        toast(r.reachable ? "ok" : "err", r.reachable ? `Reachable (HTTP ${r.status_code})` : `Unreachable: ${r.detail}`);
      } catch (err) {
        toast("err", String(err));
      }
    });
    document.getElementById("set-theme")?.addEventListener("change", (e) => {
      const t = e.target.value;
      applyTheme(t);
      if (state.boot?.config) state.boot.config.theme = t;
    });
  }

  // Static shell listeners
  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.addEventListener("click", () => { state.activeTab = btn.dataset.tab; render(); });
  });
  document.getElementById("btn-sidebar-dashboard").addEventListener("click", () => void runAction("open-dash"));
  document.getElementById("modal-cancel").addEventListener("click", closeConfirm);
  document.getElementById("modal-confirm").addEventListener("click", () => { if (state.confirmCallback) void state.confirmCallback(); });

  if (typeof listen === "function") {
    void listen("sentinel://run-doctor", () => void runAction("doctor"));
  }

  // Gentle live refresh every 15s when monitoring view is open (zero spam)
  state.refreshTimer = setInterval(() => {
    if (!state.wizard.open && !state.busyAction && isTauri && (state.activeTab === "overview" || state.activeTab === "monitoring")) {
      void loadBootstrapQuiet().then(() => render());
    }
  }, 15_000);

  void loadBootstrap();
})();
