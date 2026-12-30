/* XHS 9.57.0 Pure-Protocol Local Web Console Frontend (Custom Glass Selects + Management Dashboard) */
(function () {
  "use strict";

  const state = {
    overview: null,
    presets: [],
    logs: [],
    proxies: [],
    editingSessionProxy: null,
    editingProxyId: null,
    bindingProxyId: null,
    proxyFilter: "all",
    proxyQuery: "",
    sessionFilter: "all",
    sessionQuery: "",
    logFilter: "all",
    logQuery: "",
    lastApiResp: null,
    lastJsonObj: null,
    jsonViewMode: "tree",
    respNavStack: [],
    respNavIndex: -1,
    cacheFilter: "all",
    cacheQuery: "",
    cacheItems: [],
  };

  const $ = (id) => document.getElementById(id);

  function toast(msg, kind = "ok") {
    const el = $("toast");
    el.textContent = msg;
    el.className = `toast ${kind}`;
    clearTimeout(el._t);
    el._t = setTimeout(() => el.classList.add("hidden"), 4200);
  }

  async function copyText(text, label = "已复制") {
    if (!text) return toast("暂无可复制内容", "err");
    try {
      await navigator.clipboard.writeText(text);
      toast(label);
    } catch {
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      try {
        document.execCommand("copy");
        toast(label);
      } catch {
        toast("复制失败", "err");
      }
      ta.remove();
    }
  }

  async function api(path, opts = {}) {
    const init = {
      method: opts.method || "GET",
      headers: { "Content-Type": "application/json" },
    };
    if (opts.body !== undefined) {
      init.body = JSON.stringify(opts.body);
    }
    const resp = await fetch(path, init);
    const data = await resp.json().catch(() => ({ ok: false, error: `HTTP ${resp.status}` }));
    if (!resp.ok && data.ok === undefined) data.ok = false;
    return data;
  }

  function esc(s) {
    return String(s ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  // ==========================================================================
  // Fingerprint badge & response diagnostics (pure offline)
  // ==========================================================================
  function fpModeOf(selId) {
    const sel = $(selId);
    if (!sel) return "";
    const v = String(sel.value || "").trim().toLowerCase();
    return v === "diverse" ? v : "";
  }

  function fpModeLabel() {
    return "独立随机指纹";
  }

  function renderFingerprintBadge() {
    const el = $("fpModeGlobalBadge");
    if (el) {
      el.className = "pill pill-info topbar-subpill";
      el.textContent = "独立设备指纹";
      el.title = "每次新建虚拟设备均生成全维度唯一随机指纹（diverse）";
    }
  }

  function summarizeCookieSummary(cs) {
    if (!cs || typeof cs !== "object") return "";
    const parts = [];
    Object.keys(cs).forEach((host) => {
      const bucket = cs[host];
      if (!bucket || typeof bucket !== "object") return;
      Object.keys(bucket).forEach((name) => {
        const rec = bucket[name];
        if (!rec || typeof rec !== "object") return;
        const bits = [];
        if (rec.present !== undefined) bits.push(`present=${rec.present}`);
        if (rec.len !== undefined) bits.push(`len=${rec.len}`);
        if (rec.prefix8) bits.push(`prefix=${rec.prefix8}…`);
        if (rec.sha256_8) bits.push(`sha256:${rec.sha256_8}`);
        if (rec.expires !== undefined) bits.push(`expires=${rec.expires}`);
        parts.push(`${host}:${name}(${bits.join(", ") || "redacted"})`);
      });
    });
    return parts.join(" · ");
  }

  function riskSignalRows(sig) {
    if (!sig || typeof sig !== "object") return [];
    const rows = [];
    if (sig.request_id) rows.push(["request_id", String(sig.request_id)]);
    if (sig.cat_msg_id) rows.push(["cat_msg_id", String(sig.cat_msg_id)]);
    if (sig.xhs_real_ip) rows.push(["xhs_real_ip", String(sig.xhs_real_ip)]);
    return rows;
  }

  function renderFlowDiagnostics(data) {
    const box = $("loginDiagCard");
    if (!box) return;
    if (!data || typeof data !== "object") {
      box.classList.add("hidden");
      box.innerHTML = "";
      return;
    }
    const blocks = [];
    if (data.fallback_action === "password_login" || data.degraded_state === "RELOGIN_FALLBACK_PASSWORD") {
      const suggestion = data.suggestion
        || "device_password 静默续期被 -9143 拒绝（设备指纹漂移/换设备）：请改用手机号密码登录重新签发会话，并核对 device_id / gid / device_seed 是否一致。";
      blocks.push(`<div class="risk-card risk-card-err">
        <div class="pill-row" style="margin-bottom:6px;">
          <span class="pill pill-err">-9143 降级提示</span>
          ${data.fallback_action ? `<span class="pill pill-warn">fallback_action: ${esc(data.fallback_action)}</span>` : ""}
          ${data.degraded_state ? `<span class="pill pill-muted">degraded_state: ${esc(data.degraded_state)}</span>` : ""}
        </div>
        <div class="risk-line"><span class="risk-k">处理建议</span><span class="risk-v">${esc(suggestion)}</span></div>
      </div>`);
    }
    const ic = data.identity_check && typeof data.identity_check === "object" ? data.identity_check : null;
    if (ic) {
      const issues = Array.isArray(ic.issues) ? ic.issues : (Array.isArray(ic.drift) ? ic.drift : []);
      const passed = ic.ok !== false && issues.length === 0;
      const bits = [
        `<span class="pill ${passed ? "pill-ok" : "pill-err"}">${passed ? "设备身份一致性：通过" : `设备身份一致性：异常 ${issues.length} 项`}</span>`,
      ];
      if (ic.steps_checked !== undefined && ic.steps_checked !== null) {
        bits.push(`<span class="pill pill-muted">steps_checked: ${esc(ic.steps_checked)}</span>`);
      }
      const checkedFields = ic.fields_checked && typeof ic.fields_checked === "object" ? Object.keys(ic.fields_checked) : [];
      if (checkedFields.length) bits.push(`<span class="pill pill-muted">已校验字段: ${esc(checkedFields.join(", "))}</span>`);
      let detail = "";
      if (issues.length) {
        const items = issues.slice(0, 12).map((it) => {
          const step = it && it.step ? it.step : "?";
          const field = it && it.field ? it.field : "?";
          const kind = it && it.kind ? it.kind : "drift";
          const exp = it && it.expected !== undefined && it.expected !== null ? String(it.expected) : "(空)";
          const act = it && it.actual !== undefined && it.actual !== null ? String(it.actual) : "(空)";
          return `<li>步骤 <code>${esc(step)}</code> · 字段 <code>${esc(field)}</code>（${esc(kind)}）：期望 <code>${esc(exp)}</code>，实际 <code>${esc(act)}</code></li>`;
        }).join("");
        detail = `<div class="risk-line"><span class="risk-k">漂移/缺失项</span><span class="risk-v"><ul class="risk-hints">${items}</ul></span></div>`;
      }
      blocks.push(`<div class="risk-card ${passed ? "risk-card-ok" : "risk-card-warn"}"><div class="pill-row" style="margin-bottom:4px;">${bits.join("")}</div>${detail}</div>`);
    }
    const sf = data.session_fields_check && typeof data.session_fields_check === "object" ? data.session_fields_check : null;
    if (sf) {
      const missing = Array.isArray(sf.missing) ? sf.missing : [];
      const ok = sf.ok !== false && missing.length === 0;
      const bits = [
        `<span class="pill ${ok ? "pill-ok" : "pill-warn"}">${ok ? "会话必备字段完整" : `缺失会话字段 ${missing.length} 项`}</span>`,
      ];
      if (Array.isArray(sf.present) && sf.present.length) bits.push(`<span class="pill pill-muted">已含: ${esc(sf.present.join(", "))}</span>`);
      const missTxt = missing.length
        ? `<div class="risk-line"><span class="risk-k">缺失字段</span><span class="risk-v">${missing.map((m) => `<code>${esc(m)}</code>`).join(" ")}</span></div>`
        : "";
      const warnTxt = Array.isArray(sf.warnings) && sf.warnings.length
        ? `<div class="risk-line"><span class="risk-k">字段告警</span><span class="risk-v">${sf.warnings.map((w) => `<code>${esc(w)}</code>`).join(" ")}</span></div>`
        : "";
      blocks.push(`<div class="risk-card ${ok ? "risk-card-ok" : "risk-card-warn"}"><div class="pill-row" style="margin-bottom:4px;">${bits.join("")}</div>${missTxt}${warnTxt}</div>`);
    }
    if (!blocks.length) {
      box.classList.add("hidden");
      box.innerHTML = "";
      return;
    }
    box.innerHTML = blocks.join("");
    box.classList.remove("hidden");
  }

  function setBusy(btn, busy, labelBusy = "处理中…") {
    if (!btn) return;
    if (busy) {
      btn._orig = btn.textContent;
      btn.disabled = true;
      btn.textContent = labelBusy;
    } else {
      btn.disabled = false;
      if (btn._orig) btn.textContent = btn._orig;
    }
  }

  function switchMainTab(tabName) {
    document.querySelectorAll(".tab-btn").forEach((b) => {
      b.classList.toggle("active", b.dataset.tab === tabName);
    });
    document.querySelectorAll(".tab-panel").forEach((p) => {
      p.classList.toggle("active", p.id === "tab-" + tabName);
    });
    closeActiveGlassMenu();
    if (tabName === "logs") loadLogs();
    if (tabName === "proxies") loadProxies();
  }

  // ==========================================================================
  // Custom Liquid Glass Select Engine (progressive enhancement over <select>)
  // ==========================================================================
  const CHEVRON_SVG =
    '<svg class="gs-caret" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M4 6l4 4 4-4"/></svg>';
  const CHECK_SVG =
    '<svg class="gs-check" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"><path d="M3.2 8.4l3.1 3.1 6.5-6.6"/></svg>';

  const glassRegistry = new WeakMap();
  let activeGlass = null;

  function closeActiveGlassMenu() {
    if (!activeGlass) return;
    const { wrap, trigger, menu } = activeGlass;
    wrap.classList.remove("open");
    trigger.setAttribute("aria-expanded", "false");
    if (menu && menu.parentNode) menu.parentNode.removeChild(menu);
    activeGlass = null;
  }

  function renderOptionLabelHtml(text, isMethod, value) {
    if (isMethod && value) {
      return `<span class="method-dot ${esc(value)}"></span><span>${esc(text)}</span>`;
    }
    return `<span>${esc(text)}</span>`;
  }

  function syncGlassSelect(sel) {
    const rec = glassRegistry.get(sel);
    if (!rec) return;
    const { wrap, trigger, labelEl, isMethod } = rec;
    const opts = Array.from(sel.options);
    const chosen = opts.find((o) => o.value === sel.value) || opts[0];
    const txt = chosen ? chosen.textContent : "";
    const val = chosen ? chosen.value : "";
    labelEl.innerHTML = renderOptionLabelHtml(txt, isMethod, val);
    trigger.title = sel.title || txt;
    trigger.disabled = Boolean(sel.disabled);
    wrap.classList.toggle("disabled", Boolean(sel.disabled));
  }

  function openGlassMenu(sel) {
    const rec = glassRegistry.get(sel);
    if (!rec || sel.disabled) return;
    if (activeGlass && activeGlass.sel === sel) {
      closeActiveGlassMenu();
      return;
    }
    closeActiveGlassMenu();

    const { wrap, trigger, isMethod, isMono } = rec;
    const menu = document.createElement("div");
    menu.className = "gs-menu" + (isMono ? " gs-mono" : "");
    menu.setAttribute("role", "listbox");

    const opts = Array.from(sel.options);
    let focusIdx = Math.max(0, opts.findIndex((o) => o.value === sel.value));

    let optCounter = 0;
    function appendOptionBtn(o) {
      const idx = optCounter++;
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "gs-option" + (o.value === sel.value ? " selected" : "");
      btn.disabled = o.disabled;
      btn.setAttribute("role", "option");
      btn.setAttribute("aria-selected", o.value === sel.value ? "true" : "false");
      btn.innerHTML =
        `<span class="gs-opt-text" style="display:flex;align-items:center;gap:8px;">${renderOptionLabelHtml(o.textContent, isMethod, o.value)}</span>` +
        CHECK_SVG;
      btn.addEventListener("click", (e) => {
        e.preventDefault();
        e.stopPropagation();
        if (o.disabled) return;
        const changed = sel.value !== o.value;
        sel.value = o.value;
        syncGlassSelect(sel);
        closeActiveGlassMenu();
        trigger.focus();
        if (changed) {
          sel.dispatchEvent(new Event("change", { bubbles: true }));
        }
      });
      btn.addEventListener("mouseenter", () => {
        focusIdx = idx;
        updateFocusedOption();
      });
      menu.appendChild(btn);
    }

    Array.from(sel.children).forEach((child) => {
      if (child.tagName === "OPTGROUP") {
        const grp = document.createElement("div");
        grp.className = "gs-group-label";
        grp.textContent = child.label || "";
        menu.appendChild(grp);
        Array.from(child.children).forEach((o) => {
          if (o.tagName === "OPTION") appendOptionBtn(o);
        });
      } else if (child.tagName === "OPTION") {
        appendOptionBtn(child);
      }
    });

    function updateFocusedOption() {
      const items = menu.querySelectorAll(".gs-option");
      items.forEach((el, i) => el.classList.toggle("focused", i === focusIdx));
      if (items[focusIdx]) items[focusIdx].scrollIntoView({ block: "nearest" });
    }

    document.body.appendChild(menu);

    // Smart viewport positioning
    const rect = trigger.getBoundingClientRect();
    const minW = isMethod ? 116 : Math.max(rect.width, 220);
    const maxW = Math.min(window.innerWidth - 24, Math.max(minW, 440));
    menu.style.minWidth = `${Math.round(rect.width)}px`;
    menu.style.maxWidth = `${Math.round(maxW)}px`;

    const menuRect = menu.getBoundingClientRect();
    const spaceBelow = window.innerHeight - rect.bottom - 12;
    const spaceAbove = rect.top - 12;
    const openUp = spaceBelow < Math.min(menuRect.height, 240) && spaceAbove > spaceBelow;

    let left = rect.left;
    if (left + menuRect.width > window.innerWidth - 12) {
      left = Math.max(12, window.innerWidth - menuRect.width - 12);
    }
    menu.style.left = `${Math.round(left)}px`;

    if (openUp) {
      menu.classList.add("upward");
      menu.style.top = `${Math.max(12, Math.round(rect.top - menuRect.height - 6))}px`;
    } else {
      menu.style.top = `${Math.round(rect.bottom + 6)}px`;
    }

    wrap.classList.add("open");
    trigger.setAttribute("aria-expanded", "true");
    activeGlass = { sel, wrap, trigger, menu, getFocus: () => focusIdx, setFocus: (n) => { focusIdx = n; updateFocusedOption(); } };

    requestAnimationFrame(() => {
      menu.classList.add("visible");
      updateFocusedOption();
    });
  }

  function enhanceSelect(sel) {
    if (!sel || glassRegistry.has(sel)) return;
    const isMethod = sel.dataset.glassMethod === "true" || sel.classList.contains("method-select");
    const isMono = sel.classList.contains("mono");

    const wrap = document.createElement("div");
    wrap.className = "gs-wrap" + (isMethod ? " gs-method" : "") + (isMono ? " gs-mono" : "");

    const trigger = document.createElement("button");
    trigger.type = "button";
    trigger.className = "gs-trigger";
    trigger.setAttribute("aria-haspopup", "listbox");
    trigger.setAttribute("aria-expanded", "false");
    trigger.innerHTML = `<span class="gs-label"></span>${CHEVRON_SVG}`;

    const labelEl = trigger.querySelector(".gs-label");
    sel.parentNode.insertBefore(wrap, sel);
    sel.classList.add("gs-native");
    sel.tabIndex = -1;
    wrap.appendChild(sel);
    wrap.appendChild(trigger);

    glassRegistry.set(sel, { wrap, trigger, labelEl, isMethod, isMono });

    // Intercept programmatic sel.value = ... so UI stays 100% synced automatically
    const protoDesc = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, "value");
    if (protoDesc && protoDesc.get && protoDesc.set) {
      Object.defineProperty(sel, "value", {
        configurable: true,
        get() { return protoDesc.get.call(this); },
        set(v) {
          protoDesc.set.call(this, v);
          syncGlassSelect(this);
        },
      });
    }
    const disDesc = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, "disabled");
    if (disDesc && disDesc.get && disDesc.set) {
      Object.defineProperty(sel, "disabled", {
        configurable: true,
        get() { return disDesc.get.call(this); },
        set(v) {
          disDesc.set.call(this, v);
          syncGlassSelect(this);
        },
      });
    }

    // Observe dynamic option changes (innerHTML / appendChild / attribute updates)
    const mo = new MutationObserver(() => syncGlassSelect(sel));
    mo.observe(sel, { childList: true, subtree: true, attributes: true, attributeFilter: ["disabled", "title"] });

    sel.addEventListener("change", () => syncGlassSelect(sel));

    trigger.addEventListener("click", (e) => {
      e.preventDefault();
      e.stopPropagation();
      openGlassMenu(sel);
    });

    trigger.addEventListener("keydown", (e) => {
      if (e.key === "ArrowDown" || e.key === "ArrowUp" || e.key === " " || e.key === "Enter") {
        e.preventDefault();
        if (!activeGlass || activeGlass.sel !== sel) {
          openGlassMenu(sel);
        } else if (e.key === "ArrowDown") {
          const n = Math.min(sel.options.length - 1, activeGlass.getFocus() + 1);
          activeGlass.setFocus(n);
        } else if (e.key === "ArrowUp") {
          const n = Math.max(0, activeGlass.getFocus() - 1);
          activeGlass.setFocus(n);
        } else if (e.key === "Enter" || e.key === " ") {
          const items = activeGlass.menu.querySelectorAll(".gs-option");
          if (items[activeGlass.getFocus()]) items[activeGlass.getFocus()].click();
        }
      }
    });

    syncGlassSelect(sel);
  }

  function initGlassSelects() {
    document.querySelectorAll("select.select").forEach(enhanceSelect);
  }

  document.addEventListener("click", (e) => {
    if (!activeGlass) return;
    if (activeGlass.wrap.contains(e.target) || activeGlass.menu.contains(e.target)) return;
    closeActiveGlassMenu();
  });
  window.addEventListener("resize", closeActiveGlassMenu);
  window.addEventListener("scroll", (e) => {
    if (activeGlass && activeGlass.menu && e.target !== activeGlass.menu) {
      closeActiveGlassMenu();
    }
  }, true);

  // ---------------- Theme Toggle ----------------
  function applyTheme(theme) {
    const t = theme === "light" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", t);
    document.documentElement.style.colorScheme = t;
    const btn = $("btnThemeToggle");
    if (btn) {
      btn.textContent = t === "light" ? "☾" : "☀";
      btn.title = t === "light" ? "切换暗色琉璃主题" : "切换浅色霜璃主题";
    }
    try { localStorage.setItem("xhs_console_theme_v2", t); } catch {}
  }
  applyTheme((() => { try { return localStorage.getItem("xhs_console_theme_v2") || "light"; } catch { return "light"; } })());
  if ($("btnThemeToggle")) {
    $("btnThemeToggle").addEventListener("click", () => {
      const cur = document.documentElement.getAttribute("data-theme") || "light";
      applyTheme(cur === "light" ? "dark" : "light");
    });
  }
  if ($("btnQuickGoPlayground")) {
    $("btnQuickGoPlayground").addEventListener("click", () => switchMainTab("playground"));
  }

  document.querySelectorAll(".modal").forEach((m) => {
    m.addEventListener("click", (e) => {
      if (e.target === m) {
        closeActiveGlassMenu();
        m.classList.add("hidden");
      }
    });
  });
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      if (activeGlass) {
        const trig = activeGlass.trigger;
        closeActiveGlassMenu();
        trig.focus();
        return;
      }
      document.querySelectorAll(".modal").forEach((m) => m.classList.add("hidden"));
    }
  });

  // ---------------- Tabs & Navigation ----------------
  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => switchMainTab(btn.dataset.tab));
  });

  if ($("btnJumpSessions")) {
    $("btnJumpSessions").addEventListener("click", () => switchMainTab("sessions"));
  }
  if ($("btnJumpProxies")) {
    $("btnJumpProxies").addEventListener("click", () => switchMainTab("proxies"));
  }
  if ($("btnNewVirtualFromVault")) {
    $("btnNewVirtualFromVault").addEventListener("click", () => {
      switchMainTab("login");
      window.scrollTo({ top: 0, behavior: "smooth" });
      if ($("virtualSeed")) $("virtualSeed").focus();
    });
  }

  document.querySelectorAll(".seg-btn[data-side-tab]").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".seg-btn[data-side-tab]").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll(".side-panel").forEach((p) => p.classList.add("hidden"));
      btn.classList.add("active");
      $("side-tab-" + btn.dataset.sideTab).classList.remove("hidden");
      if (btn.dataset.sideTab === "cache") loadCacheList();
    });
  });

  document.querySelectorAll(".mini-tab[data-req-tab]").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".mini-tab[data-req-tab]").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll('[id^="req-tab-"]').forEach((p) => p.classList.remove("active"));
      btn.classList.add("active");
      $("req-tab-" + btn.dataset.reqTab).classList.add("active");
    });
  });

  function switchRespTab(tabName) {
    document.querySelectorAll(".mini-tab[data-resp-tab]").forEach((b) => {
      b.classList.toggle("active", b.dataset.respTab === tabName);
    });
    document.querySelectorAll('[id^="resp-tab-"]').forEach((p) => {
      p.classList.toggle("active", p.id === "resp-tab-" + tabName);
    });
  }

  document.querySelectorAll(".mini-tab[data-resp-tab]").forEach((btn) => {
    btn.addEventListener("click", () => switchRespTab(btn.dataset.respTab));
  });

  // Copy buttons
  if ($("btnCopyLoginJson")) {
    $("btnCopyLoginJson").addEventListener("click", () => copyText($("loginRawJson").textContent, "已复制响应 JSON"));
  }
  if ($("btnCopySessionJson")) {
    $("btnCopySessionJson").addEventListener("click", () => copyText($("sessionInspectorJson").textContent, "已复制会话 JSON"));
  }
  if ($("btnCloseSessionInspector")) {
    $("btnCloseSessionInspector").addEventListener("click", () => $("sessionInspectorCard").classList.add("hidden"));
  }
  if ($("btnCopyApiResp")) {
    $("btnCopyApiResp").addEventListener("click", () => {
      const activePanel = document.querySelector('#tab-playground [id^="resp-tab-"].active');
      if (!activePanel) return copyText("", "已复制当前面板内容");
      if (activePanel.id === "resp-tab-visual" || activePanel.id === "resp-tab-json") {
        copyText($("apiRespJson") ? $("apiRespJson").textContent : "", "已复制格式化 JSON");
        return;
      }
      const pre = activePanel.querySelector("pre");
      copyText(pre ? pre.textContent : "", "已复制当前面板内容");
    });
  }

  // ---------------- Overview ----------------
  async function loadOverview() {
    const data = await api("/api/overview");
    if (!data.ok) {
      toast(data.error || "加载状态失败", "err");
      return;
    }
    state.overview = data;

    const purePill = $("pureStatusPill");
    if (purePill) {
      purePill.textContent = "本地纯协议";
      purePill.title = data.curl_cffi_ready
        ? "PureTinySigner (ECDH + s1 mode0 + K64) + curl_cffi TLS 指纹就绪"
        : "PureTinySigner (ECDH + s1 mode0 + K64) 零设备可用";
      purePill.className = "pill pill-ok";
    }
    renderFingerprintBadge(data.fingerprint_mode || "");
    const impSel = $("apiImpersonate");
    if (impSel) {
      impSel.disabled = !data.curl_cffi_ready;
      impSel.title = data.curl_cffi_ready ? "可选 curl_cffi TLS/HTTP2 指纹" : "dynamic/tools/curl_cffi_pkg 未安装";
      syncGlassSelect(impSel);
    }

    const modelSel = $("virtualModelPreset");
    if (modelSel && Array.isArray(data.model_presets) && data.model_presets.length) {
      const prevModel = modelSel.value || "random";
      modelSel.innerHTML = '<option value="random">随机主流机型（按国内/海外自动匹配）</option>';
      const globalModels = data.model_presets.filter((mp) => mp.region !== "cn");
      const cnModels = data.model_presets.filter((mp) => mp.region === "cn");
      const appendGroup = (label, list) => {
        if (!list.length) return;
        const grp = document.createElement("optgroup");
        grp.label = `${label}（${list.length} 款）`;
        list.forEach((mp) => {
          const opt = document.createElement("option");
          opt.value = mp.id;
          const relLabel = Number(mp.sdk) === 32 ? "12L" : mp.release;
          opt.textContent = `${mp.label} · Android ${relLabel}`;
          grp.appendChild(opt);
        });
        modelSel.appendChild(grp);
      };
      appendGroup("海外 / 全球主流机型", globalModels);
      appendGroup("国内主流机型", cnModels);
      if (Array.from(modelSel.options).some((o) => o.value === prevModel)) {
        modelSel.value = prevModel;
      } else {
        modelSel.value = "random";
      }
      syncGlassSelect(modelSel);
    }

    const osSel = $("virtualAndroidVersion");
    if (osSel && Array.isArray(data.android_versions) && data.android_versions.length) {
      const prevOs = osSel.value || "";
      osSel.innerHTML = '<option value="">跟随机型默认（推荐）</option>';
      data.android_versions.forEach((v) => {
        const opt = document.createElement("option");
        opt.value = v.id;
        opt.textContent = v.label || `Android ${v.release} (API ${v.sdk})`;
        osSel.appendChild(opt);
      });
      if (Array.from(osSel.options).some((o) => o.value === prevOs)) {
        osSel.value = prevOs;
      } else {
        osSel.value = "";
      }
      syncGlassSelect(osSel);
    }
    renderVirtualDevicePreview();

    renderSessions(data.sessions || []);
    if (Array.isArray(data.proxies)) {
      state.proxies = data.proxies;
      renderProxies(state.proxies);
    }
  }

  function renderVirtualDevicePreview() {
    const bar = $("virtualDevicePreview");
    if (!bar) return;
    const modelId = $("virtualModelPreset") ? $("virtualModelPreset").value : "random";
    const osId = $("virtualAndroidVersion") ? $("virtualAndroidVersion").value : "";
    const presets = Array.isArray(state.overview?.model_presets) ? state.overview.model_presets : [];
    const osList = Array.isArray(state.overview?.android_versions) ? state.overview.android_versions : [];
    const osObj = osId ? osList.find((v) => String(v.id) === String(osId)) : null;

    if (!modelId || modelId === "random") {
      const cnCnt = presets.filter((p) => p.region === "cn").length;
      const glCnt = presets.filter((p) => p.region !== "cn").length;
      const totalCnt = presets.length || 32;
      const tags = [
        `<span class="dp-tag dp-tag-accent">随机池 ${totalCnt} 款</span>`,
        `<span class="dp-tag">国内 ${cnCnt || 17} 款 / 海外 ${glCnt || 15} 款</span>`,
        osObj
          ? `<span class="dp-tag dp-tag-accent">锁定 ${esc(osObj.label)}</span>`
          : '<span class="dp-tag">系统：Android 11–15 自动匹配</span>',
      ];
      bar.innerHTML = tags.join("");
      return;
    }

    const mp = presets.find((p) => p.id === modelId);
    if (!mp) {
      bar.innerHTML = "";
      return;
    }
    const osTag = osObj
      ? `${osObj.label}（已覆盖）`
      : (mp.os_label || `Android ${mp.release} (API ${mp.sdk})`);
    const tags = [
      `<span class="dp-tag dp-tag-accent">${esc(osTag)}</span>`,
      mp.soc_model ? `<span class="dp-tag" title="${esc(mp.cpu_name || "")}">SoC ${esc(mp.soc_model)}</span>` : "",
      mp.renderer ? `<span class="dp-tag">${esc(mp.renderer)}</span>` : "",
      mp.resolution ? `<span class="dp-tag">${esc(mp.resolution)}${mp.refresh_rate ? ` · ${mp.refresh_rate}Hz` : ""}</span>` : "",
      (mp.ram_gb && mp.storage_gb) ? `<span class="dp-tag">${mp.ram_gb}GB / ${mp.storage_gb}GB</span>` : "",
      `<span class="dp-tag">${mp.region === "cn" ? "国内机型" : "海外/全球机型"}</span>`,
    ].filter(Boolean);
    bar.innerHTML = tags.join("");
  }

  if ($("virtualModelPreset")) {
    $("virtualModelPreset").addEventListener("change", renderVirtualDevicePreview);
  }
  if ($("virtualAndroidVersion")) {
    $("virtualAndroidVersion").addEventListener("change", renderVirtualDevicePreview);
  }

  $("btnGlobalRefresh").addEventListener("click", async () => {
    await loadOverview();
    await loadLogs();
    toast("已刷新");
  });

  // ---------------- Pure-PC Virtual Device Activate ----------------
  $("btnVirtualActivate").addEventListener("click", async () => {
    const btn = $("btnVirtualActivate");
    const stepsEl = $("virtualActivateSteps");
    const envPreview = resolveClientEnvPreview();
    const modelSel = $("virtualModelPreset");
    const modelPreset = modelSel ? modelSel.value : "random";
    const androidVersion = $("virtualAndroidVersion") ? $("virtualAndroidVersion").value.trim() : "";
    const modelText = modelSel && modelSel.selectedOptions[0]
      ? modelSel.selectedOptions[0].textContent.split(" · ")[0]
      : "随机机型";
    const osTagTxt = androidVersion ? ` · Android ${androidVersion}` : "";
    setBusy(btn, true, envPreview.isOverseas ? "海外 GP 激活中…" : "激活握手中…");
    stepsEl.classList.remove("hidden");
    stepsEl.innerHTML = `<span class="pill pill-info">正在以「${envPreview.isOverseas ? `海外 GP · ${envPreview.holderCtry}` : "国内 CN"} · ${esc(modelText)}${esc(osTagTxt)}」执行 xy-ter-str 握手 → register → cfg → dvf → activate…</span>`;
    try {
      const quickPx = getSelectedQuickProxy();
      const actBody = {
        seed: $("virtualSeed").value.trim(),
        model_preset: modelPreset,
        save_session: $("virtualSessionName").value.trim(),
        proxy: quickPx.proxy,
        proxy_id: quickPx.proxy_id,
        env_mode: $("loginEnvMode") ? $("loginEnvMode").value : "auto",
        zone: $("loginZone") ? $("loginZone").value.trim() : "",
        upload_profile: $("virtualUploadProfile") ? $("virtualUploadProfile").checked : true,
      };
      if (androidVersion) {
        actBody.android_version = androidVersion;
      }
      if ($("virtualGpPreset") && $("virtualGpPreset").checked) {
        actBody.gp_preset = true;
      }
      const virtualFp = fpModeOf("virtualFingerprintMode");
      if (virtualFp) actBody.fingerprint_mode = virtualFp;
      const r = await api("/api/virtual/activate", { method: "POST", body: actBody });
      const stepItems = Array.isArray(r.steps_list) && r.steps_list.length
        ? r.steps_list
        : Object.entries(r.steps || {}).map(([label, http]) => ({ label, http }));
      if (stepItems.length) {
        const osDisp = r.android_release ? `Android ${r.android_sdk === 32 ? "12L" : r.android_release}` : "";
        const modelBadge = r.device_label
          ? `<span class="pill pill-ok" title="${esc(r.user_agent || "")}">机型: ${esc(r.device_label)}${osDisp ? ` · ${esc(osDisp)}` : ""}</span><span class="step-arrow">|</span>`
          : "";
        stepsEl.innerHTML = modelBadge + stepItems
          .map(({ label, http }, idx) => {
            const cls = http === 200 ? "pill-ok" : http === 406 && label === "territory_probe" ? "pill-info" : "pill-err";
            const sep = idx > 0 ? '<span class="step-arrow">→</span>' : "";
            return `${sep}<span class="pill ${cls}">${esc(label)}: ${esc(http)}</span>`;
          })
          .join("");
      } else {
        stepsEl.innerHTML = `<span class="pill pill-err">${esc(r.error || "激活失败")}</span>`;
      }
      renderLoginResponse(r);
      if (r.ok && r.saved_session) {
        const epTag = r.env_profile?.is_overseas ? `海外 GP (${r.env_profile.holder_ctry})` : "国内 CN";
        const devTag = r.device_label || r.device_model || "Pixel 5";
        const osShort = r.android_release ? ` · Android ${r.android_sdk === 32 ? "12L" : r.android_release}` : "";
        toast(`虚拟设备激活成功：${r.saved_session} [${epTag} · ${devTag}${osShort}]（已自动设为登录前置会话）`);
        await loadOverview();
        if ($("loginBaseSession")) {
          $("loginBaseSession").value = r.saved_session;
          updateLoginBaseSessionHint();
        }
      } else {
        toast(r.error || "虚拟设备激活失败", "err");
      }
      await loadLogs();
    } finally {
      setBusy(btn, false);
    }
  });

  function diagnoseBusinessHint(data) {
    if (!data) return "";
    if (data.decoy_406) {
      return "网关返回 406 假成功诱饵（未触达业务接口）：请确保前置 Bootstrap 会话包含有效的游客/账号 SID 与 K64（点击上方「一键创建并激活」即可）。";
    }
    if (data.status === 461) {
      return "触发网关 HTTP 461 人机/滑块风控验证，建议更换住宅代理出口 IP 或稍后重试。";
    }
    const j = data.json && typeof data.json === "object" ? data.json : null;
    const code = j ? j.code : data.code;
    if (code === -13005) return "服务端明确返回账号或密码错误，请核对区号、手机号和密码。";
    if (code === -13013) return "该账号尚未设置登录密码，请先在官方 App 内设置密码后再使用密码登录。";
    if (code === -9143) return "设备绑定校验拒绝（-9143）：静默续期需同账号上下文与当前最新 device_password，请重新使用密码登录。";
    if (code === -100) return "会话已过期（SID 有效期约 5 小时），可在会话库点击「续期」按钮静默刷新或重新密码登录。";
    return "";
  }

  function renderLoginResponse(data) {
    const badges = $("loginStatusBadges");
    const box = $("loginSessionResult");
    const raw = $("loginRawJson");
    raw.textContent = JSON.stringify(data, null, 2);

    const pills = [];
    const jObj = data.json && typeof data.json === "object" ? data.json : null;
    const bizFail = Boolean(jObj && (jObj.success === false || (jObj.code !== undefined && jObj.code !== 0)));
    if (data.status !== undefined) {
      if (data.decoy_406) pills.push(`<span class="pill pill-err">HTTP ${data.status}</span>`);
      else if (data.status === 200 && bizFail) pills.push(`<span class="pill pill-warn">HTTP 200 · 业务失败 (${esc(jObj.code ?? "err")})</span>`);
      else if (data.status === 200) pills.push('<span class="pill pill-ok">HTTP 200 · 成功</span>');
      else pills.push(`<span class="pill pill-err">HTTP ${data.status}</span>`);
    } else if (data.ok !== undefined) {
      pills.push(`<span class="pill ${data.ok ? "pill-ok" : "pill-err"}">${data.ok ? "OK" : "FAIL"}</span>`);
    }
    if (data.gp_preset) pills.push('<span class="pill pill-info">GP 9570903 预设</span>');
    if (data.decoy_406) pills.push('<span class="pill pill-err">406 网关风控</span>');
    const ep = data.env_profile || null;
    if (ep) {
      pills.push(
        ep.is_overseas
          ? `<span class="pill pill-info" title="${esc(ep.reason || "")}">海外 GP (${esc(ep.holder_ctry || "US")})</span>`
          : `<span class="pill pill-muted" title="${esc(ep.reason || "")}">国内 CN</span>`
      );
    }
    if (data.bootstrap_session) {
      pills.push(`<span class="pill pill-info">${data.bootstrap_auto_picked ? "auto:" : "base:"}${esc(data.bootstrap_session)}</span>`);
    }
    if (data.oracle?.engine) pills.push('<span class="pill pill-ok">PureTinySigner</span>');
    if (data.oracle?.shield_source) pills.push(`<span class="pill pill-muted">${esc(data.oracle.shield_source)}</span>`);
    if (data.oracle && data.oracle.guest_mode) pills.push('<span class="pill pill-warn">纯游客头(无SID)</span>');
    if (data.proxy && data.proxy.active) {
      pills.push(`<span class="pill pill-info" title="${esc(data.proxy.source || "")}">代理: ${esc(data.proxy.masked)}</span>`);
    } else if (data.proxy) {
      pills.push('<span class="pill pill-muted">直连</span>');
    }
    if (data.total_ms !== undefined) pills.push(`<span class="pill pill-muted">${data.total_ms} ms</span>`);
    if (data.saved_session) pills.push(`<span class="pill pill-info">已保存: ${esc(data.saved_session)}</span>`);
    const fpEcho = data.fingerprint_mode || (data.oracle && data.oracle.fingerprint_mode) || "";
    if (fpEcho) {
      pills.push(`<span class="pill ${fpEcho === "diverse" ? "pill-info" : "pill-ok"}">指纹: ${esc(fpModeLabel(fpEcho))}</span>`);
    }
    badges.innerHTML = pills.join("");

    const rows = [];
    if (data.device_label || data.device_model) {
      const osDisp = data.android_release
        ? `Android ${Number(data.android_sdk) === 32 ? "12L" : data.android_release} (API ${data.android_sdk || "?"})`
        : "";
      const hwBits = [
        data.device_label || data.device_model,
        osDisp,
        data.soc_model ? `SoC ${data.soc_model}` : "",
        data.gpu_renderer || "",
        data.resolution ? `${data.resolution}${data.refresh_rate ? ` ${data.refresh_rate}Hz` : ""}` : "",
        (data.ram_gb && data.storage_gb) ? `${data.ram_gb}GB/${data.storage_gb}GB` : "",
      ].filter(Boolean);
      rows.push(["设备画像", hwBits.join(" · ")]);
    }
    if (data.seed) rows.push(["虚拟设备 Seed", data.seed]);
    if (data.device_id) rows.push(["device_id", data.device_id]);
    if (data.gid) rows.push(["gid", data.gid]);
    if (data.territory_acquired !== undefined) {
      rows.push(["xy-ter-str 握手", data.territory_acquired ? "已获取并绑定 K64" : "无需握手"]);
    }
    if (data.bootstrap_session) {
      rows.push(["Bootstrap 会话", `${data.bootstrap_session}${data.bootstrap_auto_picked ? "（自动挑选）" : ""}`]);
    }
    if (ep) {
      rows.push([
        "环境参数",
        `${ep.is_overseas ? "海外 GooglePlay" : "国内 CN"} (${ep.reason || ep.env_mode}) · channel=${ep.channel}, overseas=${ep.overseas_channel}, tz=${ep.tz}, lang=${ep.lang}, ctry=${ep.data_ctry}/${ep.holder_ctry}`,
      ]);
    }
    if (jObj) {
      rows.push(["success / code", `${jObj.success} / ${jObj.code}`]);
      if (jObj.msg) rows.push(["msg", jObj.msg]);
    }
    if (data.gp_preset || data.effective_build_code) {
      const gpBits = [
        data.gp_preset ? "gp_preset=true" : "",
        data.effective_build_code ? `build=${data.effective_build_code}` : "",
        data.effective_cpu_abi ? `abi=${data.effective_cpu_abi}` : "",
        data.effective_cluster ? `cluster=${data.effective_cluster}` : "",
      ].filter(Boolean);
      if (gpBits.length) rows.push(["GP 协议配置", gpBits.join(" · ")]);
    }
    if (data.cookie_summary && typeof data.cookie_summary === "object") {
      const csTxt = summarizeCookieSummary(data.cookie_summary);
      if (csTxt) rows.push(["cookie_summary（脱敏）", csTxt]);
    }
    const respSigRows = riskSignalRows(data.response_signals);
    if (respSigRows.length) {
      rows.push(["response_signals", respSigRows.map(([k, v]) => `${k}=${v}`).join(" · ")]);
    }
    if (data.session) {
      if (data.session.nickname || data.session.user_id) {
        rows.push(["账号", `${data.session.nickname || "-"} (${data.session.user_id || "-"})`]);
      }
      if (data.session.cluster) {
        rows.push(["集群 / 地区", `${data.session.cluster} (data=${data.session.data_ctry || "?"}, holder=${data.session.holder_ctry || "?"})`]);
      }
      rows.push(["SID", data.session.sid || "(未返回)"]);
      if (data.session.id_token !== undefined) {
        rows.push(["id_token", data.session.id_token ? data.session.id_token.slice(0, 48) + "…" : "(游客无)"]);
      }
      if (data.session.ssk_b64 !== undefined || data.session.ssk_error) {
        rows.push(["SSK (32B b64)", data.session.ssk_b64 || data.session.ssk_error || "(未返回)"]);
      }
      if (data.session.device_password) {
        rows.push(["device_password", "已保存（支持一键静默续期 relogin）"]);
      }
    }
    if (data.new_sid_preview) {
      rows.push(["轮换 SID", `${data.old_sid_preview || "?"} → ${data.new_sid_preview}`]);
    }
    if (data.error) rows.push(["错误", data.error]);

    const hintMsg = diagnoseBusinessHint(data);
    const warnings = Array.isArray(data.bootstrap_warnings) ? data.bootstrap_warnings.filter(Boolean) : [];
    let html = rows.length
      ? rows.map(([k, v]) => `<div class="kv-item"><span class="kv-k">${esc(k)}</span><span class="kv-v">${esc(v)}</span></div>`).join("")
      : '<div class="empty-tip">详见下方原始响应 JSON。</div>';
    if (warnings.length) html += warnings.map((w) => `<div class="diag-tip">⚠️ ${esc(w)}</div>`).join("");
    if (hintMsg) html += `<div class="diag-tip">${esc(hintMsg)}</div>`;
    box.innerHTML = html;
    renderFlowDiagnostics(data);
  }

  const ZONE_ENV_MAP = {
    "1": ["US", "America/New_York"],
    "44": ["GB", "Europe/London"],
    "61": ["AU", "Australia/Sydney"],
    "64": ["NZ", "Pacific/Auckland"],
    "65": ["SG", "Asia/Singapore"],
    "60": ["MY", "Asia/Kuala_Lumpur"],
    "66": ["TH", "Asia/Bangkok"],
    "81": ["JP", "Asia/Tokyo"],
    "82": ["KR", "Asia/Seoul"],
    "852": ["HK", "Asia/Hong_Kong"],
    "853": ["MO", "Asia/Macau"],
    "886": ["TW", "Asia/Taipei"],
    "33": ["FR", "Europe/Paris"],
    "49": ["DE", "Europe/Berlin"],
    "971": ["AE", "Asia/Dubai"],
  };

  function inferProxyCountryClient(rawProxy) {
    const s = String(rawProxy || "").trim();
    if (!s) return "";
    const noScheme = s.replace(/^[a-z0-9+.-]+:\/\//i, "");
    const beforeAt = noScheme.includes("@") ? noScheme.split("@")[0].split(":")[0] : "";
    const hostPart = noScheme.includes("@") ? noScheme.split("@").slice(1).join("@").split(":")[0] : noScheme.split(":")[0];
    const re = /(?:^|[-_.:/=@])(US|CA|GB|UK|AU|NZ|SG|MY|JP|KR|HK|TW|MO|DE|FR|IT|ES|NL|AE|TH|VN|PH|ID|IN|RU|CN)(?=$|[-_.:/=@0-9])/i;
    for (const part of [beforeAt, hostPart]) {
      const m = part.match(re);
      if (m) return m[1].toUpperCase();
    }
    return "";
  }

  function getSelectedQuickProxy() {
    const presetSel = $("loginProxyPreset");
    const pid = presetSel ? String(presetSel.value || "").trim() : "";
    if (pid) {
      const savedObj = (state.proxies || []).find((x) => x.id === pid) || null;
      return { proxy_id: pid, proxy: "", savedObj };
    }
    return {
      proxy_id: "",
      proxy: ($("loginProxy") ? $("loginProxy").value : "").trim(),
      savedObj: null,
    };
  }

  function syncQuickProxyInputState() {
    const presetSel = $("loginProxyPreset");
    const inputEl = $("loginProxy");
    if (!presetSel || !inputEl) return;
    const pid = String(presetSel.value || "").trim();
    if (pid) {
      const p = (state.proxies || []).find((x) => x.id === pid);
      inputEl.disabled = true;
      inputEl.value = "";
      inputEl.placeholder = p ? `已选用代理池：${p.name} (${p.proxy_masked})` : `已选用代理池 (${pid})`;
    } else {
      inputEl.disabled = false;
      inputEl.placeholder = "国内可留空直连；海外建议提前填 socks5h://user:pass@host:port";
    }
  }

  if ($("loginProxyPreset")) {
    $("loginProxyPreset").addEventListener("change", () => {
      syncQuickProxyInputState();
      syncAppWebZoneGpPreset();
      updateLoginBaseSessionHint();
    });
  }

  function resolveClientEnvPreview() {
    const mode = ($("loginEnvMode") ? $("loginEnvMode").value : "auto") || "auto";
    const zoneRaw = ($("loginZone") ? $("loginZone").value : "").trim().replace(/^\+/, "").replace(/\D+/g, "");
    const qpx = getSelectedQuickProxy();
    const proxyRaw = qpx.proxy_id ? (qpx.savedObj?.proxy_masked || qpx.proxy_id) : qpx.proxy;
    const savedRegion = (qpx.savedObj?.region || "").trim().toUpperCase();
    const proxyCtry = (savedRegion && savedRegion !== "OTHER") ? savedRegion : inferProxyCountryClient(proxyRaw);
    let isOverseas = false;
    let reason = "默认国内";
    let holderCtry = "CN";
    let tz = "Asia/Shanghai";

    const pickGeo = () => {
      if (zoneRaw && zoneRaw !== "86" && ZONE_ENV_MAP[zoneRaw]) {
        [holderCtry, tz] = ZONE_ENV_MAP[zoneRaw];
      } else if (proxyCtry && proxyCtry !== "CN") {
        holderCtry = proxyCtry === "UK" ? "GB" : proxyCtry;
        tz = holderCtry === "JP" ? "Asia/Tokyo" : holderCtry === "GB" ? "Europe/London" : holderCtry === "SG" ? "Asia/Singapore" : "America/New_York";
      } else {
        holderCtry = "US";
        tz = "America/New_York";
      }
    };

    if (mode === "overseas") {
      isOverseas = true;
      reason = "手动强制海外";
      pickGeo();
    } else if (mode === "cn") {
      isOverseas = false;
      reason = "手动强制国内";
    } else if (zoneRaw && zoneRaw !== "86") {
      isOverseas = true;
      reason = `区号 +${zoneRaw}`;
      pickGeo();
    } else if (proxyCtry && proxyCtry !== "CN") {
      isOverseas = true;
      reason = `代理地区 ${proxyCtry}`;
      pickGeo();
    } else if (zoneRaw === "86") {
      isOverseas = false;
      reason = "区号 +86";
    }

    return { mode, isOverseas, reason, holderCtry, tz, zoneRaw, proxyRaw, proxyCtry };
  }

  function loginCommonPayload() {
    const baseSess = $("loginBaseSession") ? $("loginBaseSession").value : "";
    const qpx = getSelectedQuickProxy();
    const payload = {
      zone: $("loginZone").value.trim() || "86",
      phone: $("loginPhone").value.trim(),
      env_mode: $("loginEnvMode") ? $("loginEnvMode").value : "auto",
      sign_mode: "pure",
      base_session: baseSess,
      guest_mode: baseSess === "__guest__",
      save_session: $("loginSessionName").value.trim(),
      proxy: qpx.proxy,
      proxy_id: qpx.proxy_id,
    };
    const fpMode = fpModeOf("fingerprintModeSelect");
    if (fpMode) payload.fingerprint_mode = fpMode;
    return payload;
  }

  function syncAppWebZoneGpPreset() {
    const ep = resolveClientEnvPreview();
    const shouldGp = Boolean(ep.isOverseas);
    if ($("virtualGpPreset") && $("virtualGpPreset").checked !== shouldGp) {
      $("virtualGpPreset").checked = shouldGp;
    }
  }

  function updateLoginBaseSessionHint() {
    const sel = $("loginBaseSession");
    const hint = $("loginBaseSessionHint");
    const envHint = $("loginEnvHint");
    const vBadge = $("virtualEnvBadge");
    const ep = resolveClientEnvPreview();

    if (vBadge) {
      vBadge.className = `pill ${ep.isOverseas ? "pill-info" : "pill-muted"}`;
      vBadge.textContent = ep.isOverseas ? `环境: 海外 GP (${ep.holderCtry})` : "环境: 国内 CN";
    }
    if (envHint) {
      if (ep.isOverseas) {
        envHint.textContent = `自动环境：海外 GP（${ep.holderCtry} · ${ep.tz}）`;
      } else {
        envHint.textContent = "自动环境：国内 CN（Asia/Shanghai）";
      }
    }

    if (!sel || !hint) return;
    const sessions = state.overview?.sessions || [];
    const pickBestAuto = () => {
      let best = null;
      let bestScore = -1;
      for (const s of sessions) {
        if (!s.has_sid || s.last_check?.state === "expired") continue;
        const sOv = s.env_region === "overseas" || s.overseas_channel === "1" || s.cluster === "intl";
        let score = 0;
        if (s.has_main_hmac) score += 100;
        if (sOv === ep.isOverseas) score += 20;
        if (s.is_virtual && s.is_guest) score += 15;
        if (ep.proxyRaw && s.has_proxy) score += 10;
        else if (!ep.proxyRaw && !s.has_proxy) score += 5;
        if (score > bestScore) {
          bestScore = score;
          best = s;
        }
      }
      return best;
    };

    if (sel.value === "__guest__") {
      hint.textContent = "已启用纯游客头（无 SID）。注：登录网关通常要求有效 bootstrap SID，建议选「自动」或复用虚拟游客会话。";
      hint.classList.remove("hidden");
    } else if (sel.value) {
      const picked = sessions.find((s) => s.name === sel.value);
      const warns = [];
      if (picked && ep.isOverseas && picked.env_region !== "overseas" && picked.overseas_channel !== "1" && picked.cluster !== "intl") {
        warns.push("该会话是国内(CN)激活的");
      }
      if (picked && ep.proxyRaw && picked.is_virtual && !picked.has_proxy) {
        warns.push("该会话激活时未走代理(国内直连)");
      }
      hint.textContent = `将使用本地会话「${sel.value}」作为 Bootstrap。` + (warns.length ? ` ⚠️ 注意：${warns.join("，")}，登录海外号建议填好代理后重新点上方「一键创建并激活」。` : "");
      hint.classList.remove("hidden");
    } else {
      const best = pickBestAuto();
      if (best) {
        const warns = [];
        if (ep.isOverseas && best.env_region !== "overseas" && best.overseas_channel !== "1" && best.cluster !== "intl") {
          warns.push("该会话为 CN 环境激活");
        }
        if (ep.proxyRaw && best.is_virtual && !best.has_proxy) {
          warns.push("该会话激活时未走代理");
        }
        hint.textContent = `自动模式：后端将优先挑选「${best.name}」作为 Bootstrap。` + (warns.length ? ` ⚠️ 提示：${warns.join("且")}，建议先填好代理再点上方「新建虚拟设备并激活」。` : "");
      } else {
        hint.textContent = "自动模式：本地会话库为空，请先点击上方「新建虚拟设备并激活」生成游客会话。";
      }
      hint.classList.remove("hidden");
    }
  }
  for (const id of ["loginBaseSession", "loginEnvMode", "loginZone"]) {
    if ($(id)) $(id).addEventListener("change", () => { syncAppWebZoneGpPreset(); updateLoginBaseSessionHint(); });
  }
  for (const id of ["loginZone", "loginProxy"]) {
    if ($(id)) $(id).addEventListener("input", () => { syncAppWebZoneGpPreset(); updateLoginBaseSessionHint(); });
  }

  function formatProxyTestResult(r) {
    if (!r.ok) return `测试失败：${r.error || "连接异常"}`;
    const parts = [`出口 IP: ${r.exit_ip || "?"}`];
    if (r.location) parts.push(r.location);
    if (r.isp) parts.push(r.isp);
    if (r.latency_ms !== undefined) parts.push(`${r.latency_ms}ms`);
    if (r.auto_detected_socks) parts.push("已自动识别 SOCKS5");
    return `连通正常 (${r.proxy_masked || "直连"}) · ${parts.join(" · ")}`;
  }

  function applyAutoDetectedScheme(inputEl, r) {
    if (!inputEl || !r || !r.ok || !r.auto_detected_socks) return;
    const raw = inputEl.value.trim();
    if (!raw) return;
    if (!raw.includes("://")) inputEl.value = `socks5h://${raw}`;
    else if (/^http:\/\//i.test(raw)) inputEl.value = `socks5h://${raw.replace(/^http:\/\//i, "")}`;
  }

  $("btnTestLoginProxy").addEventListener("click", async () => {
    const btn = $("btnTestLoginProxy");
    const out = $("loginProxyResult");
    const qpx = getSelectedQuickProxy();
    setBusy(btn, true, "测试中…");
    out.textContent = "正在探测代理连通性与出口 IP…";
    try {
      let r;
      if (qpx.proxy_id) {
        const res = await api(`/api/proxies/${encodeURIComponent(qpx.proxy_id)}/test`, { method: "POST", body: {} });
        r = (res && res.test) ? res.test : res;
        if (res && res.ok) await loadProxies();
      } else {
        r = await api("/api/proxy/test", {
          method: "POST",
          body: { proxy: qpx.proxy },
        });
        applyAutoDetectedScheme($("loginProxy"), r);
      }
      const msg = formatProxyTestResult(r) + (r.auto_detected_socks ? "（已自动补全 socks5h://）" : "");
      out.textContent = msg;
      out.style.color = r.ok ? "#16a34a" : "#dc2626";
      toast(msg, r.ok ? "ok" : "err");
      await loadLogs();
    } finally {
      setBusy(btn, false);
    }
  });

  $("btnPwdLogin").addEventListener("click", async () => {
    const p = loginCommonPayload();
    p.password = $("loginPassword").value;
    if (!p.phone || !p.password) return toast("请输入手机号和密码", "err");
    const btn = $("btnPwdLogin");
    setBusy(btn, true, "登录中…");
    try {
      const r = await api("/api/login/password", { method: "POST", body: p });
      renderLoginResponse(r);
      const ok = Boolean(r.session && r.session.sid);
      toast(ok ? `密码登录成功 (${r.saved_session || ""})，已保存会话` : (r.json?.msg || r.error || "登录未成功"), ok ? "ok" : "err");
      await loadOverview();
      await loadLogs();
    } finally {
      setBusy(btn, false);
    }
  });

  // ---------------- Import CLI Session Modal ----------------
  const closeImportModal = () => {
    closeActiveGlassMenu();
    $("importSessionModal").classList.add("hidden");
  };
  $("btnCloseImportModal").addEventListener("click", closeImportModal);

  $("btnOpenImportSession").addEventListener("click", async () => {
    $("importSessionModal").classList.remove("hidden");
    const sel = $("importToolFileSelect");
    sel.innerHTML = '<option value="">正在扫描 dynamic/tools/ …</option>';
    const r = await api("/api/sessions/importable");
    const files = r.files || [];
    if (!files.length) {
      sel.innerHTML = '<option value="">(dynamic/tools/ 下未检测到会话 JSON)</option>';
      return;
    }
    sel.innerHTML = files
      .map((f) => {
        const tags = [
          f.cluster ? f.cluster.toUpperCase() : "CN",
          f.is_guest ? "游客" : (f.nickname || f.user_id || "账号"),
          f.device_short_label || f.device_model || "",
          f.is_virtual ? "虚拟" : "",
          f.has_device_password ? "dp" : "",
        ].filter(Boolean).join("/");
        return `<option value="${esc(f.file)}">${esc(f.file)}  [${esc(tags)}]  (${esc(f.mtime)})</option>`;
      })
      .join("");
  });

  $("btnImportFromFile").addEventListener("click", async () => {
    const file = $("importToolFileSelect").value;
    if (!file) return toast("请先选择一个文件", "err");
    const btn = $("btnImportFromFile");
    setBusy(btn, true, "导入中…");
    try {
      const r = await api("/api/sessions/import", {
        method: "POST",
        body: {
          file,
          name: $("importSessionName").value.trim(),
          proxy: $("importSessionProxy").value.trim(),
        },
      });
      if (r.ok) {
        toast(`已导入会话：${r.name} (${r.cluster || "cn"})`);
        closeImportModal();
        await loadOverview();
      } else {
        toast(r.error || "导入失败", "err");
      }
    } finally {
      setBusy(btn, false);
    }
  });

  $("btnImportFromJson").addEventListener("click", async () => {
    const raw_json = $("importRawJson").value.trim();
    if (!raw_json) return toast("请粘贴会话 JSON", "err");
    const btn = $("btnImportFromJson");
    setBusy(btn, true, "导入中…");
    try {
      const r = await api("/api/sessions/import", {
        method: "POST",
        body: {
          raw_json,
          name: $("importSessionName").value.trim(),
          proxy: $("importSessionProxy").value.trim(),
        },
      });
      if (r.ok) {
        toast(`已导入会话：${r.name}`);
        closeImportModal();
        await loadOverview();
      } else {
        toast(r.error || "导入失败", "err");
      }
    } finally {
      setBusy(btn, false);
    }
  });

  // ---------------- Sessions Vault Management ----------------
  function showSessionInspector(title, data) {
    const card = $("sessionInspectorCard");
    if (!card) return;
    $("sessionInspectorTitle").textContent = title;
    $("sessionInspectorJson").textContent = JSON.stringify(data, null, 2);
    card.classList.remove("hidden");
    card.scrollIntoView({ behavior: "smooth", block: "nearest" });
  }

  function updateApiProxyHint() {
    const mode = $("apiProxyMode").value;
    const customInput = $("apiCustomProxy");
    const savedWrap = $("apiSavedProxyWrap");
    const savedSel = $("apiSavedProxySelect");
    const label = $("apiProxyStatusLabel");
    const isSaved = mode === "saved";
    if (savedWrap) savedWrap.classList.toggle("hidden", !isSaved);
    customInput.classList.toggle("hidden", isSaved);
    customInput.disabled = mode !== "custom";
    if (mode === "direct") {
      label.textContent = "当前生效代理：强制直连（已忽略会话绑定代理）";
      return;
    }
    if (isSaved) {
      const pid = savedSel ? savedSel.value : "";
      const p = (state.proxies || []).find((x) => x.id === pid);
      label.textContent = p
        ? `当前生效代理：代理池 ${p.name} → ${p.proxy_masked}`
        : "当前生效代理：请在下方选择代理池中的代理";
      return;
    }
    if (mode === "custom") {
      const v = customInput.value.trim();
      label.textContent = v ? `当前生效代理：临时自定义 (${v.replace(/:\/\/([^:@/\s]+):([^@/\s]+)@/, "://$1:***@")})` : "当前生效代理：请在下方输入临时代理地址";
      return;
    }
    const selName = $("apiSessionSelect").value;
    if (!selName) {
      label.textContent = "当前生效代理：直连（未选择本地会话）";
      return;
    }
    const s = (state.overview?.sessions || []).find((x) => x.name === selName);
    if (s && s.has_proxy) {
      label.textContent = `当前生效代理：跟随会话 ${s.name} → ${s.proxy_masked}`;
    } else {
      label.textContent = `当前生效代理：直连（会话 ${selName} 未绑定代理）`;
    }
  }

  function renderSessionStats(sessions) {
    const total = sessions.length;
    const guests = sessions.filter((s) => s.is_guest).length;
    const accts = total - guests;
    const valid = sessions.filter((s) => s.last_check?.valid).length;
    const intl = sessions.filter((s) => (s.cluster || "cn") === "intl").length;
    const cn = total - intl;
    const proxyCount = sessions.filter((s) => s.has_proxy).length;
    const dpCount = sessions.filter((s) => s.has_device_password).length;

    if ($("sessionCountBadge")) $("sessionCountBadge").textContent = String(total);
    if ($("statTotalSessions")) $("statTotalSessions").textContent = String(total);
    if ($("statSessionSplit")) $("statSessionSplit").textContent = `正式账号 ${accts} · 虚拟游客 ${guests}`;
    if ($("statValidSessions")) $("statValidSessions").textContent = String(valid);
    if ($("statValidSub")) $("statValidSub").textContent = total ? `已校验有效 ${valid} / ${total}` : "暂无会话";
    if ($("statClusterSplit")) $("statClusterSplit").textContent = `CN ${cn} / INTL ${intl}`;
    if ($("statProxyBound")) $("statProxyBound").textContent = String(proxyCount);
    if ($("statCapSub")) $("statCapSub").textContent = `已绑代理 ${proxyCount} · 可静默续期 dp ${dpCount}`;
  }

  function applySessionFilters(sessions) {
    const q = state.sessionQuery.trim().toLowerCase();
    const f = state.sessionFilter;
    return sessions.filter((s) => {
      if (f === "account" && s.is_guest) return false;
      if (f === "guest" && !s.is_guest) return false;
      if (f === "cn" && (s.cluster || "cn") !== "cn") return false;
      if (f === "intl" && (s.cluster || "cn") !== "intl") return false;
      if (f === "proxy" && !s.has_proxy) return false;
      if (f === "valid" && !s.last_check?.valid) return false;
      if (q) {
        const hay = `${s.name} ${s.nickname} ${s.phone} ${s.user_id} ${s.red_id} ${s.proxy_masked} ${s.device_label || ""} ${s.device_short_label || ""} ${s.device_model || ""} ${s.device_brand || ""} ${s.model_preset || ""}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }

  function renderSessionTableOnly(allSessions) {
    const filtered = applySessionFilters(allSessions);
    if (!allSessions.length) {
      $("sessionsList").innerHTML = '<div class="empty-tip">暂无已保存会话。点击「+ 新建虚拟设备」或「导入 CLI 会话」即可开始。</div>';
      return;
    }
    if (!filtered.length) {
      $("sessionsList").innerHTML = '<div class="empty-tip">当前筛选条件下无匹配会话，可切换上方筛选标签或清空搜索词。</div>';
      return;
    }
    const rows = filtered
      .map((s) => {
        const lc = s.last_check;
        let stHtml = '<span class="pill pill-muted">未校验</span>';
        if (lc) {
          const cls = lc.valid ? "pill-ok" : (lc.state === "expired" ? "pill-err" : "pill-warn");
          const tip = `${lc.checked_at || ""} [${lc.sign_mode || "?"}] HTTP ${lc.status ?? "?"} code=${lc.code ?? "?"} ${lc.proxy_masked ? "[" + lc.proxy_masked + "]" : ""} ${lc.msg || ""}`.trim();
          stHtml = `<span class="pill ${cls}" title="${esc(tip)}">${esc(lc.label || (lc.valid ? "有效" : "无效"))}</span>`;
        }
        const pxLabel = s.has_proxy
          ? (s.proxy_masked.length > 30 ? s.proxy_masked.slice(0, 28) + "…" : s.proxy_masked)
          : "直连 · 点击绑定";
        const pxHtml = `<button type="button" class="pill ${s.has_proxy ? "pill-info" : "pill-muted"} proxy-chip-btn" title="${esc(s.proxy_masked || "点击绑定代理")}" onclick="window._openSessionProxy('${esc(s.name)}')">${esc(pxLabel)}</button>`;
        const acctLabel = s.nickname || s.phone || (s.is_guest ? "虚拟游客" : "-");
        const subMeta = s.phone && s.nickname ? s.phone : (s.user_id ? `uid:${s.user_id.slice(0, 10)}…` : (s.mode || ""));

        const metaPills = [];
        metaPills.push(`<span class="pill ${s.cluster === "intl" ? "pill-info" : "pill-muted"}">${esc((s.cluster || "cn").toUpperCase())}</span>`);
        if (s.env_region === "overseas" || s.overseas_channel === "1") {
          metaPills.push('<span class="pill pill-info" title="海外 GooglePlay 参数环境">海外GP</span>');
        }
        if (s.is_virtual) metaPills.push('<span class="pill pill-ok" title="纯 PC 虚拟设备">虚拟</span>');
        if (s.device_short_label || s.device_model) {
          const osShort = s.android_release ? `Android ${Number(s.android_sdk) === 32 ? "12L" : s.android_release}` : "Android 14";
          const mTip = [
            s.device_label || s.device_model,
            `${osShort} (API ${s.android_sdk || 34})`,
            s.soc_model ? `SoC ${s.soc_model}` : "",
            s.gpu_renderer || "",
            s.resolution || "",
            `(${s.model_preset || "pixel5_android14"})`,
          ].filter(Boolean).join(" · ");
          metaPills.push(`<span class="pill pill-muted" title="${esc(mTip)}">${esc(s.device_short_label || s.device_model)} · ${esc(osShort)}</span>`);
        }
        if (s.is_guest) metaPills.push('<span class="pill pill-warn">游客</span>');
        if (s.has_device_password) metaPills.push('<span class="pill pill-ok" title="含 device_password，可静默续期">dp</span>');
        if (s.has_main_hmac) metaPills.push('<span class="pill pill-info" title="含 main_hmac / K64 绑定">K64</span>');
        if (s.has_xy_tt) {
          metaPills.push(`<span class="pill ${s.xy_tt_fresh ? "pill-ok" : "pill-warn"}" title="xy-tt 缓存">${s.xy_tt_fresh ? "tt✓" : "tt旧"}</span>`);
        }

        return `
      <tr>
        <td>
          <div class="sess-title-col">
            <span class="mono sess-name-cell" title="${esc(s.name)}">${esc(s.name)}</span>
            ${subMeta ? `<span class="sess-sub-meta">${esc(subMeta)}</span>` : ""}
          </div>
        </td>
        <td class="acct-col" title="${esc(acctLabel)}">${esc(acctLabel)}</td>
        <td class="attrs-col"><div class="pill-row pill-row-tight">${metaPills.join("")}</div></td>
        <td>${pxHtml}</td>
        <td id="sess-st-${esc(s.name)}">${stHtml}</td>
        <td class="ops-cell">
          <div class="btn-row">
            <button class="btn btn-primary btn-xs" id="btn-chk-${esc(s.name)}" onclick="window._checkSession('${esc(s.name)}')">校验</button>
            <button class="btn btn-secondary btn-xs" onclick="window._applySessionToApi('${esc(s.name)}')">调试</button>
            <button class="btn btn-secondary btn-xs" onclick="window._useSessionAsBootstrap('${esc(s.name)}')" title="设为登录前置会话">前置</button>
            ${s.has_device_password ? `<button class="btn btn-secondary btn-xs" id="btn-rl-${esc(s.name)}" onclick="window._reloginSession('${esc(s.name)}')" title="device_password 静默续期">续期</button>` : ""}
            ${!s.is_guest ? `<button class="btn btn-secondary btn-xs" id="btn-tt-${esc(s.name)}" onclick="window._refreshSessionTt('${esc(s.name)}')" title="刷新 POST /api/sc/tt">刷tt</button>` : ""}
            <button class="btn btn-ghost btn-xs" onclick="window._viewSession('${esc(s.name)}')">查看</button>
            <button class="btn btn-danger btn-xs" onclick="window._deleteSession('${esc(s.name)}')">删</button>
          </div>
        </td>
      </tr>`;
      })
      .join("");
    $("sessionsList").innerHTML = `
      <table class="tbl tbl-sessions">
        <thead><tr><th>会话名称</th><th>账号</th><th>集群与能力</th><th>绑定代理</th><th>状态</th><th>操作</th></tr></thead>
        <tbody>${rows}</tbody>
      </table>`;
  }

  function renderSessions(sessions) {
    renderSessionStats(sessions);

    const sel = $("apiSessionSelect");
    const prev = sel.value;
    sel.innerHTML = '<option value="">默认游客态</option>';
    sessions.forEach((s) => {
      const opt = document.createElement("option");
      opt.value = s.name;
      const parts = [
        (s.cluster || "cn").toUpperCase(),
        s.is_guest ? "游客" : (s.nickname || s.phone || s.sid_preview || "session"),
        s.device_short_label || s.device_model || "",
        s.is_virtual ? "虚拟" : "",
        s.has_xy_tt ? (s.xy_tt_fresh ? "tt✓" : "tt旧") : "",
        s.has_proxy ? "代理" : "",
      ].filter(Boolean);
      opt.textContent = `${s.name} (${parts.join(" · ")})`;
      sel.appendChild(opt);
    });
    if (prev) sel.value = prev;
    syncGlassSelect(sel);
    updateApiProxyHint();

    const lsel = $("loginBaseSession");
    if (lsel) {
      const lprev = lsel.value;
      lsel.innerHTML =
        '<option value="">自动（最新 K64/虚拟）</option>' +
        '<option value="__guest__">不带 SID（纯游客）</option>';
      sessions.forEach((s) => {
        const opt = document.createElement("option");
        opt.value = s.name;
        const mShort = s.device_short_label || s.device_model || "";
        const tag = s.is_guest
          ? (s.is_virtual ? `虚拟游客${mShort ? "·" + mShort : ""}` : "游客")
          : `${(s.cluster || "cn").toUpperCase()}·${s.nickname || s.phone || "账号"}${mShort ? "·" + mShort : ""}`;
        opt.textContent = `${s.name} (${tag})`;
        lsel.appendChild(opt);
      });
      if (lprev) lsel.value = lprev;
      syncGlassSelect(lsel);
      updateLoginBaseSessionHint();
    }

    const psel = $("sessionPreloadSelect");
    if (psel) {
      const pprev = psel.value;
      psel.innerHTML = '<option value="">自动（沿用最新会话 / 服务端默认）</option>';
      sessions.forEach((s) => {
        const opt = document.createElement("option");
        opt.value = s.name;
        const tags = [
          (s.cluster || "cn").toUpperCase(),
          s.is_guest ? "游客" : (s.nickname || s.phone || "账号"),
          s.has_proxy ? "代理" : "",
        ].filter(Boolean).join(" · ");
        opt.textContent = `${s.name} (${tags})`;
        psel.appendChild(opt);
      });
      if (pprev && Array.from(psel.options).some((o) => o.value === pprev)) psel.value = pprev;
      else psel.value = "";
      syncGlassSelect(psel);
    }

    renderSessionTableOnly(sessions);
  }

  if ($("sessionSearch")) {
    $("sessionSearch").addEventListener("input", (e) => {
      state.sessionQuery = e.target.value;
      renderSessionTableOnly(state.overview?.sessions || []);
    });
  }
  document.querySelectorAll("[data-sess-filter]").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll("[data-sess-filter]").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      state.sessionFilter = btn.dataset.sessFilter || "all";
      renderSessionTableOnly(state.overview?.sessions || []);
    });
  });

  const closeSessProxyModal = () => $("sessionProxyModal").classList.add("hidden");
  $("btnCloseSessProxyModal").addEventListener("click", closeSessProxyModal);
  $("btnCancelSessProxyModal").addEventListener("click", closeSessProxyModal);

  function syncSessProxyModalPresetState() {
    const sel = $("editSessProxyPreset");
    const inp = $("editSessProxyInput");
    if (!sel || !inp) return;
    const pid = String(sel.value || "").trim();
    if (pid) {
      const p = (state.proxies || []).find((x) => x.id === pid);
      inp.disabled = true;
      inp.placeholder = p ? `已选代理池：${p.name} (${p.proxy_masked})` : `已选代理池 (${pid})`;
    } else {
      inp.disabled = false;
      inp.placeholder = "如 socks5h://user:pass@host:port 或 http://host:port";
    }
  }
  if ($("editSessProxyPreset")) {
    $("editSessProxyPreset").addEventListener("change", syncSessProxyModalPresetState);
  }

  window._openSessionProxy = async (name) => {
    state.editingSessionProxy = name;
    $("editSessProxyTitle").textContent = name;
    $("editSessProxyInput").value = "";
    $("editSessProxyTestOut").textContent = "";
    if ($("editSessProxyPreset")) {
      $("editSessProxyPreset").value = "";
      syncGlassSelect($("editSessProxyPreset"));
      syncSessProxyModalPresetState();
    }
    $("sessionProxyModal").classList.remove("hidden");
    const r = await api(`/api/sessions/${encodeURIComponent(name)}`);
    if (r.ok && r.session) $("editSessProxyInput").value = r.session.proxy || "";
  };

  $("btnTestSessProxyModal").addEventListener("click", async () => {
    const btn = $("btnTestSessProxyModal");
    const out = $("editSessProxyTestOut");
    const pid = $("editSessProxyPreset") ? String($("editSessProxyPreset").value || "").trim() : "";
    setBusy(btn, true, "测试中…");
    out.textContent = "正在探测代理连通性与出口 IP…";
    try {
      const payload = pid ? { proxy_id: pid } : { proxy: $("editSessProxyInput").value.trim() };
      const r = await api("/api/proxy/test", { method: "POST", body: payload });
      if (!pid) applyAutoDetectedScheme($("editSessProxyInput"), r);
      const msg = formatProxyTestResult(r) + (r.auto_detected_socks ? "（已自动补全 socks5h://）" : "");
      out.textContent = msg;
      out.style.color = r.ok ? "#16a34a" : "#dc2626";
      toast(msg, r.ok ? "ok" : "err");
    } finally {
      setBusy(btn, false);
    }
  });

  async function saveSessionProxyValue(proxyVal, proxyId = "") {
    const name = state.editingSessionProxy;
    if (!name) return;
    const body = proxyId ? { proxy_id: proxyId } : { proxy: proxyVal };
    const r = await api(`/api/sessions/${encodeURIComponent(name)}/proxy`, {
      method: "POST",
      body,
    });
    if (r.ok) {
      toast(r.has_proxy ? `已绑定代理：${r.proxy_masked}` : `已解绑 ${name} 代理（改直连）`);
      closeSessProxyModal();
      await loadOverview();
    } else {
      toast(r.error || "保存代理失败", "err");
    }
  }

  $("btnSaveSessProxyModal").addEventListener("click", () => {
    const pid = $("editSessProxyPreset") ? String($("editSessProxyPreset").value || "").trim() : "";
    if (pid) saveSessionProxyValue("", pid);
    else saveSessionProxyValue($("editSessProxyInput").value.trim());
  });
  $("btnClearSessProxyModal").addEventListener("click", () => saveSessionProxyValue("", ""));

  window._checkSession = async (name) => {
    const btn = $("btn-chk-" + name);
    const cell = $("sess-st-" + name);
    setBusy(btn, true, "校验中…");
    if (cell) cell.innerHTML = '<span class="pill pill-info">校验中…</span>';
    try {
      const r = await api(`/api/sessions/${encodeURIComponent(name)}/check`, {
        method: "POST",
        body: { sign_mode: "pure" },
      });
      if (r.ok && r.check) {
        const c = r.check;
        const cls = c.valid ? "pill-ok" : (c.state === "expired" ? "pill-err" : "pill-warn");
        if (cell) cell.innerHTML = `<span class="pill ${cls}" title="${esc(c.msg || "")}">${esc(c.label)}</span>`;
        toast(`${name}：${c.label}${c.nickname ? " (" + c.nickname + ")" : ""}${c.msg && !c.valid ? " · " + c.msg : ""}`, c.valid ? "ok" : "err");
        await loadOverview();
      } else {
        if (cell) cell.innerHTML = '<span class="pill pill-err">失败</span>';
        toast(r.error || "校验失败", "err");
      }
      await loadLogs();
    } finally {
      setBusy(btn, false);
    }
  };

  window._useSessionAsBootstrap = (name) => {
    const lsel = $("loginBaseSession");
    if (lsel) {
      lsel.value = name;
      updateLoginBaseSessionHint();
      switchMainTab("login");
      toast(`已将 ${name} 设为密码登录前置会话`);
    }
  };

  window._reloginSession = async (name) => {
    const btn = $("btn-rl-" + name);
    setBusy(btn, true, "续期中…");
    try {
      const reloginBody = {};
      const reloginFp = fpModeOf("fingerprintModeSelect");
      if (reloginFp) reloginBody.fingerprint_mode = reloginFp;
      const r = await api(`/api/sessions/${encodeURIComponent(name)}/relogin`, { method: "POST", body: reloginBody });
      renderLoginResponse(r);
      showSessionInspector(`${name} · 静默续期结果`, r);
      if (r.ok) {
        toast(`${name} 静默续期成功：SID 已轮换 (${r.new_sid_preview})`);
        await loadOverview();
      } else if (r && r.fallback_action === "password_login") {
        toast(`${name} 续期被 -9143 拒绝：请改用手机号密码登录重新签发会话`, "err");
      } else {
        toast(`${name} 续期失败：${r.error || "未知错误"}`, "err");
      }
      await loadLogs();
    } finally {
      setBusy(btn, false);
    }
  };

  window._refreshSessionTt = async (name) => {
    const btn = $("btn-tt-" + name);
    setBusy(btn, true, "刷tt…");
    try {
      const ttBody = { force: false };
      const ttFp = fpModeOf("fingerprintModeSelect");
      if (ttFp) ttBody.fingerprint_mode = ttFp;
      const r = await api(`/api/sessions/${encodeURIComponent(name)}/tt`, { method: "POST", body: ttBody });
      renderLoginResponse(r);
      showSessionInspector(`${name} · xy-tt 刷新结果`, r);
      if (r.ok && r.has_token) {
        toast(`${name} xy-tt 刷新成功（len=${r.token_len}）`);
        await loadOverview();
      } else if (r.ok && r.empty_ts) {
        toast(`${name}：${r.hint}`, "ok");
      } else {
        toast(`${name} 刷新 xy-tt 失败：${r.error || "未知错误"}`, "err");
      }
      await loadLogs();
    } finally {
      setBusy(btn, false);
    }
  };

  $("btnCheckAllSessions").addEventListener("click", async () => {
    const sessions = applySessionFilters(state.overview?.sessions || []);
    if (!sessions.length) return toast("当前列表无可校验会话", "err");
    const btn = $("btnCheckAllSessions");
    setBusy(btn, true, "逐个校验中…");
    try {
      for (const s of sessions) await window._checkSession(s.name);
    } finally {
      setBusy(btn, false);
    }
  });

  window._applySessionToApi = (name) => {
    $("apiSessionSelect").value = name;
    $("apiProxyMode").value = "auto";
    updateApiProxyHint();
    switchMainTab("playground");
    const s = (state.overview?.sessions || []).find((x) => x.name === name);
    if (s && s.is_virtual && (s.cluster || "cn") === "cn" && !s.has_xy_tt) {
      $("apiSkipTt").checked = true;
    } else {
      $("apiSkipTt").checked = false;
    }
    syncCallTtPolicyFromSkipTt();
    updateReqAdvSummary();
    const clusterTag = s ? `[${(s.cluster || "cn").toUpperCase()}] ` : "";
    toast(s && s.has_proxy
      ? `已选用 ${clusterTag}${name}（自动走绑定代理 ${s.proxy_masked}）`
      : `接口调试已选用会话：${clusterTag}${name}`);
  };
  window._viewSession = async (name) => {
    const r = await api(`/api/sessions/${encodeURIComponent(name)}`);
    if (r.ok) {
      $("loginRawJson").textContent = JSON.stringify(r.session, null, 2);
      showSessionInspector(name, r.session);
      const psel = $("sessionPreloadSelect");
      if (psel && Array.from(psel.options).some((o) => o.value === name)) {
        psel.value = name;
        syncGlassSelect(psel);
      }
      toast(`已加载会话 ${name}`);
    }
  };
  window._deleteSession = async (name) => {
    await api(`/api/sessions/${encodeURIComponent(name)}`, { method: "DELETE" });
    toast(`已删除会话 ${name}`);
    await loadOverview();
  };
  $("btnRefreshSessions").addEventListener("click", loadOverview);

  // ---------------- Proxy Pool Management ----------------
  function proxyOptionLabel(p) {
    const reg = p.region ? `[${p.region}] ` : "";
    let st = "";
    if (p.status === "ok") st = ` · 可用${p.last_test?.latency_ms != null ? ` ${p.last_test.latency_ms}ms` : ""}`;
    else if (p.status === "failed") st = " · 异常";
    return `${reg}${p.name}${st}`;
  }

  function syncProxyDropdowns(proxies) {
    const list = Array.isArray(proxies) ? proxies : [];
    const fill = (selId, emptyLabel) => {
      const sel = $(selId);
      if (!sel) return;
      const prev = sel.value;
      sel.innerHTML = `<option value="">${esc(emptyLabel)}</option>`;
      list.forEach((p) => {
        const opt = document.createElement("option");
        opt.value = p.id;
        opt.textContent = proxyOptionLabel(p);
        sel.appendChild(opt);
      });
      if (prev && list.some((p) => p.id === prev)) sel.value = prev;
      else sel.value = "";
      syncGlassSelect(sel);
    };
    fill("loginProxyPreset", "手动输入 / 直连");
    fill("editSessProxyPreset", "手动输入代理地址");
    fill("apiSavedProxySelect", list.length ? "请选择代理池节点…" : "请先在代理管理中添加代理");
    syncQuickProxyInputState();
    updateApiProxyHint();
    updateReqAdvSummary();
  }

  function renderProxyStats(proxies) {
    const list = Array.isArray(proxies) ? proxies : [];
    const total = list.length;
    const okCnt = list.filter((p) => p.status === "ok").length;
    const failCnt = list.filter((p) => p.status === "failed").length;
    const untestedCnt = total - okCnt - failCnt;
    const socksCnt = list.filter((p) => String(p.scheme || "").startsWith("socks")).length;
    const httpCnt = total - socksCnt;
    const boundTotal = list.reduce((acc, p) => acc + Number(p.bound_count || 0), 0);

    if ($("proxyCountBadge")) $("proxyCountBadge").textContent = String(total);
    if ($("statTotalProxies")) $("statTotalProxies").textContent = String(total);
    if ($("statProxySchemeSplit")) $("statProxySchemeSplit").textContent = `SOCKS ${socksCnt} · HTTP ${httpCnt}`;
    if ($("statOkProxies")) $("statOkProxies").textContent = String(okCnt);
    if ($("statOkProxiesSub")) $("statOkProxiesSub").textContent = total ? `可用率 ${Math.round((okCnt / total) * 100)}%` : "支持一键批量测速";
    if ($("statFailProxies")) $("statFailProxies").textContent = String(failCnt);
    if ($("statFailProxiesSub")) $("statFailProxiesSub").textContent = `待测 ${untestedCnt} 条`;
    if ($("statProxyBoundSessions")) $("statProxyBoundSessions").textContent = String(boundTotal);
    if ($("statProxyBoundSub")) $("statProxyBoundSub").textContent = boundTotal ? `已覆盖 ${boundTotal} 个会话绑定` : "可一键绑定到多个会话";
  }

  function applyProxyFilters(proxies) {
    const q = state.proxyQuery.trim().toLowerCase();
    const f = state.proxyFilter;
    return (proxies || []).filter((p) => {
      if (f === "ok" && p.status !== "ok") return false;
      if (f === "failed" && p.status !== "failed") return false;
      if (f === "untested" && p.status !== "untested") return false;
      if (f === "bound" && !(p.bound_count > 0)) return false;
      if (q) {
        const hay = `${p.name} ${p.region} ${p.host} ${p.port} ${p.proxy_masked} ${p.note} ${p.last_test?.exit_ip || ""} ${p.last_test?.location || ""}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }

  function renderProxyTableOnly(proxies) {
    const box = $("proxiesList");
    if (!box) return;
    const filtered = applyProxyFilters(proxies);
    if (!filtered.length) {
      box.innerHTML = `<div class="empty-tip">${
        (proxies || []).length
          ? "没有符合筛选条件的代理。"
          : "代理池为空，可在上方输入代理地址或展开「批量导入」添加代理。"
      }</div>`;
      return;
    }

    const rows = filtered.map((p) => {
      const regPill = p.region
        ? `<span class="pill pill-info">${esc(p.region)}</span>`
        : '<span class="pill pill-muted">未标注</span>';
      const schemePill = `<span class="pill pill-muted">${esc((p.scheme || "http").toUpperCase())}</span>`;
      const lt = p.last_test;
      let statusHtml = '<span class="pill pill-muted">未测</span>';
      let exitHtml = '<span class="label-muted">—</span>';
      if (lt) {
        if (lt.ok) {
          const lat = lt.latency_ms != null ? ` · ${lt.latency_ms}ms` : "";
          statusHtml = `<span class="pill pill-ok" title="${esc(lt.tested_at || "")}">可用${esc(lat)}</span>`;
          const locBits = [lt.location, lt.isp].filter(Boolean).join(" · ");
          exitHtml = `<div class="sess-title-col"><span class="mono proxy-ellipsis" title="${esc(lt.exit_ip || "-")}">${esc(lt.exit_ip || "-")}</span>${locBits ? `<span class="sess-sub-meta proxy-ellipsis" title="${esc(locBits)}">${esc(locBits)}</span>` : ""}</div>`;
        } else {
          statusHtml = `<span class="pill pill-err" title="${esc(lt.error || "")}">异常</span>`;
          exitHtml = `<span class="label-muted proxy-ellipsis" title="${esc(lt.error || "")}">${esc(lt.error || "连接失败")}</span>`;
        }
      }
      const boundNames = Array.isArray(p.bound_sessions) ? p.bound_sessions : [];
      const boundHtml = boundNames.length
        ? `<span class="pill pill-ok" title="${esc(boundNames.join(", "))}">${boundNames.length} 个会话</span>`
        : '<span class="pill pill-muted">0</span>';

      return `
        <tr>
          <td>
            <div class="sess-title-col">
              <div class="proxy-inline-row">${regPill}<strong class="proxy-ellipsis" title="${esc(p.name)}">${esc(p.name)}</strong></div>
              ${p.note ? `<span class="sess-sub-meta proxy-ellipsis" title="${esc(p.note)}">${esc(p.note)}</span>` : ""}
            </div>
          </td>
          <td>
            <div class="proxy-inline-row">${schemePill}<span class="mono proxy-ellipsis" title="${esc(p.proxy_masked)}">${esc(p.proxy_masked)}</span></div>
          </td>
          <td class="proxy-exit-col">${exitHtml}</td>
          <td id="px-st-${esc(p.id)}">${statusHtml}</td>
          <td>${boundHtml}</td>
          <td class="ops-cell">
            <div class="btn-row">
              <button class="btn btn-primary btn-xs" id="btn-px-test-${esc(p.id)}" onclick="window._testProxyItem('${esc(p.id)}')">测速</button>
              <button class="btn btn-secondary btn-xs" onclick="window._useProxyForQuickStart('${esc(p.id)}')" title="填入快速开始第 1 步作为出站代理">用于新建</button>
              <button class="btn btn-secondary btn-xs" onclick="window._openBindProxyModal('${esc(p.id)}')" title="批量绑定到指定会话">绑会话</button>
              <button class="btn btn-ghost btn-xs" onclick="window._openEditProxyModal('${esc(p.id)}')">编辑</button>
              <button class="btn btn-danger btn-xs" onclick="window._deleteProxyItem('${esc(p.id)}')">删</button>
            </div>
          </td>
        </tr>`;
    }).join("");

    box.innerHTML = `
      <table class="tbl tbl-proxies">
        <thead><tr><th>名称 / 地区</th><th>代理地址（脱敏）</th><th>出口信息</th><th>状态 / 延迟</th><th>关联会话</th><th>操作</th></tr></thead>
        <tbody>${rows}</tbody>
      </table>`;
  }

  function renderProxies(proxies) {
    const list = Array.isArray(proxies) ? proxies : [];
    renderProxyStats(list);
    syncProxyDropdowns(list);
    renderProxyTableOnly(list);
  }

  async function loadProxies() {
    const r = await api("/api/proxies");
    if (r && r.ok) {
      state.proxies = r.proxies || [];
      renderProxies(state.proxies);
    }
  }

  async function submitAddProxy(testNow) {
    const urlEl = $("proxyAddUrl");
    const nameEl = $("proxyAddName");
    const regEl = $("proxyAddRegion");
    const statusEl = $("proxyAddStatus");
    const rawUrl = urlEl ? urlEl.value.trim() : "";
    if (!rawUrl) return toast("请输入代理地址", "err");
    const btn = testNow ? $("btnAddAndTestProxy") : $("btnAddProxy");
    setBusy(btn, true, testNow ? "测试并保存中…" : "保存中…");
    if (statusEl) statusEl.textContent = testNow ? "正在校验并探测出口 IP…" : "正在保存…";
    try {
      const r = await api("/api/proxies", {
        method: "POST",
        body: {
          proxy: rawUrl,
          name: nameEl ? nameEl.value.trim() : "",
          region: regEl ? regEl.value : "AUTO",
          test_now: Boolean(testNow),
        },
      });
      if (r.ok && r.proxy) {
        if (urlEl) urlEl.value = "";
        if (nameEl) nameEl.value = "";
        const testMsg = r.test ? ` · ${formatProxyTestResult(r.test)}` : "";
        const msg = `${r.created ? "已添加" : "已更新"}代理 ${r.proxy.name}${testMsg}`;
        if (statusEl) {
          statusEl.textContent = msg;
          statusEl.style.color = (!r.test || r.test.ok) ? "#16a34a" : "#dc2626";
        }
        toast(msg, (!r.test || r.test.ok) ? "ok" : "err");
        await loadProxies();
        await loadLogs();
      } else {
        const err = (r && r.error) || "保存代理失败";
        if (statusEl) {
          statusEl.textContent = err;
          statusEl.style.color = "#dc2626";
        }
        toast(err, "err");
      }
    } finally {
      setBusy(btn, false);
    }
  }

  if ($("btnAddProxy")) $("btnAddProxy").addEventListener("click", () => submitAddProxy(false));
  if ($("btnAddAndTestProxy")) $("btnAddAndTestProxy").addEventListener("click", () => submitAddProxy(true));

  if ($("btnBatchImportProxies")) {
    $("btnBatchImportProxies").addEventListener("click", async () => {
      const ta = $("proxyBatchInput");
      const text = ta ? ta.value.trim() : "";
      if (!text) return toast("请输入要导入的代理列表", "err");
      const btn = $("btnBatchImportProxies");
      setBusy(btn, true, "导入中…");
      try {
        const r = await api("/api/proxies/import", { method: "POST", body: { text } });
        if (r.ok) {
          state.proxies = r.proxies || [];
          renderProxies(state.proxies);
          if (ta && (!r.errors || !r.errors.length)) ta.value = "";
          const errNote = (r.errors && r.errors.length) ? `，失败 ${r.errors.length} 条` : "";
          toast(`导入完成：新增 ${r.added}，更新 ${r.updated}，跳过 ${r.skipped}${errNote}`, (r.errors && r.errors.length && !r.added) ? "err" : "ok");
          await loadLogs();
        } else {
          toast(r.error || "批量导入失败", "err");
        }
      } finally {
        setBusy(btn, false);
      }
    });
  }

  if ($("btnRefreshProxies")) $("btnRefreshProxies").addEventListener("click", async () => {
    await loadProxies();
    toast("代理列表已刷新");
  });

  if ($("btnTestAllProxies")) {
    $("btnTestAllProxies").addEventListener("click", async () => {
      const filtered = applyProxyFilters(state.proxies);
      if (!filtered.length) return toast("当前没有可测速的代理", "err");
      const btn = $("btnTestAllProxies");
      setBusy(btn, true, `测速中 (${filtered.length})…`);
      try {
        const r = await api("/api/proxies/test-all", {
          method: "POST",
          body: { ids: filtered.map((p) => p.id) },
        });
        if (r.ok) {
          state.proxies = r.proxies || [];
          renderProxies(state.proxies);
          toast(`批量测速完成：可用 ${r.ok_count} / 异常 ${r.failed_count}`, r.failed_count ? "err" : "ok");
          await loadLogs();
        } else {
          toast(r.error || "批量测速失败", "err");
        }
      } finally {
        setBusy(btn, false);
      }
    });
  }

  if ($("proxySearch")) {
    $("proxySearch").addEventListener("input", (e) => {
      state.proxyQuery = e.target.value;
      renderProxyTableOnly(state.proxies);
    });
  }
  document.querySelectorAll("[data-proxy-filter]").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll("[data-proxy-filter]").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      state.proxyFilter = btn.dataset.proxyFilter || "all";
      renderProxyTableOnly(state.proxies);
    });
  });

  window._testProxyItem = async (id) => {
    const btn = $("btn-px-test-" + id);
    const cell = $("px-st-" + id);
    setBusy(btn, true, "测速中…");
    if (cell) cell.innerHTML = '<span class="pill pill-info">测速中…</span>';
    try {
      const r = await api(`/api/proxies/${encodeURIComponent(id)}/test`, { method: "POST", body: {} });
      if (r.ok && r.test) {
        toast(formatProxyTestResult(r.test), r.test.ok ? "ok" : "err");
        await loadProxies();
        await loadLogs();
      } else {
        toast((r && r.error) || "测速失败", "err");
        await loadProxies();
      }
    } finally {
      setBusy(btn, false);
    }
  };

  window._useProxyForQuickStart = (id) => {
    const p = (state.proxies || []).find((x) => x.id === id);
    if (!p) return;
    if ($("loginProxyPreset")) {
      $("loginProxyPreset").value = id;
      syncGlassSelect($("loginProxyPreset"));
      syncQuickProxyInputState();
      syncAppWebZoneGpPreset();
      updateLoginBaseSessionHint();
    }
    switchMainTab("login");
    toast(`已选用代理「${p.name}」用于新建虚拟设备与登录`);
  };

  window._deleteProxyItem = async (id) => {
    const p = (state.proxies || []).find((x) => x.id === id);
    const r = await api(`/api/proxies/${encodeURIComponent(id)}`, { method: "DELETE" });
    if (r.ok) {
      toast(`已删除代理 ${p ? p.name : id}`);
      await loadProxies();
      await loadLogs();
    } else {
      toast(r.error || "删除失败", "err");
    }
  };

  // Proxy Edit Modal
  const closeProxyEditModal = () => {
    closeActiveGlassMenu();
    $("proxyEditModal")?.classList.add("hidden");
    state.editingProxyId = null;
  };
  $("btnCloseProxyEditModal")?.addEventListener("click", closeProxyEditModal);
  $("btnCancelProxyEditModal")?.addEventListener("click", closeProxyEditModal);

  window._openEditProxyModal = (id) => {
    const p = (state.proxies || []).find((x) => x.id === id);
    if (!p) return;
    state.editingProxyId = id;
    if ($("editProxyName")) $("editProxyName").value = p.name || "";
    if ($("editProxyRegion")) {
      $("editProxyRegion").value = p.region || "AUTO";
      syncGlassSelect($("editProxyRegion"));
    }
    if ($("editProxyUrl")) $("editProxyUrl").value = "";
    if ($("editProxyMaskedHint")) $("editProxyMaskedHint").textContent = `当前地址：${p.proxy_masked}`;
    if ($("editProxyNote")) $("editProxyNote").value = p.note || "";
    $("proxyEditModal")?.classList.remove("hidden");
  };

  $("btnSaveProxyEditModal")?.addEventListener("click", async () => {
    const id = state.editingProxyId;
    if (!id) return;
    const btn = $("btnSaveProxyEditModal");
    setBusy(btn, true, "保存中…");
    try {
      const r = await api(`/api/proxies/${encodeURIComponent(id)}`, {
        method: "PUT",
        body: {
          name: ($("editProxyName") ? $("editProxyName").value : "").trim(),
          region: $("editProxyRegion") ? $("editProxyRegion").value : "AUTO",
          proxy: ($("editProxyUrl") ? $("editProxyUrl").value : "").trim(),
          note: ($("editProxyNote") ? $("editProxyNote").value : "").trim(),
        },
      });
      if (r.ok) {
        toast("代理信息已更新");
        closeProxyEditModal();
        await loadProxies();
        await loadLogs();
      } else {
        toast(r.error || "更新失败", "err");
      }
    } finally {
      setBusy(btn, false);
    }
  });

  // Proxy Bind Sessions Modal
  const closeProxyBindModal = () => {
    $("proxyBindModal")?.classList.add("hidden");
    state.bindingProxyId = null;
  };
  $("btnCloseProxyBindModal")?.addEventListener("click", closeProxyBindModal);
  $("btnCancelProxyBindModal")?.addEventListener("click", closeProxyBindModal);

  window._openBindProxyModal = (id) => {
    const p = (state.proxies || []).find((x) => x.id === id);
    if (!p) return;
    state.bindingProxyId = id;
    if ($("bindProxyTitle")) $("bindProxyTitle").textContent = p.name || id;
    if ($("bindProxyMaskedSub")) $("bindProxyMaskedSub").textContent = `代理地址：${p.proxy_masked}`;
    const listBox = $("bindProxySessionList");
    const sessions = state.overview?.sessions || [];
    const already = new Set(p.bound_sessions || []);
    if (listBox) {
      if (!sessions.length) {
        listBox.innerHTML = '<div class="empty-tip">暂无本地会话，请先在「快速开始」创建虚拟设备或登录账号。</div>';
      } else {
        listBox.innerHTML = sessions.map((s) => {
          const checked = already.has(s.name) ? "checked" : "";
          const tag = s.is_guest ? "虚拟游客" : (s.nickname || s.phone || "正式账号");
          return `<label class="bind-session-item">
            <span style="display:flex;align-items:center;gap:8px;">
              <input type="checkbox" class="bind-sess-chk" value="${esc(s.name)}" ${checked} />
              <span class="mono">${esc(s.name)}</span>
              <span class="label-muted">(${esc(tag)})</span>
            </span>
            <span class="pill ${s.has_proxy ? "pill-info" : "pill-muted"}">${s.has_proxy ? esc(s.proxy_masked) : "直连"}</span>
          </label>`;
        }).join("");
      }
    }
    $("proxyBindModal")?.classList.remove("hidden");
  };

  $("btnConfirmProxyBindModal")?.addEventListener("click", async () => {
    const id = state.bindingProxyId;
    if (!id) return;
    const chks = Array.from(document.querySelectorAll("#bindProxySessionList .bind-sess-chk:checked"));
    const names = chks.map((c) => c.value).filter(Boolean);
    if (!names.length) return toast("请至少勾选一个会话", "err");
    const btn = $("btnConfirmProxyBindModal");
    setBusy(btn, true, "绑定中…");
    try {
      const r = await api(`/api/proxies/${encodeURIComponent(id)}/bind`, {
        method: "POST",
        body: { session_names: names },
      });
      if (r.ok) {
        toast(`已将代理绑定到 ${r.bound.length} 个会话`);
        closeProxyBindModal();
        await loadOverview();
        await loadLogs();
      } else {
        toast(r.error || "绑定失败", "err");
      }
    } finally {
      setBusy(btn, false);
    }
  });

  // ---------------- Session Config Preload Preview (dry-run by default) ----------------
  async function runSessionPreload() {
    const btn = $("btnSessionPreload");
    const out = $("sessionPreloadResult");
    const sessionName = $("sessionPreloadSelect") ? $("sessionPreloadSelect").value : "";
    const enabled = $("sessionPreloadEnabled") ? $("sessionPreloadEnabled").checked : false;
    const dryRun = $("sessionPreloadDryRun") ? $("sessionPreloadDryRun").checked : true;
    const payload = { session_name: sessionName, enabled: Boolean(enabled), dry_run: Boolean(dryRun) };
    setBusy(btn, true, "预加载预览中…");
    if (out) out.textContent = JSON.stringify({ request: payload, status: "requesting…" }, null, 2);
    try {
      const r = await api("/api/session/preload", { method: "POST", body: payload });
      if (out) out.textContent = JSON.stringify(r, null, 2);
      const ok = Boolean(r && r.ok);
      toast(
        ok
          ? `预加载预览完成（enabled=${r.enabled} / dry_run=${r.dry_run}）`
          : ((r && r.error) || "预加载预览失败"),
        ok ? "ok" : "err"
      );
      await loadLogs();
    } catch (e) {
      const errObj = { ok: false, error: String(e && e.message ? e.message : e) };
      if (out) out.textContent = JSON.stringify(errObj, null, 2);
      toast("预加载预览失败", "err");
    } finally {
      setBusy(btn, false);
    }
  }
  if ($("btnSessionPreload")) $("btnSessionPreload").addEventListener("click", runSessionPreload);

  // ---------------- API Playground ----------------
  function addKvRow(containerId, k = "", v = "", onChange = null) {
    const wrap = $(containerId);
    const row = document.createElement("div");
    row.className = "kv-edit-row";
    row.innerHTML = `
      <input type="text" class="input mono kv-key" placeholder="Key" value="${esc(k)}" />
      <input type="text" class="input mono kv-val" placeholder="Value" value="${esc(v)}" />
      <button type="button" class="btn btn-ghost btn-xs kv-del">×</button>
    `;
    row.querySelector(".kv-del").addEventListener("click", () => {
      row.remove();
      if (onChange) onChange();
    });
    if (onChange) {
      row.querySelector(".kv-key").addEventListener("input", onChange);
      row.querySelector(".kv-val").addEventListener("input", onChange);
    }
    wrap.appendChild(row);
  }

  function syncUrlToQueryRows() {
    const wrap = $("queryRows");
    wrap.innerHTML = "";
    try {
      const u = new URL($("apiUrl").value.trim());
      u.searchParams.forEach((v, k) => addKvRow("queryRows", k, v, syncQueryRowsToUrl));
    } catch {}
  }

  function syncQueryRowsToUrl() {
    try {
      const u = new URL($("apiUrl").value.trim());
      u.search = "";
      $("queryRows").querySelectorAll(".kv-edit-row").forEach((r) => {
        const k = r.querySelector(".kv-key").value.trim();
        const v = r.querySelector(".kv-val").value;
        if (k) u.searchParams.append(k, v);
      });
      $("apiUrl").value = u.toString();
    } catch {}
  }

  function collectHeaders() {
    const h = {};
    $("headerRows").querySelectorAll(".kv-edit-row").forEach((r) => {
      const k = r.querySelector(".kv-key").value.trim();
      const v = r.querySelector(".kv-val").value;
      if (k) h[k] = v;
    });
    return h;
  }

  $("apiUrl").addEventListener("change", syncUrlToQueryRows);
  $("btnAddQueryRow").addEventListener("click", () => addKvRow("queryRows", "", "", syncQueryRowsToUrl));
  $("btnAddHeaderRow").addEventListener("click", () => addKvRow("headerRows", "", ""));

  $("btnFormatBody").addEventListener("click", () => {
    try { $("apiBody").value = JSON.stringify(JSON.parse($("apiBody").value), null, 2); }
    catch { toast("Body 不是合法 JSON", "err"); }
  });
  $("btnCompactBody").addEventListener("click", () => {
    try { $("apiBody").value = JSON.stringify(JSON.parse($("apiBody").value)); }
    catch { toast("Body 不是合法 JSON", "err"); }
  });

  async function loadPresets() {
    const r = await api("/api/xhs/presets");
    if (!r.ok) return;
    state.presets = r.presets || [];
    $("presetList").innerHTML = state.presets
      .map(
        (p, idx) => `
      <div class="preset-item" onclick="window._loadPreset(${idx})">
        <div class="item-top">
          <span>${esc(p.name)}</span>
          <span class="pill ${p.method === "POST" ? "pill-warn" : "pill-info"}">${esc(p.method)}</span>
        </div>
        <div class="item-sub">${esc(p.note || p.url)}</div>
      </div>`
      )
      .join("");
  }

  window._loadPreset = (idx) => {
    const p = state.presets[idx];
    if (!p) return;
    $("apiMethod").value = p.method;
    $("apiUrl").value = p.url;
    $("apiBody").value = p.body || "";
    $("apiContentType").value = p.content_type || "application/json; charset=utf-8";
    syncUrlToQueryRows();
    toast(`已加载预设：${p.name}`);
  };

  async function searchCatalog(q = "") {
    const mapSourceEl = $("catalogMapSource");
    const mapSource = mapSourceEl ? mapSourceEl.value : "";
    const qs = new URLSearchParams({ q, limit: "40" });
    if (mapSource) qs.set("map_source", mapSource);
    const r = await api(`/api/xhs/catalog?${qs.toString()}`);
    if (!r.ok) return;
    $("catalogCountBadge").textContent = `${r.total_catalog} 条`;
    const items = r.items || [];
    if (!items.length) {
      $("catalogList").innerHTML = '<div class="empty-tip">无匹配接口</div>';
      return;
    }
    window._catalogItems = items;
    $("catalogList").innerHTML = items
      .map((it, i) => {
        const badges = [];
        if (it.has_dto_schema) badges.push('<span class="pill pill-ok" title="含 DTO Schema">DTO</span>');
        if (it.map_keys && it.map_keys.length) {
          badges.push(`<span class="pill pill-warn" title="静态 Map 参数键">Map(${it.map_keys.length})</span>`);
        }
        const sources = it.map_provenance_sources || [];
        if (sources.includes("static_dex_wave5c")) {
          badges.push('<span class="pill pill-muted" title="Wave 5C 静态 Dex Map">静态</span>');
        }
        if (sources.includes("deep_static_wave8b")) {
          badges.push('<span class="pill pill-info" title="Wave 8B 深度静态 @QueryMap/@FieldMap/@HeaderMap">深度静态</span>');
        }
        if (sources.includes("dynamic_mitm_wave7c")) {
          badges.push('<span class="pill pill-warn" title="Wave 7C 真机动态 MITM 命中">真机动态</span>');
        }
        if ((it.map_merged_key_count || 0) > 0) {
          badges.push(`<span class="pill pill-ok" title="三源融合合并键数量">融合 ${it.map_merged_key_count}</span>`);
        }
        const dtoTip = [it.req_dto_class, it.resp_dto_class].filter(Boolean).join(" → ");
        return `
      <div class="catalog-item" onclick="window._loadCatalogItem(${i})"${dtoTip ? ` title="${esc(dtoTip)}"` : ""}>
        <div class="item-top">
          <span class="pill ${it.method === "POST" ? "pill-warn" : "pill-ok"}">${esc(it.method)}</span>
          <span class="label-muted">${esc(it.category)}</span>
          ${badges.join("")}
        </div>
        <div class="item-sub">${esc(it.path)}</div>
      </div>`;
      })
      .join("");
  }

  function renderSchemaFields(dto) {
    if (!dto) return '<div class="hint-line">该参数未关联具体 DTO 类</div>';
    const rows = (dto.fields || [])
      .map(
        (fl) => `<tr>
          <td class="mono">${esc(fl.json_key ?? fl.name ?? "")}</td>
          <td class="mono">${esc(fl.name ?? "")}</td>
          <td class="mono">${esc(fl.type_name ?? fl.type ?? "")}</td>
          <td>${fl.inherited ? '<span class="pill pill-muted">继承</span>' : ""}</td>
        </tr>`
      )
      .join("");
    return `<div class="schema-dto-title">
        <span class="mono">${esc(dto.class || "")}</span>
        <span class="label-muted">${esc(dto.total_field_count ?? 0)} 字段 · 展示 ${esc(dto.fields_returned ?? 0)}${dto.fields_truncated ? "（已截断）" : ""}</span>
      </div>
      <div class="schema-table-wrap">
        <table class="schema-table">
          <thead><tr><th>JSON key</th><th>字段名</th><th>类型</th><th>来源</th></tr></thead>
          <tbody>${rows || '<tr><td colspan="4" class="label-muted">无字段</td></tr>'}</tbody>
        </table>
      </div>`;
  }

  function renderSchemaMaps(mapParams) {
    const list = mapParams || [];
    if (!list.length) return '<div class="hint-line">无静态 @QueryMap / @FieldMap / @HeaderMap 参数</div>';
    return list
      .map(
        (mp) => `<div class="schema-map-block">
          <div class="schema-map-head">
            <span class="pill pill-warn">${esc(mp.kind || "Map")}</span>
            <span class="mono">${esc(mp.json_name || mp.param_type_name || "")}</span>
            <span class="label-muted">${esc(mp.key_count ?? (mp.keys || []).length)} 键 · ${mp.resolved ? "已解析" : "未解析"}</span>
          </div>
          <div class="pill-row">${
            (mp.keys || []).map((k) => `<span class="pill pill-muted mono">${esc(k)}</span>`).join("") ||
            '<span class="label-muted">未解析到键</span>'
          }</div>
        </div>`
      )
      .join("");
  }

  const _MAP_SOURCE_LABELS = {
    static_dex_wave5c: "静态",
    deep_static_wave8b: "深度静态",
    dynamic_mitm_wave7c: "真机动态",
  };

  function _mapSourcePill(src) {
    const cls = src === "static_dex_wave5c" ? "pill-muted"
      : (src === "deep_static_wave8b" ? "pill-info" : "pill-warn");
    return `<span class="pill ${cls}" title="${esc(src)}">${esc(_MAP_SOURCE_LABELS[src] || src)}</span>`;
  }

  function renderMapMerged(mm) {
    if (!mm) return '<div class="hint-line">该端点未命中三源 Map 覆盖层</div>';
    const sources = mm.provenance_sources || [];
    const keys = mm.merged_keys || [];
    const prov = mm.provenance || {};
    const srcBadges = sources.length
      ? sources.map(_mapSourcePill).join("")
      : '<span class="label-muted">未解析</span>';
    const counts = ["static_dex_wave5c", "deep_static_wave8b", "dynamic_mitm_wave7c"].map((s) => {
      const blk = mm[s] || {};
      const cnt = blk.key_count ?? ((blk.keys || []).length);
      return `<span class="pill pill-muted">${esc(_MAP_SOURCE_LABELS[s])}: ${esc(cnt ?? 0)}</span>`;
    }).join("");
    const rows = keys.map((k) => {
      const ps = prov[k] || [];
      return `<tr>
          <td class="mono">${esc(k)}</td>
          <td><div class="pill-row-tight">${
            ps.length ? ps.map(_mapSourcePill).join("") : '<span class="label-muted">-</span>'
          }</div></td>
        </tr>`;
    }).join("");
    return `<div class="schema-map-block">
        <div class="schema-map-head">
          <span class="pill pill-ok">融合键 ${esc(keys.length)}</span>
          ${counts}
          <span class="label-muted">解析阶段：${esc(mm.resolved_stage || "unresolved")}</span>
        </div>
        <div class="pill-row" style="margin:6px 0;">${srcBadges}</div>
        <div class="schema-table-wrap">
          <table class="schema-table">
            <thead><tr><th>合并键</th><th>三源溯源</th></tr></thead>
            <tbody>${rows || '<tr><td colspan="2" class="label-muted">无合并键</td></tr>'}</tbody>
          </table>
        </div>
      </div>`;
  }

  async function loadEndpointSchema(method, path) {
    const content = $("apiSchemaContent");
    const badge = $("apiSchemaBadge");
    if (!content || !badge) return;
    badge.textContent = "加载中…";
    badge.className = "pill pill-muted";
    content.innerHTML = '<div class="hint-line">正在拉取端点 DTO / Map Schema…</div>';
    try {
      const r = await api(
        `/api/xhs/schema?method=${encodeURIComponent(method)}&path=${encodeURIComponent(path)}`
      );
      if (!r.ok) {
        window._endpointSchema = null;
        badge.textContent = "无 Schema";
        badge.className = "pill pill-muted";
        content.innerHTML = `<div class="hint-line">${esc(r.error || "未找到该端点 Schema")}</div>`;
        return;
      }
      window._endpointSchema = r;
      const ep = r.endpoint || {};
      const reqList = r.request_dtos || [];
      const resp = r.response || {};
      const respCls = r.response_dto_class || resp.dto_class || "";
      const reqN = reqList.filter((x) => x.dto).length;
      badge.textContent = `${ep.http_method || method} · DTO ${reqN + (respCls ? 1 : 0)} · Map(${(r.map_keys || []).length})`;
      badge.className = "pill pill-ok";
      const reqHtml = reqList.length
        ? reqList
            .map(
              (rd) => `<div class="schema-dto-block">
            <div class="schema-dto-head">
              <span class="pill pill-ok">${esc(rd.binding_kind || "Request")}</span>
              <span class="mono">${esc(rd.dto_class || "(无 DTO 类)")}</span>
              <span class="label-muted">${esc(rd.declared_type_name || rd.declared_type || "")}</span>
            </div>
            ${renderSchemaFields(rd.dto)}
          </div>`
            )
            .join("")
        : '<div class="hint-line">无请求 DTO</div>';
      const respHtml = resp.dto
        ? renderSchemaFields(resp.dto)
        : `<div class="hint-line">响应 DTO：${esc(resp.declared_return_type_name || resp.generic_return_type || "无")}（${esc(resp.dto_class || "未解析")}）</div>`;
      const merged = r.map_merged || null;
      content.innerHTML = `
        <div class="schema-section">
          <div class="schema-section-title">端点声明</div>
          <div class="hint-line mono">${esc(ep.class || "")} · ${esc(ep.method || "")}</div>
          <div class="pill-row">
            <span class="pill pill-muted">${esc(ep.http_method || method)} ${esc(ep.path || path)}</span>
            <span class="pill pill-muted">${esc(ep.category || "")}</span>
            <span class="pill pill-muted">匹配 ${esc(r.matched_endpoints ?? 1)} 条声明</span>
          </div>
        </div>
        <div class="schema-section">
          <div class="schema-section-title">请求 DTO</div>
          ${reqHtml}
        </div>
        <div class="schema-section">
          <div class="schema-section-title">响应 DTO <span class="mono label-muted">${esc(respCls || "")}</span></div>
          ${respHtml}
        </div>
        <div class="schema-section">
          <div class="schema-section-title">静态 Map 参数键（@QueryMap / @FieldMap / @HeaderMap）</div>
          ${renderSchemaMaps(r.map_params)}
        </div>
        <div class="schema-section">
          <div class="schema-section-title">三源 Map 覆盖层（Wave 8B 融合${merged ? " · 命中" : " · 未命中"}）</div>
          ${renderMapMerged(merged)}
        </div>`;
    } catch (e) {
      badge.textContent = "加载失败";
      content.innerHTML = `<div class="hint-line">Schema 加载失败：${esc(String(e && e.message ? e.message : e))}</div>`;
    }
  }
  window._loadEndpointSchema = loadEndpointSchema;

  const _btnToggleSchema = $("btnToggleSchema");
  if (_btnToggleSchema) {
    _btnToggleSchema.addEventListener("click", () => {
      const body = $("apiSchemaBody");
      if (!body) return;
      const hidden = body.classList.toggle("hidden");
      _btnToggleSchema.textContent = hidden ? "展开" : "折叠";
    });
  }

  window._loadCatalogItem = (i) => {
    const it = (window._catalogItems || [])[i];
    if (!it) return;
    $("apiMethod").value = it.method;
    let host = "https://edith.xiaohongshu.com";
    if (it.path.indexOf("/api/sns/v10/search/notes") === 0) host = "https://so.xiaohongshu.com";
    else if (it.path.indexOf("/api/sns/v6/homefeed") === 0) host = "https://rec.xiaohongshu.com";
    let url = host + it.path;
    if (it.query_keys && it.query_keys.length) {
      url += "?" + it.query_keys.map((k) => `${encodeURIComponent(k)}=`).join("&");
    }
    $("apiUrl").value = url;
    if (it.field_keys && it.field_keys.length) {
      $("apiContentType").value = "application/x-www-form-urlencoded";
      $("apiBody").value = it.field_keys.map((k) => `${encodeURIComponent(k)}=`).join("&");
    } else if (it.has_body) {
      $("apiContentType").value = "application/json; charset=utf-8";
      $("apiBody").value = "{}";
    } else {
      $("apiBody").value = "";
    }
    syncUrlToQueryRows();
    const schBody = $("apiSchemaBody");
    if (schBody && schBody.classList.contains("hidden")) {
      schBody.classList.remove("hidden");
      if ($("btnToggleSchema")) $("btnToggleSchema").textContent = "折叠";
    }
    if (window._loadEndpointSchema) window._loadEndpointSchema(it.method, it.path);
    toast(`已载入 APK 声明：${it.method} ${it.path}`);
  };

  $("btnCatalogSearch").addEventListener("click", () => searchCatalog($("catalogSearch").value.trim()));
  $("catalogSearch").addEventListener("keydown", (e) => {
    if (e.key === "Enter") searchCatalog($("catalogSearch").value.trim());
  });
  if ($("catalogMapSource")) {
    $("catalogMapSource").addEventListener("change", () => searchCatalog($("catalogSearch").value.trim()));
  }

  function updateReqAdvSummary() {
    const box = $("reqAdvSummary");
    if (!box) return;
    const pills = [];
    const pxMode = $("apiProxyMode") ? $("apiProxyMode").value : "auto";
    if (pxMode === "direct") {
      pills.push('<span class="pill pill-muted">代理: 强制直连</span>');
    } else if (pxMode === "saved") {
      const pid = $("apiSavedProxySelect") ? $("apiSavedProxySelect").value : "";
      const p = (state.proxies || []).find((x) => x.id === pid);
      pills.push(`<span class="pill pill-info">代理池: ${p ? esc(p.name) : "待选择"}</span>`);
    } else if (pxMode === "custom") {
      const cv = ($("apiCustomProxy") ? $("apiCustomProxy").value.trim() : "");
      pills.push(`<span class="pill pill-info">代理: ${cv ? "自定义" : "待填写"}</span>`);
    } else {
      const selName = $("apiSessionSelect") ? $("apiSessionSelect").value : "";
      const s = (state.overview?.sessions || []).find((x) => x.name === selName);
      pills.push(s && s.has_proxy
        ? `<span class="pill pill-info" title="${esc(s.proxy_masked)}">代理: 跟随会话</span>`
        : '<span class="pill pill-muted">代理: 直连</span>');
    }
    const imp = $("apiImpersonate") ? $("apiImpersonate").value : "";
    if (imp) pills.push(`<span class="pill pill-info">TLS: ${esc(imp)}</span>`);
    const fp = fpModeOf("apiFingerprintMode");
    if (fp) pills.push(`<span class="pill ${fp === "diverse" ? "pill-info" : "pill-ok"}">指纹: ${esc(fp)}</span>`);
    const tt = $("callTtPolicy") ? $("callTtPolicy").value : "auto";
    pills.push(`<span class="pill ${tt === "off" ? "pill-warn" : "pill-muted"}">xy-tt: ${esc(tt)}</span>`);
    const ck = $("callCookiePolicy") ? $("callCookiePolicy").value : "session";
    if (ck !== "session") pills.push(`<span class="pill pill-muted">cookie: ${esc(ck)}</span>`);
    if ($("apiAutoCluster") && $("apiAutoCluster").checked) {
      pills.push('<span class="pill pill-ok">自动切簇</span>');
    }
    box.innerHTML = pills.join("");
  }

  if ($("btnToggleReqAdvanced")) {
    $("btnToggleReqAdvanced").addEventListener("click", () => {
      const panel = $("reqAdvancedPanel");
      if (!panel) return;
      const hidden = panel.classList.toggle("hidden");
      $("btnToggleReqAdvanced").textContent = hidden ? "高级参数 ▾" : "收起高级参数 ▴";
    });
  }

  for (const advId of ["apiSessionSelect", "apiProxyMode", "apiCustomProxy", "apiSavedProxySelect", "apiImpersonate", "apiFingerprintMode", "callTtPolicy", "callCookiePolicy", "apiAutoCluster", "apiSkipTt", "callAuthPathsRewrite"]) {
    const el = $(advId);
    if (!el) continue;
    el.addEventListener("change", updateReqAdvSummary);
    if (el.tagName === "INPUT" && el.type === "text") el.addEventListener("input", updateReqAdvSummary);
  }

  $("apiSessionSelect").addEventListener("change", updateApiProxyHint);
  $("apiProxyMode").addEventListener("change", updateApiProxyHint);
  $("apiCustomProxy").addEventListener("input", updateApiProxyHint);
  if ($("apiSavedProxySelect")) $("apiSavedProxySelect").addEventListener("change", updateApiProxyHint);

  $("btnTestApiProxy").addEventListener("click", async () => {
    const btn = $("btnTestApiProxy");
    const mode = $("apiProxyMode").value;
    const payload = {};
    if (mode === "saved") {
      payload.proxy_id = $("apiSavedProxySelect") ? $("apiSavedProxySelect").value : "";
      if (!payload.proxy_id) return toast("请先选择代理池中的代理", "err");
    } else if (mode === "custom") {
      payload.proxy = $("apiCustomProxy").value.trim();
      if (!payload.proxy) return toast("请输入临时自定义代理地址", "err");
    } else if (mode === "auto") {
      payload.session_name = $("apiSessionSelect").value;
    }
    setBusy(btn, true, "测速中…");
    try {
      const r = await api("/api/proxy/test", { method: "POST", body: payload });
      if (mode === "custom") {
        applyAutoDetectedScheme($("apiCustomProxy"), r);
        updateApiProxyHint();
      }
      toast(formatProxyTestResult(r) + (r.auto_detected_socks ? "（已自动补全 socks5h://）" : ""), r.ok ? "ok" : "err");
    } finally {
      setBusy(btn, false);
    }
  });

  function syncCallTtPolicyFromSkipTt() {
    const skip = $("apiSkipTt");
    const tt = $("callTtPolicy");
    if (!skip || !tt) return;
    if (skip.checked) tt.value = "off";
    else if (tt.value === "off") tt.value = "auto";
  }

  function syncSkipTtFromCallTtPolicy() {
    const skip = $("apiSkipTt");
    const tt = $("callTtPolicy");
    if (!skip || !tt) return;
    skip.checked = tt.value === "off";
  }

  if ($("apiSkipTt")) $("apiSkipTt").addEventListener("change", syncCallTtPolicyFromSkipTt);
  if ($("callTtPolicy")) $("callTtPolicy").addEventListener("change", syncSkipTtFromCallTtPolicy);

  function formatBytesShort(n) {
    const b = Number(n || 0);
    if (!Number.isFinite(b) || b <= 0) return "0 B";
    if (b >= 1024 * 1024) return (b / (1024 * 1024)).toFixed(2) + " MB";
    if (b >= 1024) return (b / 1024).toFixed(1) + " KB";
    return `${Math.round(b)} B`;
  }

  function formatCacheAge(sec) {
    if (window.XhsResponseVisualizer && window.XhsResponseVisualizer.formatAgeShort) {
      return window.XhsResponseVisualizer.formatAgeShort(sec);
    }
    const s = Math.max(0, Number(sec || 0));
    if (s < 60) return "刚刚";
    if (s < 3600) return `${Math.floor(s / 60)}分钟前`;
    return `${Math.floor(s / 3600)}小时前`;
  }

  async function runApiCall(dryRun, opts) {
    const o = opts || {};
    const forceRefresh = Boolean(o.forceRefresh);
    const useCache = !dryRun && !forceRefresh && (
      o.useCache !== undefined
        ? Boolean(o.useCache)
        : ($("apiUseCache") ? $("apiUseCache").checked : true)
    );
    const btn = dryRun
      ? $("btnApiDryRun")
      : (forceRefresh ? ($("btnApiForceRefresh") || $("btnApiSend")) : $("btnApiSend"));
    setBusy(btn, true, dryRun ? "签算中…" : (forceRefresh ? "拉取最新…" : "请求中…"));
    try {
      const proxyMode = $("apiProxyMode").value;
      const callBody = {
        method: $("apiMethod").value,
        url: $("apiUrl").value.trim(),
        body: $("apiBody").value,
        content_type: $("apiContentType").value,
        sign_mode: $("apiSignMode").value,
        session_name: $("apiSessionSelect").value,
        proxy_mode: proxyMode,
        proxy: proxyMode === "custom" ? $("apiCustomProxy").value.trim() : "",
        proxy_id: proxyMode === "saved" && $("apiSavedProxySelect") ? $("apiSavedProxySelect").value : "",
        skip_tt: $("apiSkipTt").checked,
        tt_policy: $("callTtPolicy") ? $("callTtPolicy").value : "auto",
        cookie_policy: $("callCookiePolicy") ? $("callCookiePolicy").value : "session",
        auth_paths_rewrite: $("callAuthPathsRewrite") ? $("callAuthPathsRewrite").checked : true,
        auto_cluster_host: $("apiAutoCluster").checked,
        impersonate: $("apiImpersonate").value,
        headers: collectHeaders(),
        dry_run: dryRun,
        use_cache: useCache,
        force_refresh: forceRefresh,
        save_cache: !dryRun,
      };
      const apiFp = fpModeOf("apiFingerprintMode");
      if (apiFp) callBody.fingerprint_mode = apiFp;
      const r = await api("/api/xhs/call", { method: "POST", body: callBody });
      renderApiResponse(r, { replaceCurrent: Boolean(o.replaceCurrent || forceRefresh) });
      if (r && r.cache && (r.cache.saved || r.cache.hit)) {
        loadCacheList();
      }
      await loadLogs();
    } finally {
      setBusy(btn, false);
    }
  }

  function _makeSearchId() {
    return "2" + Date.now().toString(36) + Math.random().toString(36).slice(2, 10);
  }

  function _chainRequest(method, url, note, opts) {
    saveCurrentNavUiState();
    $("apiMethod").value = method || "GET";
    $("apiUrl").value = url;
    if (method === "GET") $("apiBody").value = "";
    syncUrlToQueryRows();
    if (note) toast(note);
    runApiCall(false, opts || {});
  }

  function saveCurrentNavUiState() {
    if (state.respNavIndex < 0 || state.respNavIndex >= state.respNavStack.length) return;
    if (window.XhsResponseVisualizer && window.XhsResponseVisualizer.getUiState) {
      state.respNavStack[state.respNavIndex].uiState = window.XhsResponseVisualizer.getUiState();
    }
  }

  function deriveNavLabel(respObj, model, urlStr) {
    if (respObj && respObj.dry_run) {
      try {
        const seg = new URL(urlStr || "https://edith.xiaohongshu.com/").pathname.split("/").filter(Boolean).pop();
        return `试算·${seg || "请求"}`;
      } catch {
        return "仅试算";
      }
    }
    if (model && model.kind === "note_feed") {
      try {
        const kw = new URL(urlStr || "https://edith.xiaohongshu.com/").searchParams.get("keyword");
        if (kw) return `搜索·${kw.slice(0, 10)} (${model.notes.length})`;
      } catch {}
      return `推荐流 (${model.notes.length}篇)`;
    }
    if (model && model.kind === "note_detail") {
      const t = (model.notes && model.notes[0] && model.notes[0].title) || "笔记";
      return `详情·${t.slice(0, 12)}${t.length > 12 ? "…" : ""}`;
    }
    if (model && model.kind === "comment_list") {
      return `${model.isSubComments ? "二级评论" : "评论"} (${model.comments.length}条)`;
    }
    if (model && model.kind === "user_profile") {
      const nick = (model.profile && model.profile.nickname) || "用户";
      return `用户·${nick.slice(0, 10)}`;
    }
    if (model && model.kind === "user_list") {
      return `找人 (${model.users.length}人)`;
    }
    if (respObj && respObj.local_preview) return "本地预览";
    try {
      const segs = new URL(urlStr || "https://edith.xiaohongshu.com/").pathname.split("/").filter(Boolean);
      return segs.slice(-2).join("/") || "响应";
    } catch {
      return "响应";
    }
  }

  function renderBreadcrumbBar() {
    const bar = $("respBreadcrumbBar");
    const trail = $("respBreadcrumbTrail");
    const back = $("btnRespNavBack");
    const fwd = $("btnRespNavForward");
    if (!bar || !trail) return;
    const stack = state.respNavStack || [];
    if (!stack.length) {
      bar.classList.add("hidden");
      return;
    }
    bar.classList.remove("hidden");

    const curIdx = state.respNavIndex;
    const prevSnap = curIdx > 0 ? stack[curIdx - 1] : null;
    const nextSnap = curIdx >= 0 && curIdx < stack.length - 1 ? stack[curIdx + 1] : null;

    if (back) {
      back.disabled = !prevSnap;
      back.textContent = prevSnap ? `← 返回 ${prevSnap.label.slice(0, 12)}` : "← 返回";
      back.title = prevSnap ? `返回上一步：${prevSnap.label} (Alt+←)` : "已在起点，无上一页";
    }
    if (fwd) {
      if (nextSnap) {
        fwd.classList.remove("hidden");
        fwd.disabled = false;
        fwd.textContent = `${nextSnap.label.slice(0, 10)} →`;
        fwd.title = `前进到：${nextSnap.label} (Alt+→)`;
      } else {
        fwd.classList.add("hidden");
      }
    }

    trail.innerHTML = stack
      .map((s, idx) => {
        const isCur = idx === curIdx;
        const icon = s.fromCache ? "⚡" : (s.resp && s.resp.local_preview ? "📄" : "");
        const sep = idx > 0 ? '<span class="resp-crumb-sep">›</span>' : "";
        return `${sep}<button type="button" class="resp-crumb ${isCur ? "active" : ""}" data-nav-idx="${idx}" title="${esc(s.url || s.label)}">${icon ? `<span class="resp-crumb-ico">${icon}</span>` : ""}<span>${esc(s.label)}</span></button>`;
      })
      .join("");

    trail.querySelectorAll("[data-nav-idx]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const idx = Number(btn.dataset.navIdx);
        if (idx !== state.respNavIndex) navigateToRespSnapshot(idx);
      });
    });

    const activeCrumb = trail.querySelector(".resp-crumb.active");
    if (activeCrumb) {
      try { activeCrumb.scrollIntoView({ behavior: "smooth", block: "nearest", inline: "center" }); } catch {}
    }
  }

  function navigateToRespSnapshot(targetIdx) {
    const stack = state.respNavStack || [];
    if (targetIdx < 0 || targetIdx >= stack.length) return;
    saveCurrentNavUiState();
    state.respNavIndex = targetIdx;
    const snap = stack[targetIdx];
    // Sync Request Builder so URL bar always matches the viewed snapshot
    if (snap.url && !snap.url.startsWith("local://")) {
      if (snap.method && $("apiMethod")) $("apiMethod").value = snap.method;
      if ($("apiUrl")) $("apiUrl").value = snap.url;
      if (snap.body !== undefined && $("apiBody")) $("apiBody").value = snap.body;
      syncUrlToQueryRows();
    }
    renderBreadcrumbBar();
    renderApiResponse(snap.resp, {
      fromNav: true,
      urlOverride: snap.url,
      uiState: snap.uiState || null,
    });
  }

  function pushRespNavSnapshot(respObj, urlStr, model, opts) {
    const o = opts || {};
    const label = deriveNavLabel(respObj, model, urlStr);
    const snap = {
      resp: respObj,
      method: respObj.method || ($("apiMethod") ? $("apiMethod").value : "GET"),
      url: urlStr || "",
      body: ($("apiBody") ? $("apiBody").value : ""),
      label,
      kind: (model && model.kind) || "generic",
      fromCache: Boolean(respObj.cache && respObj.cache.hit),
      uiState: null,
    };
    if (o.replaceCurrent && state.respNavIndex >= 0 && state.respNavIndex < state.respNavStack.length) {
      snap.uiState = state.respNavStack[state.respNavIndex].uiState || null;
      state.respNavStack[state.respNavIndex] = snap;
    } else {
      if (state.respNavIndex < state.respNavStack.length - 1) {
        state.respNavStack = state.respNavStack.slice(0, state.respNavIndex + 1);
      }
      state.respNavStack.push(snap);
      if (state.respNavStack.length > 24) state.respNavStack.shift();
      state.respNavIndex = state.respNavStack.length - 1;
    }
    renderBreadcrumbBar();
  }

  if ($("btnRespNavBack")) {
    $("btnRespNavBack").addEventListener("click", () => {
      if (state.respNavIndex > 0) navigateToRespSnapshot(state.respNavIndex - 1);
    });
  }
  if ($("btnRespNavForward")) {
    $("btnRespNavForward").addEventListener("click", () => {
      if (state.respNavIndex < state.respNavStack.length - 1) navigateToRespSnapshot(state.respNavIndex + 1);
    });
  }
  if ($("btnRespNavClear")) {
    $("btnRespNavClear").addEventListener("click", () => {
      state.respNavStack = [];
      state.respNavIndex = -1;
      renderBreadcrumbBar();
      toast("已清空浏览轨迹");
    });
  }

  // Alt+Left / Alt+Right keyboard navigation on Playground tab
  document.addEventListener("keydown", (e) => {
    const pg = $("tab-playground");
    if (!pg || !pg.classList.contains("active")) return;
    if (e.altKey && e.key === "ArrowLeft" && state.respNavIndex > 0) {
      e.preventDefault();
      navigateToRespSnapshot(state.respNavIndex - 1);
    } else if (e.altKey && e.key === "ArrowRight" && state.respNavIndex < state.respNavStack.length - 1) {
      e.preventDefault();
      navigateToRespSnapshot(state.respNavIndex + 1);
    }
  });

  // ---------------- SQLite Cache Banner, Batch Hints & Sidebar Library ----------------
  function renderCacheBanner(r, effUrl) {
    const banner = $("apiCacheBanner");
    if (!banner) return;
    if (!r || !r.ok || r.dry_run) {
      banner.classList.add("hidden");
      banner.innerHTML = "";
      return;
    }
    const c = r.cache && typeof r.cache === "object" ? r.cache : null;
    if (c && c.hit) {
      const ageTxt = formatCacheAge(c.age_seconds);
      banner.className = "cache-banner cache-banner-hit";
      banner.innerHTML = `
        <div class="cache-banner-text">
          <span class="pill pill-ok">⚡ SQLite 本地缓存命中</span>
          <span>数据更新于 <strong>${esc(ageTxt)}</strong> · 累计命中 ${esc(c.hit_count || 1)} 次 · 本次零网络请求</span>
        </div>
        <div class="btn-row">
          <button type="button" class="btn btn-primary btn-xs" id="btnBannerForceRefresh">↻ 重新获取最新数据</button>
          <button type="button" class="btn btn-ghost btn-xs" id="btnBannerDeleteCache" data-cache-key="${esc(c.cache_key || "")}">删除缓存</button>
        </div>`;
    } else if (c && c.saved) {
      banner.className = "cache-banner cache-banner-saved";
      banner.innerHTML = `
        <div class="cache-banner-text">
          <span class="pill pill-info">${c.refreshed ? "↻ 已刷新最新数据" : "✓ 已实时拉取并入库"}</span>
          <span>已持久化到本地 SQLite 数据库（${esc(formatBytesShort(c.size_bytes || r.size_bytes))}），后续查看将秒开</span>
        </div>
        <div class="btn-row">
          <button type="button" class="btn btn-secondary btn-xs" id="btnBannerForceRefresh">↻ 重新获取最新</button>
          <button type="button" class="btn btn-ghost btn-xs" id="btnBannerDeleteCache" data-cache-key="${esc(c.cache_key || "")}">移出缓存</button>
        </div>`;
    } else if (r.local_preview) {
      banner.className = "cache-banner cache-banner-preview";
      banner.innerHTML = `
        <div class="cache-banner-text">
          <span class="pill pill-muted">📄 离线预览</span>
          <span>当前为本地导入的 JSON 预览，可一键存入 SQLite 本地库方便随时回顾</span>
        </div>
        <div class="btn-row">
          <button type="button" class="btn btn-secondary btn-xs" id="btnBannerSaveManual">💾 存入本地库</button>
        </div>`;
    } else {
      banner.classList.add("hidden");
      banner.innerHTML = "";
      return;
    }

    const refBtn = $("btnBannerForceRefresh");
    if (refBtn) {
      refBtn.addEventListener("click", () => {
        if (effUrl && !effUrl.startsWith("local://")) {
          if (r.method && $("apiMethod")) $("apiMethod").value = r.method;
          $("apiUrl").value = effUrl;
          syncUrlToQueryRows();
        }
        runApiCall(false, { forceRefresh: true, replaceCurrent: true });
      });
    }
    const delBtn = $("btnBannerDeleteCache");
    if (delBtn) {
      delBtn.addEventListener("click", async () => {
        const key = delBtn.dataset.cacheKey;
        if (!key) return;
        const dr = await api(`/api/cache/item?key=${encodeURIComponent(key)}`, { method: "DELETE" });
        if (dr.ok) {
          toast("已删除该条本地缓存");
          banner.classList.add("hidden");
          loadCacheList();
        }
      });
    }
    const saveBtn = $("btnBannerSaveManual");
    if (saveBtn) {
      saveBtn.addEventListener("click", async () => {
        if (!state.lastJsonObj || typeof state.lastJsonObj !== "object") return;
        setBusy(saveBtn, true, "保存中…");
        try {
          const sr = await api("/api/cache/save_manual", {
            method: "POST",
            body: { json: state.lastJsonObj, url: effUrl || "local://preview" },
          });
          if (sr.ok) {
            toast(`已持久化到本地 SQLite 库：${sr.cache?.title || sr.cache?.cache_key}`);
            if (state.lastApiResp) {
              state.lastApiResp.cache = sr.cache;
              renderCacheBanner(state.lastApiResp, effUrl);
            }
            loadCacheList();
          } else {
            toast(sr.error || "保存失败", "err");
          }
        } finally {
          setBusy(saveBtn, false);
        }
      });
    }
  }

  async function hydrateVisualCacheHints(model) {
    if (!model || !window.XhsResponseVisualizer || !window.XhsResponseVisualizer.setCacheHints) return;
    const noteIds = new Set();
    const userIds = new Set();
    if (Array.isArray(model.notes)) {
      model.notes.forEach((n) => {
        if (n && n.id) noteIds.add(String(n.id));
        if (n && n.user && n.user.id) userIds.add(String(n.user.id));
      });
    }
    if (Array.isArray(model.comments)) {
      model.comments.forEach((c) => {
        if (c && c.user && c.user.id) userIds.add(String(c.user.id));
      });
    }
    if (Array.isArray(model.users)) {
      model.users.forEach((u) => {
        if (u && u.id) userIds.add(String(u.id));
      });
    }
    if (!noteIds.size && !userIds.size) return;
    try {
      const res = await api("/api/cache/lookup_batch", {
        method: "POST",
        body: { note_ids: Array.from(noteIds), user_ids: Array.from(userIds) },
      });
      if (res && res.ok) {
        window.XhsResponseVisualizer.setCacheHints(res);
      }
    } catch {}
  }

  const CACHE_TYPE_LABELS = {
    note_detail: ["详情", "pill-ok"],
    note_feed: ["笔记流", "pill-info"],
    comment_list: ["评论", "pill-warn"],
    sub_comments: ["子评", "pill-warn"],
    user_info: ["用户", "pill-info"],
    user_profile: ["主页", "pill-info"],
    user_list: ["找人", "pill-info"],
    generic: ["接口", "pill-muted"],
  };

  async function loadCacheList() {
    const qs = new URLSearchParams({
      q: state.cacheQuery || "",
      entity_type: state.cacheFilter || "all",
      limit: "80",
    });
    try {
      const r = await api(`/api/cache/list?${qs.toString()}`);
      if (!r || !r.ok) return;
      state.cacheItems = r.items || [];
      if ($("cacheCountBadge")) $("cacheCountBadge").textContent = String(r.total_count || 0);
      if ($("cacheStatsLine")) {
        $("cacheStatsLine").textContent = `SQLite 共 ${r.total_count || 0} 条 · ${formatBytesShort(r.total_bytes || 0)}`;
      }
      const listEl = $("cacheList");
      if (!listEl) return;
      if (!state.cacheItems.length) {
        listEl.innerHTML = '<div class="empty-tip">暂无持久化缓存。发送接口请求后，成功的笔记流/详情/评论/用户数据会自动存入本地 SQLite。</div>';
        return;
      }
      listEl.innerHTML = state.cacheItems
        .map((it, idx) => {
          const [tLbl, tCls] = CACHE_TYPE_LABELS[it.entity_type] || ["数据", "pill-muted"];
          const thumbHtml = it.cover_url && window.XhsResponseVisualizer
            ? (() => {
                const im = window.XhsResponseVisualizer.normalizeImageObject({ url: it.cover_url }, currentMediaContext());
                if (!im) return "";
                const fb = esc(JSON.stringify(im.fallbacks || []));
                return `<img class="cache-thumb" src="${esc(im.primary)}" referrerpolicy="no-referrer" loading="lazy" data-fallbacks="${fb}" data-fb-idx="0" onerror="window.XhsResponseVisualizer._onImgError(this)" alt="" />`;
              })()
            : "";
          return `
            <div class="cache-item" data-cache-idx="${idx}">
              ${thumbHtml}
              <div class="cache-item-body">
                <div class="cache-item-top">
                  <span class="pill ${tCls}">${esc(tLbl)}</span>
                  <span class="cache-item-title" title="${esc(it.title)}">${esc(it.title)}</span>
                </div>
                <div class="cache-item-sub">
                  <span>${esc(formatCacheAge(it.age_seconds))}</span>
                  ${it.author_name ? `<span>· ${esc(it.author_name)}</span>` : ""}
                  <span>· 命中 ${esc(it.hit_count)}</span>
                </div>
              </div>
              <div class="cache-item-ops">
                <button type="button" class="btn btn-ghost btn-xs" data-cache-refresh="${idx}" title="重新请求服务端拉取最新数据">↻</button>
                <button type="button" class="btn btn-ghost btn-xs" data-cache-del="${idx}" title="删除该条缓存">×</button>
              </div>
            </div>`;
        })
        .join("");

      listEl.querySelectorAll(".cache-item").forEach((card) => {
        card.addEventListener("click", (e) => {
          if (e.target.closest("button")) return;
          const it = state.cacheItems[Number(card.dataset.cacheIdx)];
          if (it) openCachedItem(it.cache_key);
        });
      });
      listEl.querySelectorAll("[data-cache-refresh]").forEach((btn) => {
        btn.addEventListener("click", (e) => {
          e.stopPropagation();
          const it = state.cacheItems[Number(btn.dataset.cacheRefresh)];
          if (!it || !it.url || it.url.startsWith("local://")) return toast("本地预览条目无远程接口地址", "err");
          _chainRequest(it.method || "GET", it.url, `强制刷新最新数据：${it.title}`, { forceRefresh: true });
        });
      });
      listEl.querySelectorAll("[data-cache-del]").forEach((btn) => {
        btn.addEventListener("click", async (e) => {
          e.stopPropagation();
          const it = state.cacheItems[Number(btn.dataset.cacheDel)];
          if (!it) return;
          const dr = await api(`/api/cache/item?key=${encodeURIComponent(it.cache_key)}`, { method: "DELETE" });
          if (dr.ok) {
            toast(`已删除缓存：${it.title}`);
            loadCacheList();
          }
        });
      });
    } catch {}
  }

  async function openCachedItem(cacheKey) {
    const r = await api(`/api/cache/item?key=${encodeURIComponent(cacheKey)}`);
    if (!r || !r.ok) return toast((r && r.error) || "读取缓存失败", "err");
    if (r.url && !r.url.startsWith("local://")) {
      $("apiMethod").value = r.method || "GET";
      $("apiUrl").value = r.url;
      syncUrlToQueryRows();
    }
    renderApiResponse(r, { urlOverride: r.url });
    loadCacheList();
    toast(`⚡ 已从本地库秒开：${r.cache?.title || cacheKey}`);
  }

  if ($("cacheSearch")) {
    $("cacheSearch").addEventListener("input", (e) => {
      state.cacheQuery = e.target.value;
      loadCacheList();
    });
  }
  if ($("btnCacheRefresh")) $("btnCacheRefresh").addEventListener("click", () => loadCacheList());
  if ($("btnCacheClear")) {
    $("btnCacheClear").addEventListener("click", async () => {
      if (!confirm("确定清空当前本地 SQLite 缓存库吗？")) return;
      const r = await api("/api/cache/clear", { method: "POST", body: {} });
      if (r && r.ok) {
        toast(`已清空 ${r.deleted || 0} 条本地缓存`);
        loadCacheList();
      }
    });
  }
  document.querySelectorAll("[data-cache-filter]").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll("[data-cache-filter]").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      state.cacheFilter = btn.dataset.cacheFilter || "all";
      loadCacheList();
    });
  });

  function currentMediaContext() {
    return {
      url: ($("apiUrl") ? $("apiUrl").value.trim() : ""),
      sessionName: ($("apiSessionSelect") ? $("apiSessionSelect").value : ""),
      proxyMode: ($("apiProxyMode") ? $("apiProxyMode").value : "auto"),
      customProxy: ($("apiCustomProxy") ? $("apiCustomProxy").value.trim() : ""),
    };
  }

  function renderJsonPanel() {
    const treeEl = $("apiRespJsonTree");
    const preEl = $("apiRespJson");
    const cntEl = $("jsonSearchCount");
    const q = ($("jsonSearchInput") ? $("jsonSearchInput").value.trim() : "");
    const obj = state.lastJsonObj;
    const isTree = state.jsonViewMode === "tree" && obj !== null && obj !== undefined && typeof obj === "object";

    if ($("btnJsonTreeMode")) $("btnJsonTreeMode").classList.toggle("active", state.jsonViewMode === "tree");
    if ($("btnJsonPlainMode")) $("btnJsonPlainMode").classList.toggle("active", state.jsonViewMode !== "tree");
    if ($("btnJsonExpandAll")) $("btnJsonExpandAll").classList.toggle("hidden", !isTree);
    if ($("btnJsonCollapseAll")) $("btnJsonCollapseAll").classList.toggle("hidden", !isTree);

    if (treeEl) treeEl.classList.toggle("hidden", !isTree);
    if (preEl) preEl.classList.toggle("hidden", isTree);

    if (isTree && treeEl && window.XhsResponseVisualizer) {
      treeEl.innerHTML = window.XhsResponseVisualizer.renderJsonTreeHtml(obj, {
        search: q,
        expandDepth: q ? 6 : 2,
        ctx: currentMediaContext(),
      });
      const marks = treeEl.querySelectorAll(".jtree-mark");
      if (cntEl) cntEl.textContent = q ? `命中 ${marks.length} 处` : "";
      treeEl.querySelectorAll("[data-copy-path]").forEach((node) => {
        node.addEventListener("click", (e) => {
          e.stopPropagation();
          copyText(node.dataset.copyPath, `已复制路径：${node.dataset.copyPath}`);
        });
      });
      treeEl.querySelectorAll('[data-action="preview-url"]').forEach((btn) => {
        btn.addEventListener("click", (e) => {
          e.stopPropagation();
          const im = window.XhsResponseVisualizer.normalizeImageObject(
            { url: btn.dataset.url, original: btn.dataset.orig },
            currentMediaContext()
          );
          if (im) window.XhsResponseVisualizer.openLightbox([{ img: im, title: btn.dataset.path || "图片预览", path: btn.dataset.path }], 0);
        });
      });
    } else if (preEl) {
      const fullTxt = preEl.dataset.rawFormatted ?? preEl.textContent ?? "";
      if (q) {
        const lower = fullTxt.toLowerCase();
        const needle = q.toLowerCase();
        let hits = 0;
        let idx = lower.indexOf(needle);
        while (idx !== -1) {
          hits += 1;
          idx = lower.indexOf(needle, idx + needle.length);
        }
        if (cntEl) cntEl.textContent = `命中 ${hits} 处`;
      } else if (cntEl) {
        cntEl.textContent = "";
      }
    }
  }

  if ($("btnJsonTreeMode")) {
    $("btnJsonTreeMode").addEventListener("click", () => {
      state.jsonViewMode = "tree";
      renderJsonPanel();
    });
  }
  if ($("btnJsonPlainMode")) {
    $("btnJsonPlainMode").addEventListener("click", () => {
      state.jsonViewMode = "plain";
      renderJsonPanel();
    });
  }
  if ($("btnJsonExpandAll")) {
    $("btnJsonExpandAll").addEventListener("click", () => {
      const treeEl = $("apiRespJsonTree");
      if (treeEl) treeEl.querySelectorAll(".jtree-branch").forEach((d) => { d.open = true; });
    });
  }
  if ($("btnJsonCollapseAll")) {
    $("btnJsonCollapseAll").addEventListener("click", () => {
      const treeEl = $("apiRespJsonTree");
      if (treeEl) {
        treeEl.querySelectorAll(".jtree-branch").forEach((d, idx) => { d.open = idx === 0; });
      }
    });
  }
  if ($("jsonSearchInput")) {
    $("jsonSearchInput").addEventListener("input", () => renderJsonPanel());
  }

  function renderApiResponse(r, opts) {
    const o = opts || {};
    // Capture the previous step's visualizer state BEFORE rendering overwrites visState
    if (!o.fromNav && !o.replaceCurrent) saveCurrentNavUiState();
    state.lastApiResp = r;
    const meta = $("apiRespMeta");
    const pills = [];
    if (!r.ok) {
      pills.push('<span class="pill pill-err">ERROR</span>');
      meta.innerHTML = pills.join("");
    renderCacheBanner(r, effUrl);
      const errTxt = JSON.stringify(r, null, 2);
      $("apiRespJson").textContent = errTxt;
      $("apiRespJson").dataset.rawFormatted = errTxt;
      state.lastJsonObj = r;
      renderJsonPanel();
      if ($("apiRespVisual")) {
        $("apiRespVisual").innerHTML = `<div class="vis-empty"><div class="vis-empty-icon">⚠</div><div>${esc(r.error || "接口调用失败")}</div></div>`;
      }
      toast(r.error || "调用失败", "err");
      return;
    }

    const effUrl = o.urlOverride || r.url || ($("apiUrl") ? $("apiUrl").value.trim() : "");

    if (r.local_preview) {
      pills.push('<span class="pill pill-info">本地 JSON 可视化预览</span>');
    } else if (r.cache && r.cache.hit) {
      pills.push('<span class="pill pill-ok">⚡ SQLite 缓存命中</span>');
      pills.push(`<span class="pill pill-muted">${r.total_ms || 1}ms</span>`);
      pills.push(`<span class="pill pill-muted">${formatBytesShort(r.size_bytes || 0)}</span>`);
    } else if (r.dry_run) {
      pills.push('<span class="pill pill-info">DRY-RUN 仅签名</span>');
      pills.push(`<span class="pill pill-muted">签名 ${r.sign_ms}ms</span>`);
    } else {
      const jObj = r.json && typeof r.json === "object" ? r.json : null;
      const bizFail = Boolean(jObj && (jObj.success === false || (jObj.code !== undefined && jObj.code !== 0)));
      if (r.decoy_406) pills.push(`<span class="pill pill-err">HTTP ${r.status}</span>`);
      else if (r.status === 200 && bizFail) pills.push(`<span class="pill pill-warn">HTTP 200 · 业务失败 (${esc(jObj.code ?? "err")})</span>`);
      else if (r.status === 200) pills.push('<span class="pill pill-ok">HTTP 200</span>');
      else pills.push(`<span class="pill pill-err">HTTP ${r.status}</span>`);
      if (r.decoy_406) pills.push('<span class="pill pill-err">406 网关风控假成功</span>');
      const vt = r.response_headers && r.response_headers.verifytype;
      if (r.status === 461 || vt) pills.push(`<span class="pill pill-warn">461 风控/验证 (verifytype=${esc(vt || "?")})</span>`);
      pills.push(`<span class="pill pill-muted">${r.total_ms}ms (签名 ${r.sign_ms}ms)</span>`);
      pills.push(`<span class="pill pill-muted">${formatBytesShort(r.size_bytes || 0)}</span>`);
    }
    if (r.oracle?.shield_source) pills.push(`<span class="pill pill-muted">shield:${esc(r.oracle.shield_source)}</span>`);
    const apiFpEcho = r.fingerprint_mode || (r.oracle && r.oracle.fingerprint_mode) || "";
    if (apiFpEcho) {
      pills.push(`<span class="pill ${apiFpEcho === "diverse" ? "pill-info" : "pill-ok"}">指纹: ${esc(fpModeLabel(apiFpEcho))}</span>`);
    }
    if (r.oracle?.x_mini_keys?.length) pills.push(`<span class="pill pill-ok">x-mini:${r.oracle.x_mini_keys.length}</span>`);
    if (r.oracle?.cluster) {
      const rw = r.oracle.host_rewritten ? "→rnote" : "";
      pills.push(`<span class="pill pill-info">${esc(r.oracle.cluster.toUpperCase())}${rw}</span>`);
    }
    if (r.oracle?.tt_note && r.oracle.tt_note !== "not_needed") {
      pills.push(`<span class="pill ${r.oracle.xy_tt_used ? "pill-ok" : "pill-muted"}">tt:${esc(r.oracle.tt_note)}</span>`);
    }
    if (r.oracle?.impersonate) pills.push(`<span class="pill pill-info">TLS:${esc(r.oracle.impersonate)}</span>`);
    if (r.proxy) {
      pills.push(r.proxy.active
        ? `<span class="pill pill-info" title="${esc(r.proxy.source || "")}">代理: ${esc(r.proxy.masked)}</span>`
        : '<span class="pill pill-muted">直连</span>');
    }
    meta.innerHTML = pills.join("");
    renderCacheBanner(r, effUrl);

    let visualSource = null;
    if (r.dry_run) {
      const dryObj = { proxy: r.proxy, oracle: r.oracle, pack_src: r.pack_src, request_headers: r.request_headers };
      const dryTxt = JSON.stringify(dryObj, null, 2);
      $("apiRespJson").textContent = dryTxt;
      $("apiRespJson").dataset.rawFormatted = dryTxt;
      $("apiRespRaw").textContent = "";
      state.lastJsonObj = dryObj;
      visualSource = dryObj;
    } else {
      const formatted = r.json !== null && r.json !== undefined
        ? JSON.stringify(r.json, null, 2)
        : (r.raw_text || "(empty)");
      $("apiRespJson").textContent = formatted;
      $("apiRespJson").dataset.rawFormatted = formatted;
      $("apiRespRaw").textContent = r.raw_text || "";
      state.lastJsonObj = r.json !== null && r.json !== undefined ? r.json : null;
      visualSource = state.lastJsonObj;
    }
    $("apiRespReqHeaders").textContent = JSON.stringify(r.request_headers || {}, null, 2);
    $("apiRespRespHeaders").textContent = JSON.stringify(r.response_headers || {}, null, 2);
    if ($("jsonSearchInput")) $("jsonSearchInput").value = "";
    renderJsonPanel();

    // Render Interactive Image-Text Linkage Visualizer
    const visEl = $("apiRespVisual");
    const visBadge = $("visTabBadge");
    if (visEl && window.XhsResponseVisualizer) {
      const mediaCtx = { ...currentMediaContext(), url: effUrl };
      const model = window.XhsResponseVisualizer.render(visEl, visualSource, mediaCtx, {
        onCopy: (txt, lbl) => copyText(txt, lbl || "已复制"),
        onCallDetail: (noteId, xsec, force) => {
          if (!noteId) return toast("缺少 note_id", "err");
          let u = `https://edith.xiaohongshu.com/api/sns/v1/note/imagefeed?note_id=${encodeURIComponent(noteId)}&source=explore&page=1&num=10`;
          if (xsec) u += `&xsec_token=${encodeURIComponent(xsec)}`;
          _chainRequest("GET", u, force ? `强制拉取最新详情：${noteId}` : `拉取图文详情：${noteId}`, { forceRefresh: Boolean(force) });
        },
        onCallComments: (noteId, force) => {
          if (!noteId) return toast("缺少 note_id", "err");
          const u = `https://edith.xiaohongshu.com/api/sns/v5/note/comment/list?note_id=${encodeURIComponent(noteId)}&start=&num=20&show_priority_sub_comments=1&source=explore_feed`;
          _chainRequest("GET", u, force ? `强制拉取最新评论：${noteId}` : `拉取评论列表：${noteId}`, { forceRefresh: Boolean(force) });
        },
        onCallSubComments: (noteId, commentId, force) => {
          if (!noteId || !commentId) return toast("缺少 note_id 或 comment_id", "err");
          const u = `https://edith.xiaohongshu.com/api/sns/v3/note/comment/sub_comments?note_id=${encodeURIComponent(noteId)}&comment_id=${encodeURIComponent(commentId)}&start=&num=10&source=explore_feed`;
          _chainRequest("GET", u, force ? `强制拉取最新二级评论：${commentId}` : `拉取二级评论：${commentId}`, { forceRefresh: Boolean(force) });
        },
        onCallUser: (userId, force) => {
          if (!userId) return toast("缺少 user_id", "err");
          const u = `https://edith.xiaohongshu.com/api/sns/v3/user/info?user_id=${encodeURIComponent(userId)}`;
          _chainRequest("GET", u, force ? `强制查询最新用户资料：${userId}` : `查询用户资料：${userId}`, { forceRefresh: Boolean(force) });
        },
        onSearchTag: (tag) => {
          if (!tag) return;
          const u = `https://so.xiaohongshu.com/api/sns/v10/search/notes?keyword=${encodeURIComponent(tag)}&page=1&page_size=20&sort=general&search_id=${encodeURIComponent(_makeSearchId())}&source=explore_feed`;
          _chainRequest("GET", u, `联动搜索关键词：#${tag}`);
        },
        onNextCursor: (cursor) => {
          if (!cursor) return;
          try {
            const u = new URL($("apiUrl").value.trim());
            if (u.searchParams.has("start") || u.pathname.includes("comment")) u.searchParams.set("start", cursor);
            else u.searchParams.set("cursor", cursor);
            _chainRequest($("apiMethod").value, u.toString(), "已填入 cursor 并请求下一页");
          } catch {
            toast("无法解析当前 URL 分页参数", "err");
          }
        },
        onNextPage: () => {
          try {
            const u = new URL($("apiUrl").value.trim());
            if (u.searchParams.has("page")) {
              const nextP = (parseInt(u.searchParams.get("page") || "1", 10) || 1) + 1;
              u.searchParams.set("page", String(nextP));
              _chainRequest($("apiMethod").value, u.toString(), `请求第 ${nextP} 页`);
            } else if (u.searchParams.has("start")) {
              const curS = parseInt(u.searchParams.get("start") || "0", 10) || 0;
              const step = parseInt(u.searchParams.get("num") || "18", 10) || 18;
              u.searchParams.set("start", String(curS + step));
              _chainRequest($("apiMethod").value, u.toString(), `请求下一批 (start=${curS + step})`);
            } else {
              u.searchParams.set("page", "2");
              _chainRequest($("apiMethod").value, u.toString(), "请求第 2 页");
            }
          } catch {
            toast("无法解析当前 URL 分页参数", "err");
          }
        },
        onLocateJson: (query) => {
          switchRespTab("json");
          state.jsonViewMode = "tree";
          if ($("jsonSearchInput")) $("jsonSearchInput").value = query || "";
          renderJsonPanel();
          setTimeout(() => {
            const first = $("apiRespJsonTree") && $("apiRespJsonTree").querySelector(".jtree-mark");
            if (first) first.scrollIntoView({ behavior: "smooth", block: "center" });
          }, 50);
          toast(`已在 JSON 树中定位：${query}`);
        },
      }, o.uiState || null);

      if (!o.fromNav) pushRespNavSnapshot(r, effUrl, model, { replaceCurrent: Boolean(o.replaceCurrent) });
      hydrateVisualCacheHints(model);

      if (visBadge) {
        let badgeTxt = "";
        if (model && model.kind === "note_feed") badgeTxt = `${model.notes.length} 篇`;
        else if (model && model.kind === "note_detail") badgeTxt = `${model.notes[0]?.images.length || 0} 图`;
        else if (model && model.kind === "comment_list") badgeTxt = `${model.comments.length} 条`;
        else if (model && model.kind === "user_list") badgeTxt = `${model.users.length} 人`;
        else if (model && model.kind === "user_profile") badgeTxt = "主页";
        else if (model && model.kind === "generic_visual" && model.mediaNodes.length) badgeTxt = `${model.mediaNodes.length} 媒体`;
        if (badgeTxt) {
          visBadge.textContent = badgeTxt;
          visBadge.classList.remove("hidden");
        } else {
          visBadge.classList.add("hidden");
        }
      }

      const autoVis = !$("apiAutoVisual") || $("apiAutoVisual").checked;
      if (r.dry_run) {
        switchRespTab("json");
      } else if (autoVis && model && model.kind !== "empty") {
        switchRespTab("visual");
      }
    }
  }

  // Local JSON Preview Modal (Paste / Upload local capture to visualize offline)
  const closeJsonPreviewModal = () => {
    if ($("jsonPreviewModal")) $("jsonPreviewModal").classList.add("hidden");
  };
  if ($("btnOpenJsonPreview")) {
    $("btnOpenJsonPreview").addEventListener("click", () => {
      if ($("jsonPreviewModal")) $("jsonPreviewModal").classList.remove("hidden");
      if ($("jsonPreviewTextarea")) $("jsonPreviewTextarea").focus();
    });
  }
  if ($("btnCloseJsonPreview")) $("btnCloseJsonPreview").addEventListener("click", closeJsonPreviewModal);
  if ($("btnClearJsonPreview")) {
    $("btnClearJsonPreview").addEventListener("click", () => {
      if ($("jsonPreviewTextarea")) $("jsonPreviewTextarea").value = "";
      if ($("jsonPreviewFileInput")) $("jsonPreviewFileInput").value = "";
    });
  }
  if ($("jsonPreviewFileInput")) {
    $("jsonPreviewFileInput").addEventListener("change", (e) => {
      const f = e.target.files && e.target.files[0];
      if (!f) return;
      const reader = new FileReader();
      reader.onload = () => {
        if ($("jsonPreviewTextarea")) $("jsonPreviewTextarea").value = String(reader.result || "");
        toast(`已读取本地文件：${f.name}（点击「立即渲染可视化」查看）`);
      };
      reader.readAsText(f, "utf-8");
    });
  }
  if ($("btnApplyJsonPreview")) {
    $("btnApplyJsonPreview").addEventListener("click", () => {
      const raw = ($("jsonPreviewTextarea") ? $("jsonPreviewTextarea").value.trim() : "");
      if (!raw) return toast("请先粘贴 JSON 内容或选择本地 .json 文件", "err");
      try {
        const parsed = JSON.parse(raw);
        closeJsonPreviewModal();
        renderApiResponse({
          ok: true,
          local_preview: true,
          status: 200,
          json: parsed,
          raw_text: raw,
          request_headers: {},
          response_headers: {},
          url: "local://preview",
        }, { urlOverride: "local://preview" });
        switchRespTab("visual");
        toast("已渲染本地 JSON 可视化视图");
      } catch (err) {
        toast(`JSON 解析失败：${err.message}`, "err");
      }
    });
  }

  // Ctrl+Enter shortcut in Playground inputs
  for (const scId of ["apiUrl", "apiBody"]) {
    const el = $(scId);
    if (el) {
      el.addEventListener("keydown", (e) => {
        if ((e.ctrlKey || e.metaKey) && e.key === "Enter") {
          e.preventDefault();
          runApiCall(false);
        }
      });
    }
  }

  $("btnApiSend").addEventListener("click", () => runApiCall(false));
  if ($("btnApiForceRefresh")) {
    $("btnApiForceRefresh").addEventListener("click", () => runApiCall(false, { forceRefresh: true }));
  }
  $("btnApiDryRun").addEventListener("click", () => runApiCall(true));

  // ---------------- Logs & History ----------------
  function renderLogsFiltered() {
    const q = state.logQuery.trim().toLowerCase();
    const f = state.logFilter;
    const matched = (state.logs || []).filter((l) => {
      const k = String(l.kind || "").toLowerCase();
      if (f === "err" && l.ok) return false;
      if (f === "api" && k !== "api") return false;
      if (f === "auth" && !k.startsWith("login") && !k.startsWith("virtual")) return false;
      if (f === "session" && !k.startsWith("session")) return false;
      if (f === "proxy" && k !== "proxy") return false;
      if (q) {
        const hay = `${l.kind} ${l.message} ${l.detail} ${l.ts}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
    $("logsContainer").innerHTML = matched.length
      ? matched
          .map(
            (l) => `
          <div class="log-entry ${l.ok ? "" : "err"}">
            <div class="log-head">
              <div><span class="pill ${l.ok ? "pill-ok" : "pill-err"}">${esc(l.kind)}</span> <strong>${esc(l.message)}</strong></div>
              <span class="label-muted mono">${esc(l.ts)}</span>
            </div>
            ${l.detail ? `<pre class="log-detail">${esc(l.detail)}</pre>` : ""}
          </div>`
          )
          .join("")
      : '<div class="empty-tip">暂无匹配的操作日志</div>';
  }

  async function loadLogs() {
    const r = await api("/api/logs");
    if (!r.ok) return;
    state.logs = r.logs || [];
    const hist = r.history || [];
    $("logCountBadge").textContent = String(state.logs.length);
    renderLogsFiltered();

    window._historyItems = hist;
    $("historyList").innerHTML = hist.length
      ? hist
          .map(
            (h, idx) => `
          <div class="history-item" onclick="window._replayHistory(${idx})">
            <div class="item-top">
              <span><span class="pill ${h.dry_run ? "pill-info" : h.status === 200 && !h.decoy_406 ? "pill-ok" : "pill-err"}">${h.dry_run ? "DRY" : h.status || "ERR"}</span> ${esc(h.method)}</span>
              <span class="label-muted">${esc(h.sign_mode || "?")} · ${esc(h.total_ms || 0)}ms</span>
            </div>
            <div class="item-sub">${esc(h.url)}</div>
          </div>`
          )
          .join("")
      : '<div class="empty-tip">暂无调用记录</div>';
  }

  if ($("logSearch")) {
    $("logSearch").addEventListener("input", (e) => {
      state.logQuery = e.target.value;
      renderLogsFiltered();
    });
  }
  document.querySelectorAll("[data-log-filter]").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll("[data-log-filter]").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      state.logFilter = btn.dataset.logFilter || "all";
      renderLogsFiltered();
    });
  });

  window._replayHistory = (idx) => {
    const h = (window._historyItems || [])[idx];
    if (!h) return;
    $("apiMethod").value = h.method;
    $("apiUrl").value = h.url;
    $("apiBody").value = h.body || "";
    $("apiContentType").value = h.content_type || "application/json; charset=utf-8";
    $("apiSignMode").value = h.sign_mode || "pure";
    if (h.session_name !== undefined) $("apiSessionSelect").value = h.session_name || "";
    if (h.proxy_mode) $("apiProxyMode").value = h.proxy_mode;
    if (h.skip_tt !== undefined) $("apiSkipTt").checked = Boolean(h.skip_tt);
    if (h.tt_policy && $("callTtPolicy")) $("callTtPolicy").value = h.tt_policy;
    if (h.cookie_policy && $("callCookiePolicy")) $("callCookiePolicy").value = h.cookie_policy;
    if (h.auth_paths_rewrite !== undefined && $("callAuthPathsRewrite")) {
      $("callAuthPathsRewrite").checked = Boolean(h.auth_paths_rewrite);
    }
    syncCallTtPolicyFromSkipTt();
    if (h.impersonate !== undefined) $("apiImpersonate").value = h.impersonate || "";
    updateApiProxyHint();
    updateReqAdvSummary();
    syncUrlToQueryRows();
    toast("已载入历史请求");
  };

  $("btnRefreshLogs").addEventListener("click", loadLogs);

  // ---------------- IM LongLink Offline Codec ----------------
  async function loadImSchema() {
    const badge = $("imSchemaBadge");
    const summary = $("imSchemaSummary");
    if (!badge || !summary) return;
    try {
      const r = await api("/api/im/schema");
      if (!r.ok) {
        badge.textContent = "Schema 不可用";
        badge.className = "pill pill-err";
        summary.textContent = r.error || "IM LongLink Schema 加载失败";
        return;
      }
      window._imSchema = r;
      badge.textContent = `${r.message_count} 消息 · ${r.total_fields} 字段`;
      badge.className = "pill pill-ok";
      const fl = r.frame_layout || {};
      const names = (r.message_names || []).join(" · ");
      summary.innerHTML = `
        <div>帧头：${esc(fl.prefix_len ?? 10)} 字节固定前缀（b0=0x60|方向，b1=帧类型，ext_len 12bit，body_len 20bit，task_id be32@6）· total_len = 10 + ext_len + body_len</div>
        <div>方向：C→S=0x61 / S→C=0x60 · 帧类型：0=心跳 / 1=Data / 2=Signal / 3=Sync · 心跳 taskid=0xFFFFFFFF</div>
        <div>加密：AES/CBC/PKCS5Padding + GZIP(RFC1952) · ECDH secp256r1 · 会话 Key 32B / IV 16B</div>
        <div class="mono" style="margin-top:4px; word-break:break-word;">${esc(names)}</div>`;
    } catch (e) {
      badge.textContent = "加载失败";
      summary.textContent = String(e && e.message ? e.message : e);
    }
  }

  function renderImResult(obj) {
    window._imLastResult = obj;
    const el = $("imDecodeResult");
    if (el) el.textContent = JSON.stringify(obj, null, 2);
  }

  async function runImDecode() {
    const hex = ($("imFrameHex").value || "").trim();
    if (!hex) return toast("请先输入帧 Hex", "err");
    const payload = { hex };
    const key = ($("imAesKey").value || "").trim();
    const iv = ($("imAesIv").value || "").trim();
    if (key) payload.aes_key_hex = key;
    if (iv) payload.aes_iv_hex = iv;
    const btn = $("btnImDecode");
    setBusy(btn, true, "解码中…");
    try {
      const r = await api("/api/im/decode", { method: "POST", body: payload });
      renderImResult(r);
      toast(r.ok ? "帧解包解码完成" : (r.error || "解码失败"), r.ok ? "ok" : "err");
    } catch (e) {
      toast(String(e && e.message ? e.message : e), "err");
    } finally {
      setBusy(btn, false);
    }
  }

  async function genImHeartbeat(clientToServer) {
    const btn = clientToServer ? $("btnImPing") : $("btnImPong");
    setBusy(btn, true, "生成中…");
    try {
      const r = await api("/api/im/encode", {
        method: "POST",
        body: { kind: "heartbeat", client_to_server: clientToServer },
      });
      renderImResult(r);
      if (r.ok && r.frame_hex) {
        $("imFrameHex").value = r.frame_hex;
        toast(clientToServer ? "已生成 Ping 心跳帧" : "已生成 Pong 心跳帧");
      } else {
        toast(r.error || "心跳帧生成失败", "err");
      }
    } catch (e) {
      toast(String(e && e.message ? e.message : e), "err");
    } finally {
      setBusy(btn, false);
    }
  }

  async function runImParseKeypub() {
    const text = ($("imKeyPubText").value || "").trim();
    if (!text) return toast("请粘贴 defaultserver_key.pub 的 3 行内容", "err");
    const btn = $("btnImParseKeypub");
    setBusy(btn, true, "解析中…");
    try {
      const r = await api("/api/im/parse-keypub", { method: "POST", body: { text } });
      renderImResult(r);
      toast(r.ok ? "server_key.pub 解析完成" : (r.error || "解析失败"), r.ok ? "ok" : "err");
    } catch (e) {
      toast(String(e && e.message ? e.message : e), "err");
    } finally {
      setBusy(btn, false);
    }
  }

  if ($("btnImDecode")) $("btnImDecode").addEventListener("click", runImDecode);
  if ($("btnImPing")) $("btnImPing").addEventListener("click", () => genImHeartbeat(true));
  if ($("btnImPong")) $("btnImPong").addEventListener("click", () => genImHeartbeat(false));
  if ($("btnImParseKeypub")) $("btnImParseKeypub").addEventListener("click", runImParseKeypub);
  if ($("btnImCopyFrame")) $("btnImCopyFrame").addEventListener("click", () => copyText(($("imFrameHex").value || "").trim(), "已复制帧 Hex"));
  if ($("btnImCopyResult")) $("btnImCopyResult").addEventListener("click", () => copyText(JSON.stringify(window._imLastResult || {}, null, 2), "已复制结果 JSON"));
  if ($("btnToggleImCodec")) {
    $("btnToggleImCodec").addEventListener("click", () => {
      const body = $("imCodecBody");
      if (!body) return;
      const hidden = body.classList.toggle("hidden");
      $("btnToggleImCodec").textContent = hidden ? "展开" : "折叠";
    });
  }

  // ---------------- Boot ----------------
  (async function init() {
    initGlassSelects();
    syncUrlToQueryRows();
    updateReqAdvSummary();
    await Promise.all([
      loadOverview(),
      loadPresets(),
      searchCatalog(""),
      loadCacheList(),
      loadLogs(),
      loadImSchema(),
    ]);
    updateReqAdvSummary();
  })();
})();
