(() => {
  "use strict";

  const state = {
    bridge: null,
    data: null,
    currentAccountId: null,
    currentView: "launchpad",
    codeBackend: "native",
    webappBrowser: "chrome",
    relayMode: "remote",
    selectedAccent: "#D97757",
    loadedAccountId: null,
    accountFormDirty: false,
    globalFormDirty: false,
    forceNextFormRefresh: false,
    lastToastKey: "",
    lastToastAt: 0,
    shieldMatrixExpanded: false,
    guardStatsScope: "today",
    busyCount: 0,
    logs: [],
    _sigSidebar: "",
    _sigLaunchpad: "",
    _sigMonitor: "",
  };

  const $ = (id) => document.getElementById(id);
  const esc = (v) =>
    String(v ?? "").replace(/[&<>"']/g, (ch) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[ch]));

  function humanizeErrorText(raw) {
    const txt = String(raw || "").trim();
    const low = txt.toLowerCase();
    if (!txt) return "连接失败，请检查节点配置";
    if (low.includes("unexpected_eof_while_reading") || low.includes("eof occurred") || low.includes("bad gateway")) {
      return "节点连接后被服务端断开（可能订阅过期、流量用完或节点失效）";
    }
    if (low.includes("407") || low.includes("proxy authentication")) {
      return "代理账号或密码认证失败，请检查凭据";
    }
    if (low.includes("timed out") || low.includes("timeout") || low.includes("deadline exceeded")) {
      return "连接节点超时无响应，建议更换节点";
    }
    if (low.includes("certificate_verify_failed") || low.includes("ssl:")) {
      return "TLS 握手失败，请检查节点加密设置";
    }
    if (low.includes("10061") || low.includes("connection refused")) {
      return "端口连接被拒绝，请检查代理地址与端口";
    }
    if (low.includes("无法通过代理") && low.includes("http")) {
      return "当前节点无法连通检测服务器，请更换可用节点";
    }
    return txt;
  }

  function shortHostDisplay(host) {
    const h = String(host || "").trim();
    if (h.length <= 26) return h;
    const parts = h.split(".");
    if (parts.length >= 3) {
      return parts.slice(-2).join(".");
    }
    return h.slice(0, 12) + "…" + h.slice(-10);
  }

  function openLogDrawer() {
    const dock = $("logDock");
    if (dock && !dock.classList.contains("open")) {
      dock.classList.add("open");
      if ($("logCaret")) $("logCaret").textContent = "日志 ▾";
    }
  }

  function countryNameZh(code) {
    const map = {
      US: "美国",
      JP: "日本",
      GB: "英国",
      UK: "英国",
      SG: "新加坡",
      DE: "德国",
      FR: "法国",
      KR: "韩国",
      AU: "澳大利亚",
      CA: "加拿大",
      TW: "台湾",
      HK: "香港",
      NL: "荷兰",
      CN: "中国",
    };
    const k = String(code || "").trim().toUpperCase();
    return map[k] || k || "未知地区";
  }

  function tzCityZh(iana) {
    const map = {
      "Asia/Tokyo": "东京",
      "Asia/Shanghai": "北京",
      "Asia/Singapore": "新加坡",
      "Asia/Seoul": "首尔",
      "Asia/Taipei": "台北",
      "America/Los_Angeles": "美西",
      "America/New_York": "美东",
      "America/Chicago": "美中",
      "America/Denver": "山地",
      "Europe/London": "伦敦",
      "Europe/Berlin": "柏林",
      "Europe/Paris": "巴黎",
      "Australia/Sydney": "悉尼",
    };
    const raw = String(iana || "").trim();
    return map[raw] || raw.split("/").pop().replace(/_/g, " ") || "未知";
  }

  function isSamplePlaceholderIp(ip) {
    const s = String(ip || "").trim();
    return !s || s.startsWith("203.0.113.");
  }

  function languageNameZh(lang) {
    const map = {
      "en-US": "美式英语",
      "en-GB": "英式英语",
      "ja-JP": "日语",
      "de-DE": "德语",
      "fr-FR": "法语",
      "ko-KR": "韩语",
      "en-SG": "新加坡英语",
      "en-AU": "澳式英语",
      "en-CA": "加式英语",
      "nl-NL": "荷兰语",
      "zh-TW": "繁体中文",
      "zh-HK": "香港繁体",
    };
    const raw = String(lang || "").trim();
    return map[raw] || raw || "默认语言";
  }

  function formatIpCompact(ip) {
    const s = String(ip || "").trim();
    if (!s) return "-";
    // IPv4 直接完整清晰展示；超长 IPv6 自动压缩首尾，悬停看完整地址
    if (!s.includes(":") || s.length <= 20) return s;
    const parts = s.split(":").filter(Boolean);
    if (parts.length >= 3) {
      return `${parts[0]}:${parts[1]}::${parts[parts.length - 1]}`;
    }
    return s.slice(0, 12) + "…" + s.slice(-6);
  }

  function showToast(msg, tone = "info") {
    const now = Date.now();
    const key = `${tone}:${msg}`;
    if (state.lastToastKey === key && now - state.lastToastAt < 2500) {
      return;
    }
    state.lastToastKey = key;
    state.lastToastAt = now;

    const stack = $("toastStack");
    while (stack.children.length >= 3) {
      stack.firstElementChild?.remove();
    }
    const el = document.createElement("div");
    el.className = `toast ${tone}`;
    el.textContent = msg;
    stack.appendChild(el);
    setTimeout(() => {
      el.style.opacity = "0";
      el.style.transition = "opacity 0.25s ease";
      setTimeout(() => el.remove(), 260);
    }, 3400);
  }

  function appendLog(level, message, tsOverride) {
    const ts = tsOverride || new Date().toTimeString().slice(0, 8);
    state.logs.push({ ts, level, message });
    if (state.logs.length > 200) state.logs.shift();

    $("logLatestText").textContent = `[${ts}] [${level}] ${message}`;
    const container = $("logLines");
    const line = document.createElement("div");
    line.className = "log-entry";
    line.innerHTML =
      `<span class="log-ts">[${esc(ts)}]</span>` +
      `<span class="log-lvl-${esc(level)}">[${esc(level)}]</span>` +
      `<span>${esc(message)}</span>`;
    container.appendChild(line);
    container.scrollTop = container.scrollHeight;
  }

  function setBusy(delta) {
    state.busyCount = Math.max(0, state.busyCount + delta);
    $("busySpinner").classList.toggle("hidden", state.busyCount === 0);
  }

  function getCurrentAccount() {
    if (!state.data || !state.currentAccountId) return null;
    return (state.data.accounts || []).find((a) => a.account_id === state.currentAccountId) || null;
  }

  function getCurrentAudit() {
    if (!state.data || !state.currentAccountId) return null;
    return (state.data.audits || {})[state.currentAccountId] || null;
  }

  function switchView(viewName) {
    state.currentView = viewName;
    document.querySelectorAll(".nav-item").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.view === viewName);
    });
    document.querySelectorAll(".view").forEach((sec) => {
      sec.classList.toggle("active", sec.id === `view-${viewName}`);
    });
    if (viewName === "account" && !state.accountFormDirty) {
      populateAccountForm();
      state.loadedAccountId = state.currentAccountId;
    } else if (viewName === "settings" && !state.globalFormDirty) {
      populateGlobalForm();
    }
  }

  function renderSidebar(force = false) {
    const d = state.data;
    if (!d) return;
    const accounts = d.accounts || [];
    const sidebarSig = JSON.stringify([
      d.version || "",
      Boolean(d.detected?.mihomo?.ok),
      Boolean(d.detected?.sandboxie?.ok),
      state.currentAccountId || "",
      accounts.map((acc) => {
        const a = (d.audits || {})[acc.account_id];
        return [
          acc.account_id,
          acc.display_name,
          Boolean(acc.enabled),
          acc.accent_color || "",
          acc.expected_country || "",
          acc.expected_exit_ip || "",
          acc.exit_label || "",
          acc.mihomo_port || 0,
          Boolean(a?.has_critical_leak),
          Boolean(a?.mihomo_running),
        ];
      }),
    ]);
    if (!force && sidebarSig === state._sigSidebar) return;
    state._sigSidebar = sidebarSig;

    $("appVersion").textContent = `v${d.version || "0.3"}`;

    const mOk = d.detected?.mihomo?.ok;
    const sbOk = d.detected?.sandboxie?.ok;
    $("sidebarEnvSummary").textContent = mOk
      ? sbOk
        ? "安全隔离 · 沙盒保护中"
        : "安全隔离 · 通道就绪"
      : "缺少代理内核";

    $("accountCount").textContent = String(accounts.length);
    const list = $("profileList");
    list.innerHTML = "";

    let totalCrit = 0;
    accounts.forEach((acc) => {
      const audit = (d.audits || {})[acc.account_id];
      if (audit && audit.has_critical_leak) totalCrit += 1;

      const card = document.createElement("div");
      card.setAttribute("role", "button");
      card.tabIndex = 0;
      card.className =
        "profile-card" +
        (acc.account_id === state.currentAccountId ? " active" : "") +
        (!acc.enabled ? " disabled" : "");
      const accent = acc.accent_color || "#D97757";
      card.style.borderLeft = `3px solid ${accent}`;

      const dotCls =
        audit && audit.has_critical_leak
          ? "status-dot leak"
          : audit && audit.mihomo_running
          ? "status-dot running"
          : "status-dot";

      const delBtnHtml =
        accounts.length > 1
          ? `<button type="button" class="profile-del-btn" data-del-acc="${esc(acc.account_id)}" title="删除账号 ${esc(acc.account_id)}">×</button>`
          : "";

      const regionZh = countryNameZh(acc.expected_country);
      const sideMeta = isSamplePlaceholderIp(acc.expected_exit_ip)
        ? "待配置出口节点"
        : acc.exit_label
        ? `${acc.exit_label}`
        : `${regionZh} · ${formatIpCompact(acc.expected_exit_ip)}`;

      card.innerHTML = `
        <div class="profile-top">
          <div class="profile-id-wrap">
            <span class="${dotCls}"></span>
            <span>${esc(acc.account_id)}</span>
          </div>
          <div class="profile-top-right">
            <span class="country-tag">${esc(regionZh)}</span>
            ${delBtnHtml}
          </div>
        </div>
        <div class="profile-name">${esc(acc.display_name)}</div>
        <div class="profile-meta" title="端口 :${esc(acc.mihomo_port)} · 锁死 IP ${esc(acc.expected_exit_ip)}">${esc(sideMeta)}</div>
      `;
      card.addEventListener("click", () => {
        state.currentAccountId = acc.account_id;
        state.codeBackend = acc.claude_code?.backend || "native";
        state.webappBrowser = (acc.browser?.default || "chrome").toLowerCase();
        state.accountFormDirty = false;
        renderAll(true);
      });
      card.querySelector("[data-del-acc]")?.addEventListener("click", (e) => {
        e.stopPropagation();
        confirmDeleteAccount(acc.account_id);
      });
      list.appendChild(card);
    });

    const badge = $("navLeakBadge");
    badge.textContent = String(totalCrit);
    badge.classList.toggle("hidden", totalCrit === 0);
  }

  function renderLaunchpad(force = false) {
    const acc = getCurrentAccount();
    if (!acc) return;
    const audit = getCurrentAudit();
    const lpSig = JSON.stringify([
      acc,
      audit,
      state.data?.detected?.sandboxie || null,
      state.data?.detected?.desktop || null,
      state.shieldMatrixExpanded,
      state.guardStatsScope,
      state.webappBrowser,
      state.codeBackend,
    ]);
    if (!force && lpSig === state._sigLaunchpad) return;
    state._sigLaunchpad = lpSig;
    const chk = audit?.last_check || acc.last_check || null;

    $("heroTitle").textContent = `${acc.account_id} · ${acc.display_name}`;
    const accent = acc.accent_color || "#D97757";
    $("heroAccentDot").style.background = accent;
    $("heroAccentDot").style.boxShadow = `0 0 10px ${accent}99`;

    const running = Boolean(audit?.mihomo_running);
    const pill = $("heroStatusPill");
    if (!acc.enabled) {
      pill.className = "pill pill-muted";
      pill.textContent = "已禁用";
    } else if (running) {
      pill.className = "pill pill-ok";
      pill.textContent = "通道已开启";
      pill.title = `独立本地通道端口 :${acc.mihomo_port}`;
    } else {
      pill.className = "pill pill-muted";
      pill.textContent = "待命";
      pill.title = `待命端口 :${acc.mihomo_port}`;
    }

    $("btnHeroPrimary").textContent = running ? "核验通道" : "开启隔离通道";
    $("btnHeroStop").classList.toggle("hidden", !running);

    const sbInstalled = Boolean(state.data?.detected?.sandboxie?.ok);
    const sbMode = acc.sandbox_mode || "auto";
    const cdpSt = audit?.cdp_guard || acc.cdp_guard || {};
    const shortTz = tzCityZh(acc.timezone);
    const shortLang = languageNameZh(acc.language);
    const shieldPill = $("heroShieldPill");
    const shieldLabel =
      sbMode === "process"
        ? "基础隔离"
        : sbInstalled
        ? "沙盒保护"
        : sbMode === "sandboxie"
        ? "缺沙盒组件"
        : "基础隔离";
    shieldPill.className = sbMode !== "process" && sbInstalled ? "pill pill-ok" : "pill pill-soft";
    shieldPill.textContent = `${shieldLabel} · ${shortTz}时区 · ${shortLang}`;
    shieldPill.title =
      `沙盒: ${acc.sandbox_name || "-"} | 时区: ${acc.timezone} | 语言: ${acc.language} | DNS: 禁本机解析 · 出口远端解析 | WebRTC: 禁非代理 UDP`;

    const useRelay = acc.use_relay !== false;
    const regionLabel = countryNameZh(chk?.loc || acc.expected_country);
    const exitNameShort = acc.exit_label || regionLabel;
    const chainTip = useRelay
      ? `双跳链路：${acc.relay_label || (acc.relay?.type || "中转")} → ${acc.exit_label || (acc.exit?.type || "出口")} | 锁死 IP：${acc.expected_exit_ip}`
      : `单跳直连：${acc.exit_label || (acc.exit?.type || "出口")} | 锁死 IP：${acc.expected_exit_ip}`;

    const claudeReg = acc.claude_region || { code: "", supported: null, label: "待检测" };
    const hopBadge = $("metricHopBadge");
    if (hopBadge) {
      if (claudeReg.supported === false) {
        hopBadge.textContent = `${regionLabel} · 不支持地区 ✕`;
        hopBadge.style.color = "var(--bad)";
      } else if (claudeReg.supported === true && claudeReg.code) {
        hopBadge.textContent = `${regionLabel} · 支持地区 ✓`;
        hopBadge.style.color = "var(--ok)";
      } else {
        hopBadge.textContent = useRelay ? "双跳中转" : "单跳直连";
        hopBadge.style.color = "";
      }
      hopBadge.title = `${chainTip} | Claude 官方地区：${claudeReg.label}`;
    }

    // 指标 1：统一展示节点名 + 具体出口 IP（IPv4 完整展示，超长 IPv6 自动紧凑缩写，悬停看完整链路与 IP）
    if (!chk) {
      $("metricExitIp").textContent = isSamplePlaceholderIp(acc.expected_exit_ip)
        ? "待配置"
        : formatIpCompact(acc.expected_exit_ip);
      $("metricExitIp").style.color = "var(--warn)";
      $("metricExitIp").title = isSamplePlaceholderIp(acc.expected_exit_ip) ? "" : chainTip;
      $("metricExitSub").textContent = isSamplePlaceholderIp(acc.expected_exit_ip)
        ? "请先在「账号与代理」选出口"
        : `${exitNameShort} · 待体检`;
      $("metricExitSub").title = chainTip;
    } else if (chk.ok) {
      $("metricExitIp").textContent = `${formatIpCompact(chk.actual_ip)} ✓`;
      $("metricExitIp").style.color = "var(--ok)";
      $("metricExitIp").title = `当前出口 IP：${chk.actual_ip || "-"} | ${chainTip}`;
      $("metricExitSub").textContent =
        chk.latency_ms != null ? `${exitNameShort} · ${chk.latency_ms} ms` : `${exitNameShort} · 线路正常`;
      $("metricExitSub").title = `${chainTip} | 实测 IP：${chk.actual_ip || "-"}`;
    } else {
      $("metricExitIp").textContent = chk.actual_ip ? `拦截 ${formatIpCompact(chk.actual_ip)}` : "连接未通过";
      $("metricExitIp").style.color = "var(--bad)";
      $("metricExitIp").title = chk.actual_ip ? `当前检测到 IP：${chk.actual_ip}` : chainTip;
      const rawReason = chk.reason || "与锁死 IP 不一致";
      const friendly = humanizeErrorText(rawReason);
      $("metricExitSub").textContent = friendly;
      $("metricExitSub").title = friendly;
    }

    // 指标 2：Claude 访问
    const svcs = chk?.services || {};
    const svcKeys = Object.keys(svcs);
    if (svcKeys.length > 0) {
      const allOk = svcKeys.every((k) => svcs[k]?.ok);
      const webMs = svcs["claude.ai"]?.ms;
      $("metricClaude").textContent = allOk ? "访问正常" : "访问异常";
      $("metricClaude").style.color = allOk ? "var(--ok)" : "var(--warn)";
      $("metricClaudeSub").textContent = allOk
        ? (webMs != null ? `网页与接口畅通 · ${webMs} ms` : "网页与接口均已连通")
        : "部分服务连接失败，请换节点";
      $("metricClaudeSub").title = svcKeys
        .map((k) => `${k}: ${svcs[k]?.ok ? (svcs[k].ms ?? "-") + "ms" : "FAIL"}`)
        .join(" | ");
    } else {
      $("metricClaude").textContent = "待检测";
      $("metricClaude").style.color = "var(--text-secondary)";
      $("metricClaudeSub").textContent = "点击「核验通道」测速";
      $("metricClaudeSub").title = "";
    }

    // 指标 3 & 六重安全隔离实测矩阵（读取真实运行态，绝不写死假状态）
    const tzSt = acc.tz_status || null;
    const critLeaks = audit
      ? (audit.tcp_leaks?.length || 0) +
        (audit.udp_leaks || []).filter((f) => f.severity === "CRITICAL").length +
        (audit.sandbox_warnings || []).filter((f) => f.severity === "CRITICAL").length
      : 0;
    const warnLeaks = audit
      ? (audit.tun_warnings?.length || 0) +
        (audit.udp_leaks || []).filter((f) => f.severity !== "CRITICAL").length +
        (audit.mihomo_warnings?.length || 0) +
        (audit.sandbox_warnings || []).filter((f) => f.severity !== "CRITICAL").length
      : 0;

    const sbInfo = state.data?.detected?.sandboxie || {};
    const sbDriverOk = sbInfo.driver_healthy !== false;
    const sbActiveReady = sbMode !== "process" && sbInstalled && sbDriverOk;
    const sbEscapeCount = (audit?.sandbox_escape_pids || []).length;
    const sbBoxPidsCount = (audit?.sandbox_box_pids || []).length;
    const tzGeoOk = Boolean(acc.cdp_timezone_override && !tzSt?.geo_mismatch);
    const killOn = Boolean(acc.kill_switch_enabled ?? true);
    const gStats = acc.guard_stats || { today: {}, total: {} };
    const scope = state.guardStatsScope === "total" ? "total" : "today";
    const bucket = gStats[scope] || {};
    const statLeaks = Number(bucket.direct_leaks || 0);
    const statDrifts = Number(bucket.ip_drifts || 0);
    const statChecks = Number(bucket.egress_checks || 0);
    const statBlocks = Number(bucket.kill_blocks || 0);

    const locCode = (chk?.loc || acc.expected_country || "").toUpperCase();
    const locZhAll = countryNameZh(locCode);
    const regSupported = claudeReg.supported;
    const regPillCls = regSupported === false ? "pill-bad" : regSupported === true ? "pill-ok" : "pill-muted";
    const regPillTxt =
      regSupported === false
        ? `Claude 不支持地区 · ${locZhAll} ✕`
        : regSupported === true && locCode
        ? `Claude 支持地区 · ${locZhAll} ✓`
        : "Claude 地区待检测";

    const shieldLayers = [
      {
        title: "1. 断线绝不跳国内",
        level: sbInstalled && !sbDriverOk ? "bad" : sbActiveReady ? "ok" : "warn",
        badge: sbInstalled && !sbDriverOk ? "驱动未运行" : sbActiveReady ? "内核实时封禁" : "基础隔离",
        desc:
          sbInstalled && !sbDriverOk
            ? esc(sbInfo.driver_detail || "SbieDrv/SbieSvc 未运行，已启用防裸奔拦截")
            : sbActiveReady
            ? "SbieDrv + WFP 运行中 · 策略核验失败即中止 · 掉线 0 空窗断网"
            : "建议安装 Sandboxie-Plus 开启 WFP 驱动级断线禁直连保护",
      },
      {
        title: "2. 出口 IP 强锁防跳",
        level: chk && !chk.ok ? "bad" : regSupported === false ? "bad" : running && chk?.ok ? "ok" : "warn",
        badge:
          chk && !chk.ok
            ? "已拦截"
            : regSupported === false
            ? "地区受限"
            : running && chk?.ok
            ? `已锁 ${locCode || "出口"}`
            : running
            ? "待体检"
            : "待开启",
        desc: `启动必验固定 IP (:${acc.mihomo_port}) · 无 DIRECT 分流 · 远端换 IP 自动断网熔断`,
      },
      {
        title: "3. 物理防多号串号",
        level: sbEscapeCount > 0 ? "bad" : "ok",
        badge:
          sbEscapeCount > 0
            ? `沙盒逃逸 ×${sbEscapeCount}`
            : audit?.sandbox_verified && sbBoxPidsCount > 0
            ? `已实测入笼 (${sbBoxPidsCount} 进程)`
            : "独立沙盒",
        desc:
          sbEscapeCount > 0
            ? "检测到受管应用脱离沙盒运行，已触发严重风险告警"
            : "独占浏览器与桌面数据 · 封禁宿主机与密钥目录 · 启动后反查入笼 · 4px 色框",
      },
      {
        title: "4. 时区与语言一致",
        level: tzGeoOk ? "ok" : "warn",
        badge: tzGeoOk ? `${shortTz} · ${shortLang}` : "待对齐",
        desc: `${acc.timezone} · ${acc.language} 原生对齐 · 桌面端强制对齐系统时区`,
      },
      {
        title: "5. 防漏与真实指纹",
        level: "ok",
        badge: "原版零魔改",
        desc: "禁本地 DNS 泄露（走海外远端解析）· 屏蔽 WebRTC / QUIC / IPv6 · 零 JS 篡改",
      },
      {
        title: "6. 持续守护与熔断",
        level: critLeaks > 0 ? "bad" : warnLeaks > 0 || !killOn ? "warn" : "ok",
        badge: critLeaks > 0 ? `风险 ×${critLeaks}` : warnLeaks > 0 ? `提示 ×${warnLeaks}` : killOn ? "实时守护中" : "熔断关闭",
        desc: "后台持续复核出口 IP 与异常连接 · 发现直连或脱笼自动强杀进程并断网",
      },
    ];

    const okLayerCount = shieldLayers.filter((x) => x.level === "ok").length;
    const totalLayers = shieldLayers.length;

    const leakBadge = $("metricLeakBadge");
    if (leakBadge) {
      leakBadge.textContent = state.shieldMatrixExpanded ? "收起 ▴" : "明细 ▾";
    }
    if (critLeaks > 0) {
      $("metricLeak").textContent = `发现直连风险 (${critLeaks})`;
      $("metricLeak").style.color = "var(--bad)";
      $("metricLeakSub").textContent = "存在绕过代理的连接，点击查看明细";
    } else if (warnLeaks > 0) {
      $("metricLeak").textContent = `${okLayerCount}/${totalLayers} 需关注`;
      $("metricLeak").style.color = "var(--warn)";
      $("metricLeakSub").textContent = "建议关闭系统全局代理避免串流";
    } else {
      $("metricLeak").textContent = `${okLayerCount}/${totalLayers} 隔离生效`;
      $("metricLeak").style.color = okLayerCount === totalLayers ? "var(--ok)" : "var(--warn)";
      $("metricLeakSub").textContent =
        okLayerCount === totalLayers
          ? `断线不跳国内 · ${statDrifts} 漂移 · 零魔改`
          : "点击展开查看待开启/待加固项";
    }
    if (audit) {
      $("metricLeakSub").title = `代理连接 ${audit.proxied_tcp_count} · 串流 ${audit.tun_fake_ip_count}`;
    }

    // 可点击展开的六重安全隔离状态条
    const liveBanner = $("shieldLiveBanner");
    const matrixEl = $("shieldMatrix");
    if (liveBanner) {
      const bannerLevel =
        critLeaks > 0 || regSupported === false ? "bad" : running && chk?.ok && okLayerCount >= 5 ? "ok" : "warn";
      liveBanner.classList.remove("hidden", "warn", "bad");
      if (bannerLevel !== "ok") liveBanner.classList.add(bannerLevel);

      const dot = $("shieldLiveDot");
      if (dot) {
        dot.className = `status-dot ${bannerLevel === "ok" ? "running" : bannerLevel === "bad" ? "bad" : "stopped"}`;
      }

      const sbTxt = sbActiveReady ? "断线不跳国内" : "独立通道";
      if (critLeaks > 0) {
        $("shieldLiveText").textContent = `✕ 未通过验收：检测到 ${critLeaks} 条公网直连风险，请先核对隔离明细`;
      } else if (regSupported === false) {
        $("shieldLiveText").textContent = `✕ 未通过验收：当前出口 ${locZhAll} 属于 Claude 不支持地区，请更换节点`;
      } else if (running && chk?.ok) {
        $("shieldLiveText").textContent =
          `✓ 环境验收通过 (${okLayerCount}/${totalLayers})，可安心启动 Claude：${locZhAll}支持地区 · ${sbTxt} · ${shortTz} · ${shortLang}`;
      } else {
        $("shieldLiveText").textContent =
          `待开启 (${okLayerCount}/${totalLayers})：${sbTxt} · ${shortTz} · ${shortLang} · 点击「开启隔离通道」自动验收`;
      }
      $("shieldLiveText").title = `沙盒：${acc.sandbox_name} | 端口：:${acc.mihomo_port} | 时区：${acc.timezone} | 语言：${acc.language}`;

      const toggleLbl = $("shieldToggleLabel");
      if (toggleLbl) {
        toggleLbl.textContent = state.shieldMatrixExpanded ? "收起明细 ▴" : "查看 6 重隔离明细 ▾";
      }
    }

    if (matrixEl) {
      matrixEl.classList.toggle("hidden", !state.shieldMatrixExpanded);
      if (state.shieldMatrixExpanded) {
        const cardsHtml = shieldLayers
          .map(
            (item) => `
              <div class="shield-item ${item.level !== "ok" ? item.level : ""}">
                <div class="shield-item-head">
                  <span class="shield-item-title">${esc(item.title)}</span>
                  <span class="shield-item-badge">${esc(item.badge)}</span>
                </div>
                <div class="shield-item-desc">${esc(item.desc)}</div>
              </div>
            `
          )
          .join("");
        matrixEl.innerHTML = `
          <div class="merged-head">
            <div class="merged-head-left">
              <span class="merged-title">六重安全隔离 · 实时守护</span>
              <span class="pill ${regPillCls}" style="font-size:10.5px;padding:1px 8px">${esc(regPillTxt)}</span>
            </div>
            <div class="inline-kpi-strip">
              <span class="inline-kpi">跳回国内 <strong class="${statLeaks > 0 ? "bad" : "ok"}">${statLeaks}</strong></span>
              <span class="inline-kpi">IP 漂移 <strong class="${statDrifts > 0 ? "warn" : "ok"}">${statDrifts}</strong></span>
              <span class="inline-kpi">出口核对 <strong class="white">${statChecks}</strong></span>
              <span class="inline-kpi">异常拦截 <strong class="blue">${statBlocks}</strong></span>
              <div class="mini-seg" id="guardStatsScopeSeg">
                <button type="button" class="mini-seg-btn ${scope === "today" ? "active" : ""}" data-gscope="today">今日</button>
                <button type="button" class="mini-seg-btn ${scope === "total" ? "active" : ""}" data-gscope="total">累计</button>
              </div>
            </div>
          </div>
          <div class="shield-matrix">${cardsHtml}</div>
        `;
        matrixEl.querySelectorAll("[data-gscope]").forEach((btn) => {
          btn.addEventListener("click", (e) => {
            e.stopPropagation();
            state.guardStatsScope = btn.dataset.gscope || "today";
            renderLaunchpad();
          });
        });
      }
    }

    // 未就绪智能引导条（避免点击启动后弹出难懂的 CHANGE_ME 报错）
    const needSetup = acc.secrets_ready === false;
    $("setupGuideBar").classList.toggle("hidden", !needSetup);
    if (needSetup) {
      const miss = (acc.missing_labels || []).slice(0, 4).join("、") || "节点凭据";
      $("setupGuideText").textContent = `账号 ${acc.account_id} 尚有示例占位项待填写（${miss}），填完后可一键自动锁定出口 IP 与时区`;
    }

    // 时区提示条（分级降噪：已开 CDP 且仅宿主机不同时不再常驻大黄条）
    const showTzWarn = Boolean(tzSt ? tzSt.level === "warn" : (acc.tz_warning || chk?.tz_warning));
    $("tzNoticeBar").classList.toggle("hidden", !showTzWarn);
    if (showTzWarn) {
      $("tzNoticeText").textContent = tzSt?.message || acc.tz_warning || chk?.tz_warning || "";
    }
    const canAlign = Boolean(tzSt?.geo_mismatch && tzSt?.geo_timezone);
    $("btnAlignTz").classList.toggle("hidden", !canAlign);
    if (canAlign) {
      $("btnAlignTz").textContent = `一键对齐为 ${tzSt.geo_timezone}`;
      $("btnAlignTz").dataset.targetTz = tzSt.geo_timezone;
    }

    // 卡片运行状态芯片
    const summary = audit?.app_proc_summary || {};
    const browserProcs = (summary.chrome || 0) + (summary.msedge || 0);
    const desktopProcs = (summary.claude || 0) + (summary["claude-desktop"] || 0);

    $("chipBrowser").classList.toggle("hidden", browserProcs === 0);
    $("chipBrowser").textContent = `运行中 · ${browserProcs} 进程`;
    $("chipDesktop").classList.toggle("hidden", desktopProcs === 0);
    $("chipDesktop").textContent = `运行中 · ${desktopProcs} 进程`;

    document.querySelectorAll("#webappBrowserSeg .seg-btn").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.bkind === state.webappBrowser);
    });

    const dkInfo = state.data?.detected?.desktop;
    $("desktopBinMeta").textContent = dkInfo?.ok ? "客户端已就绪" : "未检测到桌面端";
    $("desktopBinMeta").title = dkInfo?.path || "";
    $("desktopCardSub").textContent = "Windows 桌面客户端 · 独立账号数据 · 需先对齐电脑时区";

    const hostTz = tzSt?.host_tz || null;
    const dkBanner = $("desktopTzBanner");
    if (dkBanner && hostTz) {
      dkBanner.classList.remove("hidden");
      if (hostTz.ok) {
        dkBanner.className = "desktop-tz-banner ok";
        const desktopRunning = desktopProcs > 0;
        const restoreBtn =
          hostTz.is_host_china || desktopRunning
            ? ""
            : `<button type="button" class="btn btn-subtle btn-sm" id="btnRestoreBeijingTz">恢复北京</button>`;
        const statusTxt = desktopRunning
          ? `✓ 系统时区已对齐 <strong class="mono">${esc(hostTz.target_iana)}</strong> · 运行保护中`
          : `✓ 系统时区已对齐 <strong class="mono">${esc(hostTz.target_iana)}</strong>`;
        dkBanner.innerHTML = `
          <span title="本机系统时区已对齐 ${esc(hostTz.target_iana)}">${statusTxt}</span>
          ${restoreBtn}
        `;
        $("btnRestoreBeijingTz")?.addEventListener("click", () => {
          openModal(
            "确认恢复为北京时间？",
            `<p style="margin:0;color:var(--text-secondary)">将把 Windows 本机时区切回 <strong style="color:#fff">Asia/Shanghai（北京时间）</strong>。请确认已关闭 Claude Desktop，避免运行期间发生时区突变。</p>`,
            [
              { label: "取消", cls: "btn-subtle", onClick: closeModal },
              {
                label: "确认恢复北京",
                cls: "btn-primary",
                onClick: () => {
                  closeModal();
                  callBridgeAction("set_windows_tz", { win_tz_id: "China Standard Time" });
                },
              },
            ]
          );
        });
      } else {
        const curShort = (hostTz.current_iana || hostTz.current_win_tz || "未知").split("/").pop();
        const tgtShort = (hostTz.target_iana || "-").split("/").pop();
        dkBanner.className = "desktop-tz-banner bad";
        dkBanner.innerHTML = `
          <span title="当前 ${esc(hostTz.current_iana || hostTz.current_win_tz)} → 目标 ${esc(hostTz.target_iana)}">时区未对齐：<strong class="mono">${esc(curShort)} → ${esc(tgtShort)}</strong></span>
          <button type="button" class="btn btn-danger-soft btn-sm" id="btnOpenDesktopTzGuide">切换时区</button>
        `;
        $("btnOpenDesktopTzGuide")?.addEventListener("click", () => {
          openDesktopTzGateModal({
            account_id: acc.account_id,
            target: "desktop",
            ...hostTz,
          });
        });
      }
    } else if (dkBanner) {
      dkBanner.classList.add("hidden");
    }
  }

  function renderMonitor(force = false) {
    const d = state.data;
    if (!d) return;
    $("monitorLastTime").textContent = `最近巡检：${d.audited_at || "-"}`;
    const monSig = JSON.stringify([d.global?.kill_switch_action || "", d.audits || {}]);
    if (!force && monSig === state._sigMonitor) return;
    state._sigMonitor = monSig;

    const audits = Object.values(d.audits || {});
    const allFindings = [];
    const liveChains = [];
    let anyCrit = false;
    let anyWarn = false;

    const ovBody = $("overviewTableBody");
    ovBody.innerHTML = "";

    audits.forEach((a) => {
      if (a.has_critical_leak) anyCrit = true;
      else if ((a.all_findings || []).length > 0) anyWarn = true;

      const chk = a.last_check;
      let chkHtml = `<span style="color:var(--text-muted)">尚未检测</span>`;
      if (chk) {
        const sc = chk.purity?.trust_score;
        const scTxt = sc != null ? ` · ${sc}分` : "";
        const ipShort = formatIpCompact(chk.actual_ip);
        chkHtml = chk.ok
          ? `<span style="color:var(--ok)" class="mono" title="${esc(chk.actual_ip || "")}">${esc(ipShort)} (${esc(chk.loc || "-")}${esc(scTxt)})</span>`
          : `<span style="color:var(--bad)" class="mono" title="${esc(chk.actual_ip || "")}">拦截 ${esc(ipShort)}</span>`;
      }

      const mHtml = a.mihomo_running
        ? `<span style="color:var(--ok)" class="mono">运行中 :${esc(a.mihomo_port)}</span>`
        : `<span style="color:var(--text-muted)" class="mono">未启动 :${esc(a.mihomo_port)}</span>`;

      const appsList = Object.entries(a.app_proc_summary || {}).map(([k, v]) => `${k}×${v}`);
      if (a.docker_running) appsList.push("docker");
      const appsHtml = appsList.length ? `<span style="color:var(--blue)">${esc(appsList.join(", "))}</span>` : `<span style="color:var(--text-muted)">-</span>`;

      const tunHtml = a.tun_fake_ip_count
        ? `<span style="color:var(--warn)">串流×${esc(a.tun_fake_ip_count)}</span>`
        : `<span style="color:var(--ok)">0</span>`;

      let leakHtml = `<span class="pill pill-ok">安全${a.proxied_tcp_count ? " · " + a.proxied_tcp_count : ""}</span>`;
      if (a.has_critical_leak) {
        leakHtml = `<span class="pill pill-bad">泄露 TCP:${a.tcp_leaks.length} UDP:${a.udp_leaks.length}</span>`;
      } else if ((a.all_findings || []).length > 0) {
        leakHtml = `<span class="pill pill-warn">提示×${a.all_findings.length}</span>`;
      }

      const tr = document.createElement("tr");
      tr.innerHTML = `
        <td><strong>${esc(a.account_id)}</strong></td>
        <td>${mHtml}</td>
        <td class="mono" title="${esc(a.expected_ip)}">${esc(formatIpCompact(a.expected_ip))}</td>
        <td>${chkHtml}</td>
        <td>${appsHtml}</td>
        <td>${tunHtml}</td>
        <td>${leakHtml}</td>
      `;
      ovBody.appendChild(tr);

      (a.all_findings || []).forEach((f) => allFindings.push(f));
      (a.mihomo_connections || []).forEach((c) => liveChains.push({ account_id: a.account_id, ...c }));
    });

    $("monitorKillPolicyPill").textContent = `熔断: ${d.global?.kill_switch_action || "stop_mihomo"}`;
    const killEvents = [];
    audits.forEach((a) => {
      (a.kill_events || []).forEach((ev) => killEvents.push(ev));
    });
    killEvents.sort((a, b) => String(b.timestamp || "").localeCompare(String(a.timestamp || "")));
    $("killEventsPanel").classList.toggle("hidden", killEvents.length === 0);
    $("killEventsCount").textContent = String(killEvents.length);
    const kb = $("killEventsBody");
    kb.innerHTML = "";
    killEvents.slice(0, 12).forEach((ev) => {
      const tr = document.createElement("tr");
      tr.innerHTML = `
        <td class="mono">${esc((ev.timestamp || "").slice(0, 19).replace("T", " "))}</td>
        <td><strong>${esc(ev.account_id)}</strong></td>
        <td><span class="pill pill-bad">${esc(ev.trigger)}</span></td>
        <td class="mono">${esc(ev.action)}</td>
        <td>${esc(ev.detail)}</td>
      `;
      kb.appendChild(tr);
    });

    const banner = $("monitorHealthBanner");
    if (anyCrit) {
      banner.className = "health-banner bad";
      $("monitorHealthText").textContent = "发现严重公网直连泄露！请立即核对下方异常连接并停止异常进程";
    } else if (anyWarn) {
      banner.className = "health-banner warn";
      $("monitorHealthText").textContent = "未见公网直连，但存在 TUN Fake-IP 串流或非回环 UDP 风险提示";
    } else {
      banner.className = "health-banner ok";
      $("monitorHealthText").textContent = "全环境安全：未发现公网直连 TCP、公网 UDP 泄露或全局 TUN 串流";
    }
    $("monitorLastTime").textContent = `最近巡检：${d.audited_at || "-"}`;

    // 告警表
    $("leaksCount").textContent = String(allFindings.length);
    $("leaksEmpty").classList.toggle("hidden", allFindings.length > 0);
    $("leaksTableWrap").classList.toggle("hidden", allFindings.length === 0);
    const lb = $("leaksTableBody");
    lb.innerHTML = "";
    allFindings.forEach((f) => {
      const tr = document.createElement("tr");
      const sevCls = f.severity === "CRITICAL" ? "pill-bad" : "pill-warn";
      tr.innerHTML = `
        <td><span class="pill ${sevCls}">${esc(f.severity)}</span></td>
        <td>${esc(f.account_id)}</td>
        <td class="mono">${esc(f.process_name)} (${esc(f.pid)})</td>
        <td class="mono">${esc(f.proto)} ${esc(f.remote_addr)}</td>
        <td>${esc(f.reason)}</td>
      `;
      lb.appendChild(tr);
    });

    // 实时链路表
    $("chainsCount").textContent = String(liveChains.length);
    $("chainsEmpty").classList.toggle("hidden", liveChains.length > 0);
    $("chainsTableWrap").classList.toggle("hidden", liveChains.length === 0);
    const cb = $("chainsTableBody");
    cb.innerHTML = "";
    const fmtBytes = (n) => (n >= 1048576 ? (n / 1048576).toFixed(1) + "MB" : n >= 1024 ? (n / 1024).toFixed(1) + "KB" : n + "B");
    liveChains.forEach((c) => {
      const chainTxt = (c.chains || ["-"]).join(" → ");
      const isDirect = chainTxt.toUpperCase().includes("DIRECT");
      const tr = document.createElement("tr");
      tr.innerHTML = `
        <td>${esc(c.account_id)}</td>
        <td class="mono">${esc(c.host)}</td>
        <td class="mono" style="color:${isDirect ? "var(--bad)" : "var(--ok)"}">${esc(chainTxt)}</td>
        <td class="mono" style="color:var(--text-secondary)">${fmtBytes(c.upload || 0)} / ${fmtBytes(c.download || 0)}</td>
      `;
      cb.appendChild(tr);
    });
  }

  function updateRelayFieldVisibility() {
    const rType = $("f_relay_type").value;
    const isLocal = state.relayMode === "local";
    $("localRelayPresets").classList.toggle("hidden", !isLocal);
    document.querySelectorAll("#relayModeSeg .seg-btn").forEach((b) => {
      b.classList.toggle("active", b.dataset.rmode === state.relayMode);
    });

    document.querySelectorAll(".relay-opt").forEach((el) => el.classList.add("hidden"));
    if (!isLocal) {
      if (["ss"].includes(rType)) {
        document.querySelectorAll(".relay-ss, .relay-pass").forEach((el) => el.classList.remove("hidden"));
      } else if (rType === "vless" || rType === "vmess") {
        document.querySelectorAll(".relay-v, .relay-sni").forEach((el) => el.classList.remove("hidden"));
      } else if (["trojan", "hysteria2", "tuic"].includes(rType)) {
        document.querySelectorAll(".relay-pass, .relay-sni").forEach((el) => el.classList.remove("hidden"));
      } else {
        document.querySelectorAll(".relay-user, .relay-pass").forEach((el) => el.classList.remove("hidden"));
      }
    }
  }

  function populateAccountForm() {
    const acc = getCurrentAccount();
    if (!acc) return;
    const sec = acc.secrets || {};

    $("cfgViewTitle").textContent = `账号与代理配置 · ${acc.account_id}`;
    $("f_acc_id").value = acc.account_id;
    $("f_display_name").value = acc.display_name || "";
    $("f_expected_ip").value = acc.expected_exit_ip || "";
    $("f_expected_country").value = acc.expected_country || "";
    $("f_mihomo_port").value = acc.mihomo_port;
    $("f_controller_port").value = acc.controller_port;
    $("f_cdp_port").value = acc.cdp_port || (acc.mihomo_port + 20000);
    $("f_sandbox_mode").value = acc.sandbox_mode || "auto";
    $("f_timezone").value = acc.timezone || "America/Los_Angeles";
    $("f_language").value = acc.language || "en-US";
    $("f_locale").value = acc.locale || "en_US.UTF-8";
    state.selectedAccent = (acc.accent_color || "#D97757").toUpperCase();
    renderAccentSwatches();

    const localProxy = state.data?.detected?.local_proxy;
    const detBtn = $("btnPresetDetectedProxy");
    if (localProxy?.ok && localProxy.port) {
      detBtn.textContent = `复用本机代理 (${localProxy.host}:${localProxy.port})`;
    } else {
      detBtn.textContent = "复用本机代理 (127.0.0.1:7897)";
    }
    $("f_enabled").checked = Boolean(acc.enabled);
    $("f_strict_ip").checked = Boolean(acc.strict_ip_lock);
    $("f_block_dc").checked = Boolean(acc.block_datacenter_ip);
    $("f_kill_switch").checked = Boolean(acc.kill_switch_enabled ?? true);
    $("f_cdp_tz").checked = Boolean(acc.cdp_timezone_override ?? true);

    $("f_use_relay").checked = acc.use_relay !== false;
    const rType = (acc.relay?.type || "ss").toLowerCase();
    const rServer = sec.relay_server || "";
    state.relayMode = (rType === "http" || rType === "socks5") && (rServer === "127.0.0.1" || rServer === "localhost") ? "local" : "remote";
    $("f_relay_type").value = rType;
    $("f_relay_port").value = acc.relay?.port || 443;
    $("f_relay_server").value = rServer;
    $("f_relay_cipher").value = acc.relay?.cipher || "aes-256-gcm";
    $("f_relay_network").value = acc.relay?.network || "";
    $("f_relay_username").value = sec.relay_username || "";
    $("f_relay_password").value = sec.relay_password || "";
    $("f_relay_uuid").value = sec.relay_uuid || "";
    $("f_relay_sni").value = sec.relay_sni || "";
    $("f_relay_udp").checked = Boolean(acc.relay?.udp ?? true);
    $("f_relay_tls").checked = Boolean(acc.relay?.tls ?? false);
    $("f_relay_strategy").value = acc.relay_strategy || "fallback";
    updateRelayFieldVisibility();

    const fbList = $("relayFallbacksList");
    const fbs = acc.relay_fallbacks || [];
    if (fbs.length === 0) {
      fbList.innerHTML = `<div class="muted-sm">暂无备用中转（可通过上方「Clash Verge 导入」追加为备用节点）</div>`;
    } else {
      fbList.innerHTML = "";
      fbs.forEach((fb) => {
        const row = document.createElement("div");
        row.className = "fallback-item";
        row.innerHTML = `
          <span class="mono">#${fb.index + 1} · ${esc(fb.type)} · ${esc(fb.server_hint)}:${esc(fb.port)} ${fb.has_plugin ? "(Plugin)" : ""}</span>
          <button type="button" class="btn-link danger-link" data-rm-fb="${fb.index}">移除</button>
        `;
        row.querySelector("[data-rm-fb]").addEventListener("click", () => {
          state.forceNextFormRefresh = true;
          state.accountFormDirty = false;
          state.bridge?.removeRelayFallback(acc.account_id, fb.index, (resStr) => {
            const res = JSON.parse(resStr);
            if (res.ok) showToast(`已移除备用中转 #${fb.index + 1}`, "warn");
            else showToast(res.error || "移除失败", "bad");
          });
        });
        fbList.appendChild(row);
      });
    }

    $("f_exit_type").value = (acc.exit?.type || "socks5").toLowerCase();
    $("f_exit_port").value = acc.exit?.port || 1080;
    $("f_exit_server").value = sec.exit_server || "";
    $("f_exit_user").value = sec.exit_user || "";
    $("f_exit_pass").value = sec.exit_pass || "";
    $("f_exit_udp").checked = Boolean(acc.exit?.udp ?? true);
    $("f_exit_tls").checked = Boolean(acc.exit?.tls ?? false);

    $("f_start_url").value = acc.browser?.start_url || "https://claude.ai";
    $("f_isolate_appdata").checked = Boolean(acc.claude_desktop?.isolate_appdata ?? true);
    updateRelayEnabledUI();
    renderQuickConfigSummaries();
    if ($("exitTestResult")?.dataset.accountId && $("exitTestResult").dataset.accountId !== acc.account_id) {
      $("exitTestResult").classList.add("hidden");
    }
  }

  function updateRelayEnabledUI() {
    const enabled = $("f_use_relay").checked;
    $("relayPanelCard")?.classList.toggle("hidden", !enabled);
    $("relayPanelCard")?.classList.remove("relay-disabled");
    $("btnAddRelayHop")?.classList.toggle("hidden", enabled);
    $("relayQuickActions")?.classList.toggle("hidden", !enabled);
    $("relayAdvDetails")?.classList.toggle("hidden", !enabled);
    const numEl = $("exitStepNum");
    if (numEl) {
      numEl.textContent = enabled ? "3" : "2";
    }
    const titleEl = $("exitStepTitle");
    if (titleEl) {
      titleEl.textContent = enabled ? "第二跳：静态住宅出口" : "静态住宅出口（单跳直连）";
    }
  }

  function renderQuickConfigSummaries() {
    const useRelay = $("f_use_relay").checked;
    const rType = ($("f_relay_type").value || "").toUpperCase();
    const rSrv = $("f_relay_server").value.trim();
    const rPort = $("f_relay_port").value.trim();
    const rPass = $("f_relay_password").value.trim();
    const acc = getCurrentAccount();
    const fbCount = (acc?.relay_fallbacks || []).length;
    const fbTxt = fbCount > 0 ? ` · +${fbCount} 备用` : "";
    if (!useRelay) {
      $("relayQuickSummary").textContent = "已关闭中转（单跳直连）· 流量将直接连接第 3 步出口节点";
      $("relayQuickSummary").style.color = "var(--text-secondary)";
    } else if (!rSrv) {
      $("relayQuickSummary").textContent = "待选择第一跳中转（点右侧按钮一键设置，或关闭右上角开关直接单跳）";
      $("relayQuickSummary").style.color = "var(--warn)";
    } else if (rSrv === "127.0.0.1" || rSrv === "localhost") {
      $("relayQuickSummary").textContent = `当前：复用本机代理 ${rType} ${rSrv}:${rPort}${fbTxt}`;
      $("relayQuickSummary").style.color = "var(--ok)";
    } else if (rPass.includes("CHANGE_ME_")) {
      $("relayQuickSummary").textContent = `当前：${rType} ${rSrv}:${rPort}（密码仍为模板占位，请选节点、复用本机代理或关闭中转）`;
      $("relayQuickSummary").style.color = "var(--warn)";
    } else {
      const rName = acc?.relay_label ? `${acc.relay_label} · ` : "";
      $("relayQuickSummary").textContent = `当前中转：${rName}${rType} · ${shortHostDisplay(rSrv)}:${rPort}${fbTxt}`;
      $("relayQuickSummary").title = `${rType} ${rSrv}:${rPort}`;
      $("relayQuickSummary").style.color = "var(--ok)";
    }

    const eType = ($("f_exit_type").value || "socks5").toUpperCase();
    const eSrv = $("f_exit_server").value.trim();
    const ePort = $("f_exit_port").value.trim();
    const eUser = $("f_exit_user").value.trim();
    const ePass = $("f_exit_pass").value.trim();
    const lockIp = $("f_expected_ip").value.trim();
    const tz = $("f_timezone").value.trim();
    const hasPlaceholder =
      eSrv.includes("CHANGE_ME_") ||
      ePass.includes("CHANGE_ME_") ||
      ((eType === "HTTP" || eType === "SOCKS5") && eUser.includes("CHANGE_ME_"));
    if (!eSrv || hasPlaceholder) {
      $("exitQuickSummary").textContent = "待选择 Clash Verge 出口节点或粘贴静态住宅代理串";
      $("exitQuickSummary").style.color = "var(--warn)";
      $("exitQuickSummary").title = "";
    } else {
      const lockTxt = isSamplePlaceholderIp(lockIp) ? "尚未锁定真实 IP" : `已锁 ${formatIpCompact(lockIp)}`;
      const eName = acc?.exit_label ? `${acc.exit_label} · ` : "";
      $("exitQuickSummary").textContent = `已选出口：${eName}${eType} · ${shortHostDisplay(eSrv)}:${ePort} · ${lockTxt} · ${tz || "-"}`;
      $("exitQuickSummary").title = `${eType} ${eSrv}:${ePort}`;
      $("exitQuickSummary").style.color = "var(--ok)";
    }
  }

  function populateGlobalForm() {
    const g = state.data?.global;
    const det = state.data?.detected || {};
    if (!g) return;
    $("g_mihomo_bin").value = g.mihomo_bin || "auto";
    $("g_desktop_bin").value = g.claude_desktop_bin || "auto";
    $("g_chrome_bin").value = g.chrome_bin || "auto";
    $("g_edge_bin").value = g.edge_bin || "auto";
    $("g_sandboxie_bin").value = g.sandboxie_bin || "auto";
    $("g_proxy_scheme").value = g.browser_proxy_scheme || "socks5";
    $("g_kill_action").value = g.kill_switch_action || "stop_mihomo";
    $("g_watchdog_interval").value = g.ip_watchdog_interval_sec || 30;
    $("g_strict_ip").checked = Boolean(g.strict_ip_lock);
    $("g_enable_purity").checked = Boolean(g.enable_ip_purity_check);
    $("g_multi_purity").checked = Boolean(g.multi_source_purity ?? true);
    $("g_kill_enabled").checked = Boolean(g.kill_switch_enabled ?? true);
    $("g_block_dc").checked = Boolean(g.block_datacenter_ip);
    $("g_minimize_tray").checked = Boolean(g.minimize_to_tray ?? true);

    const setHint = (id, info) => {
      const el = $(id);
      if (info?.ok) {
        el.textContent = `✓ 已识别: ${info.path}`;
        el.classList.remove("miss");
      } else {
        el.textContent = "未探测到，请手动指定";
        el.classList.add("miss");
      }
    };
    setHint("hintMihomo", det.mihomo);
    setHint("hintDesktop", det.desktop);
    setHint("hintChrome", det.chrome);
    setHint("hintEdge", det.edge);

    const sbDet = det.sandboxie || {};
    const sbHint = $("hintSandboxie");
    if (sbDet.ok) {
      sbHint.textContent = `✓ WFP 沙盒已就绪: ${sbDet.path}`;
      sbHint.classList.remove("miss");
      $("btnInstallSandboxie").classList.add("hidden");
    } else {
      sbHint.textContent = sbDet.installer_path ? "未安装（安装包已就绪）" : "未检测到 Sandboxie-Plus";
      sbHint.classList.add("miss");
      $("btnInstallSandboxie").classList.toggle("hidden", !sbDet.installer_path);
    }

    const chips = $("envStatusChips");
    if (chips) {
      const items = [
        { label: "Mihomo 代理", info: det.mihomo, fallback: "未检测到" },
        { label: "Sandboxie WFP", info: sbDet, fallback: "进程隔离模式" },
        { label: "Chrome / Edge", info: det.chrome?.ok ? det.chrome : det.edge, fallback: "未检测到浏览器" },
        { label: "Claude Desktop", info: det.desktop, fallback: "仅网页独立窗" },
      ];
      chips.innerHTML = items
        .map((it) => {
          const ok = Boolean(it.info?.ok);
          const dot = `<span class="status-dot ${ok ? "running" : ""}"></span>`;
          const sub = ok ? (it.info.name || "已就绪") : it.fallback;
          return `<div class="env-chip"><div class="env-chip-title">${dot}<span>${esc(it.label)}</span></div><div class="env-chip-sub mono" title="${esc(it.info?.path || "")}">${esc(sub)}</div></div>`;
        })
        .join("");
    }
  }

  function renderAccentSwatches() {
    const row = $("accentSwatchRow");
    if (!row) return;
    const palette = state.data?.palette || ["#D97757", "#60A5FA", "#34D399", "#A78BFA", "#FBBF24", "#F472B6"];
    row.innerHTML = "";
    palette.forEach((hex) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "swatch-btn" + (hex.toUpperCase() === state.selectedAccent.toUpperCase() ? " active" : "");
      btn.style.background = hex;
      btn.title = hex;
      btn.addEventListener("click", () => {
        state.selectedAccent = hex.toUpperCase();
        state.accountFormDirty = true;
        renderAccentSwatches();
      });
      row.appendChild(btn);
    });
  }

  function renderAll(forceFormRefresh = false) {
    renderSidebar(forceFormRefresh);
    renderLaunchpad(forceFormRefresh);
    renderMonitor(forceFormRefresh);
    const accChanged = state.loadedAccountId !== state.currentAccountId;
    if (forceFormRefresh || accChanged || (!state.accountFormDirty && state.currentView !== "account")) {
      populateAccountForm();
      state.loadedAccountId = state.currentAccountId;
      state.accountFormDirty = false;
    }
    if (forceFormRefresh || (!state.globalFormDirty && state.currentView !== "settings")) {
      populateGlobalForm();
      state.globalFormDirty = false;
    }
  }

  // 弹窗工具
  function openModal(title, bodyHtml, footButtons) {
    $("modalTitle").textContent = title;
    $("modalBody").innerHTML = bodyHtml;
    const foot = $("modalFoot");
    foot.innerHTML = "";
    footButtons.forEach((cfg) => {
      const b = document.createElement("button");
      b.type = "button";
      b.className = `btn ${cfg.cls || "btn-subtle"}`;
      b.textContent = cfg.label;
      b.addEventListener("click", cfg.onClick);
      foot.appendChild(b);
    });
    $("modalBackdrop").classList.remove("hidden");
  }

  function closeModal() {
    state.pendingTzGate = null;
    $("modalBackdrop").classList.add("hidden");
  }

  function openDesktopTzGateModal(info) {
    if (!info) return;
    state.pendingTzGate = info;
    const curIana = info.current_iana || "未映射";
    const curWin = info.current_win_tz || "未知";
    const targetIana = info.target_iana || "-";
    const targetWin = info.target_win_tz || "";
    const targetZh = info.target_zh_label || targetIana;
    const launchTarget = info.target || "desktop";

    const bodyHtml = `
      <div class="tz-gate-compare">
        <div class="tz-gate-card cur">
          <div class="tz-gate-card-label">当前本机时区</div>
          <div class="tz-gate-card-val mono">${esc(curIana)}</div>
          <div class="tz-gate-card-sub mono">${esc(curWin)}</div>
        </div>
        <div class="chain-arrow" style="font-size:18px;font-weight:700">→</div>
        <div class="tz-gate-card target">
          <div class="tz-gate-card-label">目标时区</div>
          <div class="tz-gate-card-val mono">${esc(targetIana)}</div>
          <div class="tz-gate-card-sub">${esc(targetZh)}</div>
        </div>
      </div>

      <div class="tz-gate-section">
        切换后可观察<strong>电脑桌面右下角任务栏时间</strong>是否同步变化，确认一致即可启动（用完可在桌面端卡片一键恢复北京）。
      </div>
    `;

    const buttons = [{ label: "取消", cls: "btn-subtle", onClick: closeModal }];

    if (targetWin) {
      buttons.push({
        label: "一键切换时区",
        cls: "btn-primary",
        onClick: () => {
          callBridgeAction("set_windows_tz", { win_tz_id: targetWin });
        },
      });
    } else {
      buttons.push({
        label: "打开系统设置",
        cls: "btn-secondary",
        onClick: () => {
          state.bridge?.openWindowsTimezoneSettings((resStr) => {
            const r = JSON.parse(resStr);
            if (!r.ok) showToast(r.error || "无法打开系统时区设置", "bad");
          });
        },
      });
      buttons.push({
        label: "重新检测",
        cls: "btn-primary",
        onClick: () => {
          const accId = info.account_id || state.currentAccountId;
          state.bridge?.checkDesktopTimezone(accId, (resStr) => {
            const chk = JSON.parse(resStr);
            if (chk.ok) {
              closeModal();
              showToast(`时区已对齐 (${chk.target_iana})`, "ok");
            } else {
              showToast(`仍未对齐：当前为 ${chk.current_iana || chk.current_win_tz || "未知"}`, "bad");
              openDesktopTzGateModal({ ...info, ...chk, target: launchTarget });
            }
          });
        },
      });
    }

    openModal("启动前需对齐本机时区", bodyHtml, buttons);
  }

  function confirmDeleteAccount(id) {
    if (!id) return;
    openModal(
      "确认删除账号",
      `
        <p style="margin:0 0 12px;color:var(--text-secondary)">确定移除账号 <strong style="color:#fff">${esc(id)}</strong>？</p>
        <label class="switch-item" style="display:flex;align-items:flex-start;gap:8px;padding:10px 12px;border-radius:8px;background:rgba(255,255,255,0.04);border:1px solid var(--border-subtle);cursor:pointer">
          <input type="checkbox" id="chkPurgeAccData" checked style="margin-top:2px">
          <span style="font-size:12.5px;line-height:1.45;color:var(--text-primary)">
            同时彻底清理本地浏览器数据、沙盒残留、日志与密钥<span style="color:var(--text-muted)">（不留垃圾；取消勾选则仅移除配置）</span>
          </span>
        </label>
      `,
      [
        { label: "取消", cls: "btn-subtle", onClick: closeModal },
        {
          label: "确认删除",
          cls: "btn-danger-soft",
          onClick: () => {
            const purge = Boolean($("chkPurgeAccData")?.checked);
            state.bridge?.deleteAccount(JSON.stringify({ account_id: id, purge_data: purge }), (resStr) => {
              const res = JSON.parse(resStr);
              if (res.ok) {
                closeModal();
                if (state.currentAccountId === id) state.currentAccountId = null;
                showToast(
                  purge ? `已彻底删除账号 ${id} 并清理本地数据` : `已移除账号 ${id}（保留本地数据）`,
                  "warn"
                );
              } else {
                showToast(res.error || "删除失败", "bad");
              }
            });
          },
        },
      ]
    );
  }

  function callBridgeAction(action, params = {}) {
    if (!state.bridge) return;
    setBusy(1);
    state.bridge.runAction(JSON.stringify({ action, account_id: state.currentAccountId, ...params }));
  }

  function buildAccountSavePayload() {
    const curAcc = getCurrentAccount();
    return {
      account_id: $("f_acc_id").value.trim(),
      profile: {
        display_name: $("f_display_name").value.trim(),
        enabled: $("f_enabled").checked,
        accent_color: state.selectedAccent,
        mihomo_port: Number($("f_mihomo_port").value),
        controller_port: Number($("f_controller_port").value),
        cdp_port: Number($("f_cdp_port").value),
        sandbox_mode: $("f_sandbox_mode").value,
        expected_exit_ip: $("f_expected_ip").value.trim() || "203.0.113.100",
        expected_country: $("f_expected_country").value.trim(),
        strict_ip_lock: $("f_strict_ip").checked,
        block_datacenter_ip: $("f_block_dc").checked,
        kill_switch_enabled: $("f_kill_switch").checked,
        cdp_timezone_override: $("f_cdp_tz").checked,
        timezone: $("f_timezone").value.trim(),
        language: $("f_language").value,
        locale: $("f_locale").value.trim(),
        allow_wsl_lan: Boolean(curAcc?.allow_wsl_lan ?? false),
        ipv6: false,
        use_relay: $("f_use_relay").checked,
        relay_strategy: $("f_relay_strategy").value,
        relay_type: $("f_relay_type").value,
        relay_port: Number($("f_relay_port").value),
        relay_cipher: $("f_relay_cipher").value.trim(),
        relay_network: $("f_relay_network").value.trim(),
        relay_udp: $("f_relay_udp").checked,
        relay_tls: $("f_relay_tls").checked,
        exit_type: $("f_exit_type").value,
        exit_port: Number($("f_exit_port").value),
        exit_udp: $("f_exit_udp").checked,
        exit_tls: $("f_exit_tls").checked,
        browser_default: state.webappBrowser || curAcc?.browser?.default || "chrome",
        browser_start_url: $("f_start_url").value.trim(),
        isolate_appdata: $("f_isolate_appdata").checked,
        code_backend: curAcc?.claude_code?.backend || "native",
        workspace_dir: curAcc?.claude_code?.workspace_dir || "[TARGET_PATH]",
        wsl_distro: curAcc?.claude_code?.wsl_distro || `claude-${$("f_acc_id").value.trim()}`,
        wsl_network_mode: curAcc?.claude_code?.wsl_network_mode || "auto",
      },
      secrets: {
        relay_server: $("f_relay_server").value,
        relay_username: $("f_relay_username").value,
        relay_password: $("f_relay_password").value,
        relay_uuid: $("f_relay_uuid").value,
        relay_sni: $("f_relay_sni").value,
        exit_server: $("f_exit_server").value,
        exit_user: $("f_exit_user").value,
        exit_pass: $("f_exit_pass").value,
      },
    };
  }

  function bindEvents() {
    document.querySelectorAll(".nav-item").forEach((btn) => {
      btn.addEventListener("click", () => switchView(btn.dataset.view));
    });

    // 底部日志抽屉折叠
    $("logBarToggle").addEventListener("click", (e) => {
      if (e.target.id === "btnClearLog") return;
      const dock = $("logDock");
      const open = dock.classList.toggle("open");
      $("logCaret").textContent = open ? "日志 ▾" : "日志 ▴";
    });
    $("btnClearLog").addEventListener("click", (e) => {
      e.stopPropagation();
      state.logs = [];
      $("logLines").innerHTML = "";
      $("logLatestText").textContent = "日志已清空";
    });

    // Hero 按钮
    $("btnHeroPrimary").addEventListener("click", () => {
      state.shieldMatrixExpanded = true;
      renderLaunchpad();
      callBridgeAction("check_egress");
    });
    const toggleShieldMatrix = () => {
      state.shieldMatrixExpanded = !state.shieldMatrixExpanded;
      renderLaunchpad();
    };
    $("shieldLiveBanner")?.addEventListener("click", toggleShieldMatrix);
    $("shieldLiveBanner")?.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        toggleShieldMatrix();
      }
    });
    $("metricLeakTile")?.addEventListener("click", toggleShieldMatrix);
    $("btnHeroRestart").addEventListener("click", () => callBridgeAction("mihomo_restart"));
    $("btnHeroStop").addEventListener("click", () => callBridgeAction("mihomo_stop"));
    $("btnGoSetup").addEventListener("click", () => {
      switchView("account");
      setTimeout(() => {
        const inp = $("f_exit_quick_parse");
        if (inp) {
          inp.focus();
          inp.scrollIntoView({ behavior: "smooth", block: "center" });
        }
      }, 60);
    });
    $("btnAlignTz").addEventListener("click", () => {
      const tz = $("btnAlignTz").dataset.targetTz;
      if (!tz || !state.currentAccountId) return;
      state.bridge?.alignAccountTimezone(state.currentAccountId, tz, (resStr) => {
        const res = JSON.parse(resStr);
        if (res.ok) {
          state.accountFormDirty = false;
          populateAccountForm();
          showToast(`已一键对齐时区为 ${res.timezone}`, "ok");
        } else {
          showToast(res.error || "对齐失败", "bad");
        }
      });
    });

    // 启动台按钮
    $("btnLaunchWebapp")?.addEventListener("click", () => {
      callBridgeAction("launch", { target: "webapp", browser_kind: state.webappBrowser || "chrome" });
    });
    document.querySelectorAll("#webappBrowserSeg .seg-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.webappBrowser = btn.dataset.bkind || "chrome";
        document.querySelectorAll("#webappBrowserSeg .seg-btn").forEach((b) => {
          b.classList.toggle("active", b.dataset.bkind === state.webappBrowser);
        });
      });
    });
    document.querySelectorAll("[data-launch]").forEach((btn) => {
      btn.addEventListener("click", () => callBridgeAction("launch", { target: btn.dataset.launch }));
    });
    $("btnOpenObservatory")?.addEventListener("click", () => {
      $("verifyDropdown")?.classList.add("hidden");
      callBridgeAction("open_egress_observatory", {
        browser_kind: state.webappBrowser || "chrome",
        site: "egress",
      });
    });
    $("btnVerifyMenuToggle")?.addEventListener("click", (e) => {
      e.stopPropagation();
      $("verifyDropdown")?.classList.toggle("hidden");
    });
    document.querySelectorAll("[data-verify-site]").forEach((btn) => {
      btn.addEventListener("click", (e) => {
        e.stopPropagation();
        $("verifyDropdown")?.classList.add("hidden");
        callBridgeAction("open_egress_observatory", {
          browser_kind: state.webappBrowser || "chrome",
          site: btn.dataset.verifySite || "egress",
        });
      });
    });
    document.addEventListener("click", (e) => {
      const wrap = $("verifyMenuWrap");
      const dd = $("verifyDropdown");
      if (dd && !dd.classList.contains("hidden") && wrap && !wrap.contains(e.target)) {
        dd.classList.add("hidden");
      }
    });
    $("btnExportDiag")?.addEventListener("click", () => callBridgeAction("export_diagnostics"));
    $("btnStopAccount").addEventListener("click", () => callBridgeAction("stop_account"));
    $("btnStopAll").addEventListener("click", () => callBridgeAction("stop_all"));

    // 预览弹窗
    const showPreview = (title, text) => {
      openModal(title, `<pre>${esc(text)}</pre>`, [
        {
          label: "复制全部",
          cls: "btn-subtle",
          onClick: () => {
            navigator.clipboard?.writeText(text);
            showToast("已复制到剪贴板", "ok");
          },
        },
        { label: "关闭", cls: "btn-primary", onClick: closeModal },
      ]);
    };
    $("btnPreviewDryRun").addEventListener("click", () => {
      state.bridge?.previewDryRun(state.currentAccountId, (text) => showPreview(`启动命令预览 · ${state.currentAccountId}`, text));
    });
    const openYaml = () => {
      state.bridge?.previewMihomoYaml(state.currentAccountId, (text) => showPreview(`Mihomo 链式配置 · ${state.currentAccountId}`, text));
    };
    $("btnPreviewYaml").addEventListener("click", openYaml);
    $("btnCfgPreviewYaml").addEventListener("click", openYaml);
    $("btnPreviewSandboxie").addEventListener("click", () => {
      state.bridge?.previewSandboxieIni(state.currentAccountId, (text) =>
        showPreview(`Sandboxie WFP 隔离策略 · ${state.currentAccountId}`, text)
      );
    });
    $("btnCfgApplySandboxie").addEventListener("click", () => {
      state.bridge?.applySandboxieBox(state.currentAccountId, (resStr) => {
        const res = JSON.parse(resStr);
        showToast(res.detail || res.error || "操作完成", res.applied ? "ok" : "warn");
      });
    });

    // IP 纯净度扣分明细弹窗
    $("btnPurityDetail")?.addEventListener("click", () => {
      const acc = getCurrentAccount();
      const chk = getCurrentAudit()?.last_check || acc?.last_check;
      const p = chk?.purity;
      if (!p) return;
      const rows = (p.breakdown || [])
        .map(
          (b) =>
            `<tr><td>${esc(b.item)}</td><td class="mono" style="color:${b.delta >= 0 ? "var(--ok)" : "var(--bad)"}">${b.delta >= 0 ? "+" + b.delta : b.delta}</td><td class="mono">${esc(b.detail)}</td><td>${esc(b.source)}</td></tr>`
        )
        .join("");
      openModal(
        `多源交叉 IP 体检明细 · ${chk.actual_ip || ""}`,
        `<p style="margin:0 0 10px;color:var(--text-secondary)">综合得分：<strong style="color:#fff">${esc(p.trust_score)}/100 (${esc(p.grade || "-")})</strong> · 共识：${esc(p.country_consensus || "-")} · 来源：${esc(p.source || "-")}</p>
         <table class="data-table compact"><thead><tr><th>评估维度</th><th>分值</th><th>详情</th><th>数据源</th></tr></thead><tbody>${rows}</tbody></table>`,
        [{ label: "关闭", cls: "btn-primary", onClick: closeModal }]
      );
    });

    // 一键洗白换机 & 归档回滚弹窗
    $("btnResetProfile").addEventListener("click", () => {
      const acc = getCurrentAccount();
      if (!acc) return;
      const archivesHtml = (acc.archives || [])
        .slice(0, 6)
        .map(
          (a) =>
            `<div class="archive-row"><span class="mono">${esc(a.name)} (${esc(a.modified_at)})</span><button type="button" class="btn btn-subtle btn-sm" data-restore="${esc(a.name)}">恢复此备份</button></div>`
        )
        .join("");
      openModal(
        `一键洗白换机 · ${acc.account_id}`,
        `<p style="margin:0 0 10px;color:var(--text-secondary)">将自动停止 <strong style="color:#fff">${esc(acc.account_id)}</strong> 所有进程与沙盒，将当前浏览器/桌面登录态打包压缩归档至 <code>runtime/archives/</code> 后彻底清理环境。</p>
         ${archivesHtml ? `<div style="margin-top:12px"><strong style="font-size:12px;color:var(--text-secondary)">已有历史归档（可随时一键回滚）：</strong>${archivesHtml}</div>` : ""}`,
        [
          { label: "取消", cls: "btn-subtle", onClick: closeModal },
          {
            label: "确认洗白并重建干净环境",
            cls: "btn-danger-soft",
            onClick: () => {
              state.bridge?.resetAccountProfile(acc.account_id, (resStr) => {
                const res = JSON.parse(resStr);
                closeModal();
                if (res.ok) showToast(`洗白完成：已归档 ${res.files_archived} 个文件`, "ok");
                else showToast(res.error || "洗白失败", "bad");
              });
            },
          },
        ]
      );
      document.querySelectorAll("[data-restore]").forEach((btn) => {
        btn.addEventListener("click", () => {
          const name = btn.dataset.restore;
          state.bridge?.restoreAccountArchive(acc.account_id, name, (resStr) => {
            const res = JSON.parse(resStr);
            closeModal();
            if (res.ok) showToast(`已恢复归档 ${name}`, "ok");
            else showToast(res.error || "恢复失败", "bad");
          });
        });
      });
    });

    // Clash Verge 一键节点导入弹窗（支持从「第一跳中转」或「第二跳静态出口」入口打开）
    const openClashImportModal = (defaultRole) => {
      const accId = state.currentAccountId;
      if (!accId) return;
      state.bridge?.listClashVergeNodes((resStr) => {
        const res = JSON.parse(resStr);
        if (!res.ok || !res.found) {
          showToast(res.error || "未检测到本机 Clash Verge Rev 节点配置", "warn");
          return;
        }
        const rawNodes = res.nodes || [];
        // 选第二跳出口时，将本地独立配置（通常是住宅节点）排在前面方便一眼选到
        const nodes =
          defaultRole === "exit"
            ? [...rawNodes].sort((a, b) => (a.profile_type === "local" ? 0 : 1) - (b.profile_type === "local" ? 0 : 1))
            : rawNodes;
        const profiles = res.profiles || [];
        if (nodes.length === 0) {
          showToast("Clash Verge 中未发现可导入的有效节点", "warn");
          return;
        }
        const profOpts = [`<option value="">全部订阅 (${nodes.length})</option>`]
          .concat(profiles.map((p) => `<option value="${esc(p.file)}">${esc(p.name)} (${p.node_count})</option>`))
          .join("");
        const modalTitle =
          defaultRole === "exit"
            ? `从 Clash Verge 选择第二跳出口 → ${accId}`
            : `从 Clash Verge 选择第一跳中转 → ${accId}`;
        openModal(
          modalTitle,
          `<div class="clash-toolbar">
             <select id="cvProfileFilter">${profOpts}</select>
             <input type="text" id="cvSearchInput" placeholder="搜索节点名 / 协议 (http, socks5, ss, vless...)">
           </div>
           <div class="clash-node-list" id="cvNodeList"></div>`,
          [{ label: "关闭", cls: "btn-subtle", onClick: closeModal }]
        );

        const renderList = () => {
          const pf = $("cvProfileFilter").value;
          const kw = $("cvSearchInput").value.trim().toLowerCase();
          const listEl = $("cvNodeList");
          const filtered = nodes.filter(
            (n) =>
              (!pf || n.profile_file === pf) &&
              (!kw || n.name.toLowerCase().includes(kw) || n.type.includes(kw) || n.profile_name.toLowerCase().includes(kw))
          );
          listEl.innerHTML = "";
          filtered.slice(0, 120).forEach((n) => {
            const row = document.createElement("div");
            row.className = "clash-node-row";
            const btnsHtml =
              defaultRole === "exit"
                ? `<button type="button" class="btn btn-primary btn-sm" data-imp="exit">设为静态出口</button>
                   <button type="button" class="btn btn-subtle btn-sm" data-imp="relay">设为主中转</button>`
                : `<button type="button" class="btn btn-primary btn-sm" data-imp="relay">设为主中转</button>
                   <button type="button" class="btn btn-subtle btn-sm" data-imp="fallback">+备用池</button>
                   <button type="button" class="btn btn-secondary btn-sm" data-imp="exit">设为出口</button>`;
            row.innerHTML = `
              <div class="clash-node-info">
                <div class="clash-node-name">${esc(n.name)}</div>
                <div class="clash-node-meta mono">${esc(n.type.toUpperCase())} · ${esc(n.server_hint)}:${esc(n.port)} · ${esc(n.profile_name)}</div>
              </div>
              <div class="clash-node-btns">${btnsHtml}</div>
            `;
            row.querySelectorAll("[data-imp]").forEach((b) => {
              b.addEventListener("click", () => {
                const role = b.dataset.imp;
                state.forceNextFormRefresh = true;
                state.accountFormDirty = false;
                state.bridge?.importClashNode(
                  JSON.stringify({
                    account_id: accId,
                    profile_file: n.profile_file,
                    index: n.index,
                    role,
                  }),
                  (impStr) => {
                    const imp = JSON.parse(impStr);
                    if (imp.ok) {
                      state.accountFormDirty = false;
                      populateAccountForm();
                      const tip =
                        role === "exit"
                          ? `已导入「${n.name}」为静态出口，点右上角「保存并自动锁定 IP/时区」即可生效`
                          : `已脱敏导入「${n.name}」到 ${accId}.${role}`;
                      showToast(tip, "ok");
                      if (role !== "fallback") closeModal();
                    } else {
                      showToast(imp.error || "导入失败", "bad");
                    }
                  }
                );
              });
            });
            listEl.appendChild(row);
          });
        };
        $("cvProfileFilter").addEventListener("change", renderList);
        $("cvSearchInput").addEventListener("input", renderList);
        renderList();
      });
    };
    $("btnOpenClashImport").addEventListener("click", () => openClashImportModal("relay"));
    $("btnOpenClashImportExit").addEventListener("click", () => openClashImportModal("exit"));

    // 监控页
    $("btnAuditNow").addEventListener("click", () => state.bridge?.triggerAudit(false, false));
    $("btnAuditWithIp").addEventListener("click", () => {
      setBusy(1);
      state.bridge?.triggerAudit(true, false);
    });
    $("chkAutoAudit").addEventListener("change", (e) => state.bridge?.setAutoAudit(e.target.checked));
    $("chkIpWatchdog").addEventListener("change", (e) => state.bridge?.setIpWatchdog(e.target.checked));

    // 配置页交互
    document.querySelectorAll("#relayModeSeg .seg-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.relayMode = btn.dataset.rmode;
        if (state.relayMode === "local") {
          $("f_relay_type").value = "http";
          if (!$("f_relay_server").value || $("f_relay_server").value.includes("example.com")) {
            $("f_relay_server").value = "127.0.0.1";
            $("f_relay_port").value = 7897;
          }
        }
        updateRelayFieldVisibility();
      });
    });
    // 监听表单编辑态：防止 3s 后台防漏巡检刷新覆盖用户尚未保存的勾选或输入
    const markAccountDirty = (e) => {
      if (e.target && e.target.id !== "f_exit_quick_parse") {
        state.accountFormDirty = true;
      }
    };
    $("view-account")?.addEventListener("input", markAccountDirty);
    $("view-account")?.addEventListener("change", markAccountDirty);
    $("view-settings")?.addEventListener("input", () => { state.globalFormDirty = true; });
    $("view-settings")?.addEventListener("change", () => { state.globalFormDirty = true; });

    $("f_use_relay").addEventListener("change", () => {
      state.accountFormDirty = true;
      updateRelayEnabledUI();
      renderQuickConfigSummaries();
    });
    $("btnAddRelayHop")?.addEventListener("click", () => {
      $("f_use_relay").checked = true;
      state.accountFormDirty = true;
      updateRelayEnabledUI();
      renderQuickConfigSummaries();
      $("relayPanelCard")?.scrollIntoView({ behavior: "smooth", block: "nearest" });
    });
    $("btnRemoveRelayHop")?.addEventListener("click", () => {
      $("f_use_relay").checked = false;
      state.accountFormDirty = true;
      updateRelayEnabledUI();
      renderQuickConfigSummaries();
    });
    $("f_relay_type").addEventListener("change", updateRelayFieldVisibility);
    $("btnPresetDetectedProxy").addEventListener("click", () => {
      const lp = state.data?.detected?.local_proxy;
      const scheme = lp?.ok ? (lp.scheme || "http") : "http";
      const host = lp?.ok ? (lp.host || "127.0.0.1") : "127.0.0.1";
      const port = lp?.ok ? lp.port : 7897;
      state.relayMode = "local";
      $("f_relay_type").value = scheme;
      $("f_relay_server").value = host;
      $("f_relay_port").value = port;
      $("f_relay_username").value = "";
      $("f_relay_password").value = "";
      state.accountFormDirty = true;
      updateRelayFieldVisibility();
      renderQuickConfigSummaries();
      showToast(`已设为复用本机代理 (${host}:${port})`, "ok");
    });
    $("btnPresetVerge").addEventListener("click", () => {
      state.relayMode = "local";
      $("f_relay_type").value = "http";
      $("f_relay_server").value = "127.0.0.1";
      $("f_relay_port").value = 7897;
      $("f_relay_password").value = "";
      state.accountFormDirty = true;
      updateRelayFieldVisibility();
      renderQuickConfigSummaries();
      showToast("已填入本机 Clash Verge (127.0.0.1:7897)", "ok");
    });
    $("btnPreset7890").addEventListener("click", () => {
      state.relayMode = "local";
      $("f_relay_type").value = "http";
      $("f_relay_server").value = "127.0.0.1";
      $("f_relay_port").value = 7890;
      $("f_relay_password").value = "";
      state.accountFormDirty = true;
      updateRelayFieldVisibility();
      renderQuickConfigSummaries();
      showToast("已填入本机代理 (127.0.0.1:7890)", "ok");
    });

    const doParseExitProxy = () => {
      const raw = $("f_exit_quick_parse").value.trim();
      if (!raw) return;
      state.bridge?.parseProxyString(raw, (resStr) => {
        const res = JSON.parse(resStr);
        if (!res.ok) {
          showToast(res.error || "解析失败", "bad");
          return;
        }
        const p = res.parsed;
        $("f_exit_type").value = p.type;
        $("f_exit_server").value = p.server;
        $("f_exit_port").value = p.port;
        $("f_exit_user").value = p.username || "";
        $("f_exit_pass").value = p.password || "";
        $("f_exit_tls").checked = Boolean(p.tls);
        $("f_exit_udp").checked = Boolean(p.udp);
        $("f_exit_quick_parse").value = "";
        state.accountFormDirty = true;
        renderQuickConfigSummaries();
        showToast(`已自动拆分填入 ${p.type.toUpperCase()} (${p.server}:${p.port})，可直接点右上角「保存并自动锁定」`, "ok");
      });
    };
    $("btnParseExitProxy").addEventListener("click", doParseExitProxy);
    $("f_exit_quick_parse").addEventListener("keydown", (e) => {
      if (e.key === "Enter") {
        e.preventDefault();
        doParseExitProxy();
      }
    });
    $("f_language").addEventListener("change", (e) => {
      $("f_locale").value = e.target.value.replace("-", "_") + ".UTF-8";
    });
    document.querySelectorAll(".pw-eye").forEach((btn) => {
      btn.addEventListener("click", () => {
        const inp = $(btn.dataset.target);
        const show = inp.type === "password";
        inp.type = show ? "text" : "password";
        btn.textContent = show ? "隐藏" : "显示";
      });
    });
    // 通用按钮加载态（防止用户感觉点击无反馈或重复提交）
    const setButtonLoading = (btn, loading, loadingText = "处理中…") => {
      if (!btn) return;
      if (loading) {
        if (!btn.dataset.origHtml) btn.dataset.origHtml = btn.innerHTML;
        btn.disabled = true;
        btn.classList.add("is-loading");
        btn.innerHTML = `<span class="btn-spinner" aria-hidden="true"></span>${esc(loadingText)}`;
      } else {
        btn.disabled = false;
        btn.classList.remove("is-loading");
        if (btn.dataset.origHtml) {
          btn.innerHTML = btn.dataset.origHtml;
          delete btn.dataset.origHtml;
        }
      }
    };
    state.setButtonLoading = setButtonLoading;

    // 保存账号（支持「仅保存」或「保存并自动试连锁定出口 IP 与地理时区」）
    $("btnCfgSave").addEventListener("click", () => {
      const btn = $("btnCfgSave");
      const payload = buildAccountSavePayload();
      state.forceNextFormRefresh = true;
      setButtonLoading(btn, true, "正在保存…");
      state.bridge?.saveAccount(JSON.stringify(payload), (resStr) => {
        setButtonLoading(btn, false);
        const res = JSON.parse(resStr);
        if (res.ok) {
          state.accountFormDirty = false;
          populateAccountForm();
          showToast(`已保存 ${payload.account_id}（配置与密钥已分离落盘）`, "ok");
        } else {
          showToast(res.error || "保存失败", "bad");
        }
      });
    });

    $("btnCfgSaveAndLock").addEventListener("click", () => {
      const btnLock = $("btnCfgSaveAndLock");
      const btnSave = $("btnCfgSave");
      const payload = buildAccountSavePayload();
      state.forceNextFormRefresh = true;
      setButtonLoading(btnLock, true, "正在保存并探测 IP/时区…");
      if (btnSave) btnSave.disabled = true;
      state.bridge?.saveAccount(JSON.stringify(payload), (resStr) => {
        const res = JSON.parse(resStr);
        if (!res.ok) {
          setButtonLoading(btnLock, false);
          if (btnSave) btnSave.disabled = false;
          showToast(res.error || "保存失败", "bad");
          return;
        }
        state.accountFormDirty = false;
        setButtonLoading(btnLock, true, "正在试连并锁定 IP/时区…");
        state.forceNextFormRefresh = true;
        callBridgeAction("probe_and_lock");
      });
    });

    $("btnTestExit").addEventListener("click", () => {
      const btnTest = $("btnTestExit");
      const payload = buildAccountSavePayload();
      const box = $("exitTestResult");
      setButtonLoading(btnTest, true, "测试出口中…");
      if (box) {
        box.dataset.accountId = payload.account_id;
        box.className = "exit-test-result testing";
        box.innerHTML = `<div class="exit-test-title">正在测试出口节点（${payload.profile.use_relay ? "中转 + 出口双跳" : "单跳直连出口"}）…</div><div class="exit-test-sub">正在检测真实出口 IP、延迟、多源纯净度与 claude.ai 连通性（不会修改当前已锁定的 IP）</div>`;
      }
      state.forceNextFormRefresh = true;
      state.bridge?.saveAccount(JSON.stringify(payload), (resStr) => {
        const res = JSON.parse(resStr);
        if (!res.ok) {
          setButtonLoading(btnTest, false);
          if (box) {
            box.className = "exit-test-result bad";
            box.innerHTML = `<div class="exit-test-title">配置校验未通过</div><div class="exit-test-sub">${esc(res.error || "保存失败")}</div>`;
          }
          showToast(res.error || "保存失败", "bad");
          return;
        }
        state.accountFormDirty = false;
        callBridgeAction("test_exit");
      });
    });

    // 新增账号
    $("btnAddAccount").addEventListener("click", () => {
      const nextNum = (state.data?.accounts?.length || 0) + 1;
      openModal(
        "新建隔离账号",
        `<label class="field"><span>账号 ID（字母/数字/_/-）</span><input type="text" id="newAccInput" class="mono" value="acc${nextNum}" placeholder="如 acc4"></label>`,
        [
          { label: "取消", cls: "btn-subtle", onClick: closeModal },
          {
            label: "创建并配置",
            cls: "btn-primary",
            onClick: () => {
              const id = $("newAccInput").value.trim();
              if (!id) return;
              state.bridge?.createAccount(id, (resStr) => {
                const res = JSON.parse(resStr);
                if (res.ok) {
                  closeModal();
                  state.currentAccountId = id;
                  switchView("account");
                  showToast(`已创建账号 ${id}`, "ok");
                } else {
                  showToast(res.error || "创建失败", "bad");
                }
              });
            },
          },
        ]
      );
      setTimeout(() => $("newAccInput")?.focus(), 40);
    });

    // 删除账号（侧边栏快捷 × 与高级面板共用同一安全确认弹窗）
    $("btnCfgDelete").addEventListener("click", () => {
      if (state.currentAccountId) confirmDeleteAccount(state.currentAccountId);
    });

    // 全局设置
    document.querySelectorAll("[data-pick-file]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const targetId = btn.dataset.pickFile;
        state.bridge?.pickFile("选择可执行文件", (path) => {
          if (path) $(targetId).value = path;
        });
      });
    });
    $("btnOpenConfigDir").addEventListener("click", () => state.bridge?.openConfigDir());
    $("appVersion")?.addEventListener("click", () => {
      switchView("settings");
      $("btnCheckUpdate")?.click();
    });
    $("btnCheckUpdate")?.addEventListener("click", () => {
      const el = $("updateStatusText");
      if (el) {
        el.textContent = "正在连接 GitHub 检查最新版本…";
        el.style.color = "var(--text-secondary)";
      }
      callBridgeAction("check_update");
    });
    $("btnDoUpdate")?.addEventListener("click", () => {
      const el = $("updateStatusText");
      if (el) {
        el.textContent = "正在执行一键安全更新（保留 config/ 与 runtime/）…";
        el.style.color = "var(--text-secondary)";
      }
      callBridgeAction("do_update");
    });
    $("btnRestartAfterUpdate")?.addEventListener("click", () => {
      callBridgeAction("restart_app");
    });
    $("btnInstallSandboxie").addEventListener("click", () => {
      state.bridge?.openSandboxieInstaller((resStr) => {
        const res = JSON.parse(resStr);
        if (res.ok) showToast("已打开 Sandboxie-Plus 安装向导，请确认 UAC 完成安装", "ok");
        else showToast(res.error || "未找到安装包", "bad");
      });
    });
    $("btnSaveGlobal").addEventListener("click", () => {
      const payload = {
        mihomo_bin: $("g_mihomo_bin").value.trim() || "auto",
        claude_desktop_bin: $("g_desktop_bin").value.trim() || "auto",
        chrome_bin: $("g_chrome_bin").value.trim() || "auto",
        edge_bin: $("g_edge_bin").value.trim() || "auto",
        sandboxie_bin: $("g_sandboxie_bin").value.trim() || "auto",
        browser_proxy_scheme: $("g_proxy_scheme").value,
        kill_switch_action: $("g_kill_action").value,
        ip_watchdog_interval_sec: Math.max(10, Number($("g_watchdog_interval").value) || 30),
        strict_ip_lock: $("g_strict_ip").checked,
        enable_ip_purity_check: $("g_enable_purity").checked,
        multi_source_purity: $("g_multi_purity").checked,
        kill_switch_enabled: $("g_kill_enabled").checked,
        block_datacenter_ip: $("g_block_dc").checked,
        minimize_to_tray: $("g_minimize_tray").checked,
      };
      state.forceNextFormRefresh = true;
      state.bridge?.saveGlobalSettings(JSON.stringify(payload), (resStr) => {
        const res = JSON.parse(resStr);
        if (res.ok) {
          state.globalFormDirty = false;
          populateGlobalForm();
          showToast("全局设置已保存", "ok");
        } else {
          showToast(res.error || "保存失败", "bad");
        }
      });
    });

    $("modalClose").addEventListener("click", closeModal);
    $("modalBackdrop").addEventListener("click", (e) => {
      if (e.target.id === "modalBackdrop") closeModal();
    });
  }

  function applyStatePayload(jsonStr, forceFormRefresh = false) {
    const incoming = JSON.parse(jsonStr);
    state.data = incoming;
    const accounts = incoming.accounts || [];
    if (!state.currentAccountId || !accounts.some((a) => a.account_id === state.currentAccountId)) {
      state.currentAccountId = accounts[0]?.account_id || null;
      if (accounts[0]) {
        state.codeBackend = accounts[0].claude_code?.backend || "native";
        state.webappBrowser = (accounts[0].browser?.default || "chrome").toLowerCase();
      }
    }
    const shouldForce = Boolean(forceFormRefresh || state.forceNextFormRefresh);
    state.forceNextFormRefresh = false;
    renderAll(shouldForce);
  }

  function initWebChannel() {
    if (typeof QWebChannel === "undefined" || !window.qt?.webChannelTransport) {
      appendLog("WARN", "未检测到 Qt WebChannel 传输层");
      return;
    }
    new QWebChannel(window.qt.webChannelTransport, (channel) => {
      state.bridge = channel.objects.bridge;

      state.bridge.stateUpdated.connect((jsonStr) => applyStatePayload(jsonStr, false));
      state.bridge.auditTicked?.connect((ts) => {
        if (state.data) state.data.audited_at = ts;
        const el = $("monitorLastTime");
        if (el) el.textContent = `最近巡检：${ts || "-"}`;
      });
      state.bridge.logAppended.connect((jsonStr) => {
        const item = JSON.parse(jsonStr);
        appendLog(item.level, item.message, item.ts);
      });
      state.bridge.actionFinished.connect((jsonStr) => {
        setBusy(-1);
        const res = JSON.parse(jsonStr);
        if (res.action === "probe_and_lock") {
          state.setButtonLoading?.($("btnCfgSaveAndLock"), false);
          if ($("btnCfgSave")) $("btnCfgSave").disabled = false;
        } else if (res.action === "test_exit") {
          state.setButtonLoading?.($("btnTestExit"), false);
        }
        if (res.action === "launch" && res.detail?.blocked_by === "desktop_timezone") {
          openDesktopTzGateModal(res.detail);
        } else if (res.action === "set_windows_tz" && res.ok && state.pendingTzGate) {
          const gate = state.pendingTzGate;
          const accId = gate.account_id || state.currentAccountId;
          state.bridge?.checkDesktopTimezone(accId, (chkStr) => {
            const chk = JSON.parse(chkStr);
            if (chk.ok) {
              closeModal();
            } else {
              openDesktopTzGateModal({ ...gate, ...chk });
            }
          });
        } else if (res.action === "check_update" && res.detail) {
          const el = $("updateStatusText");
          const d = res.detail;
          if (el) {
            el.textContent = d.message || (res.ok ? "检查完成" : "检查失败");
            el.style.color = !res.ok ? "var(--bad)" : d.has_update ? "var(--warn)" : "var(--ok)";
          }
        } else if (res.action === "do_update" && res.detail) {
          const el = $("updateStatusText");
          const d = res.detail;
          if (el) {
            el.textContent = d.message || (res.ok ? "更新完成" : "更新失败");
            el.style.color = !res.ok ? "var(--bad)" : "var(--ok)";
          }
          if (res.ok && d.needs_restart) {
            $("btnRestartAfterUpdate")?.classList.remove("hidden");
          }
        }
        if (res.action === "test_exit" && res.detail) {
          const d = res.detail;
          const box = $("exitTestResult");
          if (box && (!d.account_id || d.account_id === state.currentAccountId)) {
            box.dataset.accountId = d.account_id || state.currentAccountId || "";
            if (d.ok) {
              const modeTxt = d.use_relay ? "双跳中转" : "单跳直连";
              const purTxt =
                d.score != null ? `纯净度 [${esc(d.grade || "-")}] ${esc(d.score)}/100 (${esc(d.ip_type || "未知")})` : "纯净度未知";
              const claudeTxt = d.claude_ok ? `claude.ai 可达 (${esc(d.claude_ms ?? "-")}ms)` : "claude.ai 不可达";
              const tzTxt = d.geo_timezone ? ` · 地理时区 ${esc(d.geo_timezone)}` : "";
              const orgTxt = d.org ? ` · ${esc(d.org)}` : "";
              box.className = "exit-test-result ok";
              box.innerHTML = `
                <div class="exit-test-head">
                  <div class="exit-test-title mono">✓ 出口连通正常 (${modeTxt}) · ${esc(d.ip)} (${esc(d.country)}/${esc(d.colo)}, ${esc(d.latency_ms ?? "-")}ms)</div>
                  <div class="quick-action-group">
                    <button type="button" class="btn btn-secondary btn-sm" id="btnOpenObsFromTest">浏览器测漏</button>
                    <button type="button" class="btn btn-primary btn-sm" id="btnLockTestedExit">锁定此 IP 与时区</button>
                  </div>
                </div>
                <div class="exit-test-sub">${purTxt} · ${claudeTxt}${tzTxt}${orgTxt}</div>
              `;
              $("btnOpenObsFromTest")?.addEventListener("click", () => callBridgeAction("open_egress_observatory"));
              $("btnLockTestedExit")?.addEventListener("click", () => {
                $("f_expected_ip").value = d.ip || "";
                if (d.country && d.country !== "-") $("f_expected_country").value = d.country;
                if (d.geo_timezone) $("f_timezone").value = d.geo_timezone;
                if (d.suggested_language) {
                  $("f_language").value = d.suggested_language;
                  $("f_locale").value = d.suggested_locale || d.suggested_language.replace("-", "_") + ".UTF-8";
                }
                renderQuickConfigSummaries();
                const payload = buildAccountSavePayload();
                state.forceNextFormRefresh = true;
                state.bridge?.saveAccount(JSON.stringify(payload), (svStr) => {
                  const sv = JSON.parse(svStr);
                  if (sv.ok) {
                    state.accountFormDirty = false;
                    showToast(
                      `已锁定 ${d.ip}${d.geo_timezone ? " · " + d.geo_timezone : ""}${d.suggested_language ? " · " + d.suggested_language : ""}`,
                      "ok"
                    );
                  } else {
                    showToast(sv.error || "锁定保存失败", "bad");
                  }
                });
              });
            } else {
              const friendly = d.hop_hint || humanizeErrorText(d.error || "连接失败");
              box.className = "exit-test-result bad";
              box.innerHTML = `
                <div class="exit-test-head">
                  <div class="exit-test-title">✕ 出口测试未通过</div>
                  <button type="button" class="btn-link" id="btnShowRawLogFromTest">查看底层日志</button>
                </div>
                <div class="exit-test-sub">${esc(friendly)}</div>
              `;
              $("btnShowRawLogFromTest")?.addEventListener("click", openLogDrawer);
            }
          }
        }
        if (res.toast) showToast(res.toast, res.ok ? "ok" : "bad");
      });

      state.bridge.getBootstrapState((jsonStr) => {
        applyStatePayload(jsonStr, true);
        appendLog("INFO", `客户端已就绪 · 配置：${state.data?.config_path || ""}`);
      });
    });
  }

  bindEvents();
  initWebChannel();
})();
