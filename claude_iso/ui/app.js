(() => {
  "use strict";

  const state = {
    bridge: null,
    data: null,
    currentAccountId: null,
    currentView: "launchpad",
    codeBackend: "native",
    relayMode: "remote",
    selectedAccent: "#D97757",
    lastToastKey: "",
    lastToastAt: 0,
    busyCount: 0,
    logs: [],
  };

  const $ = (id) => document.getElementById(id);
  const esc = (v) =>
    String(v ?? "").replace(/[&<>"']/g, (ch) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[ch]));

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
  }

  function renderSidebar() {
    const d = state.data;
    if (!d) return;
    $("appVersion").textContent = `v${d.version || "0.3"}`;

    const mOk = d.detected?.mihomo?.ok;
    const sbOk = d.detected?.sandboxie?.ok;
    const dkOk = d.detected?.desktop?.ok;
    $("sidebarEnvSummary").textContent =
      (mOk ? "Mihomo" : "无Mihomo") +
      " · " +
      (sbOk ? "WFP沙盒" : "进程隔离") +
      " · " +
      (dkOk ? "Desktop" : "Web");

    const accounts = d.accounts || [];
    $("accountCount").textContent = String(accounts.length);
    const list = $("profileList");
    list.innerHTML = "";

    let totalCrit = 0;
    accounts.forEach((acc) => {
      const audit = (d.audits || {})[acc.account_id];
      if (audit && audit.has_critical_leak) totalCrit += 1;

      const card = document.createElement("button");
      card.type = "button";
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

      card.innerHTML = `
        <div class="profile-top">
          <div class="profile-id-wrap">
            <span class="${dotCls}"></span>
            <span>${esc(acc.account_id)}</span>
          </div>
          <span class="country-tag">${esc(acc.expected_country || acc.language)}</span>
        </div>
        <div class="profile-name">${esc(acc.display_name)}</div>
        <div class="profile-meta mono">:${esc(acc.mihomo_port)} · ${esc(acc.expected_exit_ip)}</div>
      `;
      card.addEventListener("click", () => {
        state.currentAccountId = acc.account_id;
        state.codeBackend = acc.claude_code?.backend || "native";
        renderAll();
      });
      list.appendChild(card);
    });

    const badge = $("navLeakBadge");
    badge.textContent = String(totalCrit);
    badge.classList.toggle("hidden", totalCrit === 0);
  }

  function renderLaunchpad() {
    const acc = getCurrentAccount();
    if (!acc) return;
    const audit = getCurrentAudit();
    const chk = audit?.last_check || acc.last_check || null;

    $("heroTitle").textContent = `${acc.account_id} · ${acc.display_name}`;
    $("heroLocalePill").textContent = `${acc.timezone} · ${acc.language}`;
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
      pill.textContent = `安全通道运行中 :${acc.mihomo_port}`;
    } else {
      pill.className = "pill pill-muted";
      pill.textContent = `通道待命 :${acc.mihomo_port}`;
    }

    $("btnHeroPrimary").textContent = running ? "多源五维体检" : "开启通道并体检";
    $("btnHeroStop").classList.toggle("hidden", !running);

    const sbInstalled = Boolean(state.data?.detected?.sandboxie?.ok);
    const sbMode = acc.sandbox_mode || "auto";
    const sbPill = $("heroSandboxPill");
    if (sbMode === "process") {
      sbPill.className = "pill pill-muted";
      sbPill.textContent = "进程隔离";
    } else if (sbInstalled) {
      sbPill.className = "pill pill-ok";
      sbPill.textContent = `WFP 硬隔离 [${acc.sandbox_name || "Box"}]`;
    } else {
      sbPill.className = "pill pill-warn";
      sbPill.textContent = sbMode === "sandboxie" ? "缺少 Sandboxie" : "降级进程隔离";
    }

    const cdpPill = $("heroCdpPill");
    const cdpSt = audit?.cdp_guard || acc.cdp_guard || {};
    if (!acc.cdp_timezone_override) {
      cdpPill.className = "pill pill-muted";
      cdpPill.textContent = "CDP 时区关闭";
    } else if (cdpSt.connected) {
      cdpPill.className = "pill pill-ok";
      cdpPill.textContent = `CDP 时区已注入 (${cdpSt.applied_count || 1})`;
    } else {
      cdpPill.className = "pill pill-soft";
      cdpPill.textContent = `CDP 待命 :${acc.cdp_port}`;
    }

    const killPill = $("heroKillPill");
    if (acc.kill_switch_enabled) {
      killPill.className = "pill pill-ok";
      killPill.textContent = `Kill Switch (${state.data?.global?.kill_switch_action || "stop_mihomo"})`;
    } else {
      killPill.className = "pill pill-muted";
      killPill.textContent = "Kill Switch 关闭";
    }

    const relayType = acc.relay?.type || "?";
    const fbCount = (acc.relay_fallbacks || []).length;
    const relayLabel = fbCount > 0 ? `中转池 ${relayType}+${fbCount}备 (${acc.relay_strategy || "fallback"})` : `中转 ${relayType}`;
    const poolNow = audit?.relay_pool_now ? ` → ${audit.relay_pool_now}` : "";
    const exitType = acc.exit?.type || "?";
    const sel = audit?.mihomo_selected_proxy ? ` (${audit.mihomo_selected_proxy})` : "";
    $("heroChainFlow").innerHTML = `
      <span class="chain-hop">本机 :${esc(acc.mihomo_port)}</span>
      <span class="chain-arrow">→</span>
      <span class="chain-hop">${esc(relayLabel)}${esc(poolNow)}</span>
      <span class="chain-arrow">→</span>
      <span class="chain-hop">静态住宅 ${esc(exitType)}${esc(sel)}</span>
      <span class="chain-arrow">→</span>
      <span class="chain-hop lock">锁死 ${esc(acc.expected_exit_ip)}</span>
    `;

    // 指标 1：出口 IP
    if (!chk) {
      $("metricExitIp").textContent = "尚未体检";
      $("metricExitIp").style.color = "var(--warn)";
      $("metricExitSub").textContent = `锁死期望：${acc.expected_exit_ip}`;
    } else if (chk.ok) {
      $("metricExitIp").textContent = `${chk.actual_ip || "-"} ✓`;
      $("metricExitIp").style.color = "var(--ok)";
      $("metricExitSub").textContent = `${chk.loc || "-"} / ${chk.colo || "-"} · ${chk.latency_ms ?? "-"} ms`;
    } else {
      $("metricExitIp").textContent = chk.actual_ip ? `拦截 ${chk.actual_ip}` : "校验失败";
      $("metricExitIp").style.color = "var(--bad)";
      $("metricExitSub").textContent = chk.reason || "与锁死 IP 不一致";
    }

    // 指标 2：纯净度
    const purity = chk?.purity || null;
    const hasBreakdown = Boolean(purity && Array.isArray(purity.breakdown) && purity.breakdown.length > 0);
    $("btnPurityDetail").classList.toggle("hidden", !hasBreakdown);
    if (purity && purity.trust_score != null) {
      const sc = Number(purity.trust_score);
      const grade = purity.grade || (sc >= 85 ? "A" : sc >= 70 ? "B" : sc >= 50 ? "C" : "D");
      $("metricPurity").innerHTML = `<span class="grade-badge grade-${esc(grade)}">${esc(grade)}</span>${sc} / 100 · ${esc(purity.ip_type || "未知")}`;
      $("metricPurity").style.color = sc >= 75 ? "var(--ok)" : sc >= 50 ? "var(--warn)" : "var(--bad)";
      $("metricPurityBar").style.width = `${Math.max(0, Math.min(100, sc))}%`;
      const cons = purity.country_consensus ? `共识 ${purity.country_consensus}` : "";
      $("metricPuritySub").textContent = [purity.asn, purity.org, cons].filter(Boolean).join(" · ") || "-";
    } else {
      $("metricPurity").textContent = "--";
      $("metricPurity").style.color = "var(--text-muted)";
      $("metricPurityBar").style.width = "0%";
      $("metricPuritySub").textContent = "点击「体检」获取多源住宅评分";
    }

    // 指标 3：Claude 连通
    const svcs = chk?.services || {};
    const svcKeys = Object.keys(svcs);
    if (svcKeys.length > 0) {
      const allOk = svcKeys.every((k) => svcs[k]?.ok);
      $("metricClaude").textContent = allOk ? "全部可达" : "部分异常";
      $("metricClaude").style.color = allOk ? "var(--ok)" : "var(--warn)";
      $("metricClaudeSub").textContent = svcKeys
        .map((k) => `${k.split(".")[0]} ${svcs[k]?.ok ? (svcs[k].ms ?? "-") + "ms" : "FAIL"}`)
        .join(" · ");
    } else {
      $("metricClaude").textContent = "待检测";
      $("metricClaude").style.color = "var(--text-secondary)";
      $("metricClaudeSub").textContent = "claude.ai · api.anthropic.com";
    }

    // 指标 4：防漏审计
    if (audit) {
      const crit = (audit.tcp_leaks?.length || 0) + (audit.udp_leaks || []).filter((f) => f.severity === "CRITICAL").length;
      const warn = (audit.tun_warnings?.length || 0) + (audit.udp_leaks || []).filter((f) => f.severity !== "CRITICAL").length + (audit.mihomo_warnings?.length || 0);
      if (crit > 0) {
        $("metricLeak").textContent = `发现泄露 (${crit})`;
        $("metricLeak").style.color = "var(--bad)";
        $("metricLeakSub").textContent = `公网直连 TCP:${audit.tcp_leaks.length} · UDP:${audit.udp_leaks.length}`;
      } else if (warn > 0) {
        $("metricLeak").textContent = `需关注 (${warn})`;
        $("metricLeak").style.color = "var(--warn)";
        $("metricLeakSub").textContent = `TUN 串流:${audit.tun_fake_ip_count} · 代理 TCP:${audit.proxied_tcp_count}`;
      } else {
        $("metricLeak").textContent = "CLEAN 无泄露";
        $("metricLeak").style.color = "var(--ok)";
        $("metricLeakSub").textContent = `代理 TCP:${audit.proxied_tcp_count} · TUN:0 · mDNS:${audit.mdns_udp_count}`;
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
    const tzSt = acc.tz_status || null;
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

    const dkInfo = state.data?.detected?.desktop;
    $("desktopBinMeta").textContent = dkInfo?.ok ? `已识别 ${dkInfo.name}` : "未配置路径";
    $("desktopCardSub").textContent =
      tzSt?.level === "info"
        ? "Windows 原生客户端 · 独立 UserData / AppData（注：Desktop 读系统时区）"
        : "Windows 原生客户端 · 独立 UserData / Cache / AppData";
  }

  function renderMonitor() {
    const d = state.data;
    if (!d) return;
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
        chkHtml = chk.ok
          ? `<span style="color:var(--ok)" class="mono">${esc(chk.actual_ip)} (${esc(chk.loc || "-")}${esc(scTxt)})</span>`
          : `<span style="color:var(--bad)" class="mono">BLOCK ${esc(chk.actual_ip || "-")}</span>`;
      }

      const mHtml = a.mihomo_running
        ? `<span style="color:var(--ok)" class="mono">UP :${esc(a.mihomo_port)} ${esc(a.mihomo_selected_proxy ? "→ " + a.mihomo_selected_proxy : "")}</span>`
        : `<span style="color:var(--text-muted)" class="mono">DOWN :${esc(a.mihomo_port)}</span>`;

      const appsList = Object.entries(a.app_proc_summary || {}).map(([k, v]) => `${k}×${v}`);
      if (a.docker_running) appsList.push("docker");
      const appsHtml = appsList.length ? `<span style="color:var(--blue)">${esc(appsList.join(", "))}</span>` : `<span style="color:var(--text-muted)">-</span>`;

      const tunHtml = a.tun_fake_ip_count
        ? `<span style="color:var(--warn)">落入×${esc(a.tun_fake_ip_count)}</span>`
        : `<span style="color:var(--ok)">0</span>`;

      let leakHtml = `<span class="pill pill-ok">CLEAN${a.proxied_tcp_count ? " · 代理 " + a.proxied_tcp_count : ""}</span>`;
      if (a.has_critical_leak) {
        leakHtml = `<span class="pill pill-bad">泄露 TCP:${a.tcp_leaks.length} UDP:${a.udp_leaks.length}</span>`;
      } else if ((a.all_findings || []).length > 0) {
        leakHtml = `<span class="pill pill-warn">提示×${a.all_findings.length}</span>`;
      }

      const tr = document.createElement("tr");
      tr.innerHTML = `
        <td><strong>${esc(a.account_id)}</strong></td>
        <td>${mHtml}</td>
        <td class="mono">${esc(a.expected_ip)}</td>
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
      detBtn.classList.remove("hidden");
      detBtn.textContent = `填入当前${localProxy.source || "系统代理"} (${localProxy.host}:${localProxy.port})`;
    } else {
      detBtn.classList.add("hidden");
    }
    $("f_enabled").checked = Boolean(acc.enabled);
    $("f_strict_ip").checked = Boolean(acc.strict_ip_lock);
    $("f_block_dc").checked = Boolean(acc.block_datacenter_ip);
    $("f_kill_switch").checked = Boolean(acc.kill_switch_enabled ?? true);
    $("f_cdp_tz").checked = Boolean(acc.cdp_timezone_override ?? true);
    $("f_ipv6").checked = Boolean(acc.ipv6);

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

    $("f_browser_default").value = (acc.browser?.default || "chrome").toLowerCase();
    $("f_start_url").value = acc.browser?.start_url || "https://claude.ai";
    $("f_isolate_appdata").checked = Boolean(acc.claude_desktop?.isolate_appdata ?? true);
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
        renderAccentSwatches();
      });
      row.appendChild(btn);
    });
  }

  function renderAll() {
    renderSidebar();
    renderLaunchpad();
    renderMonitor();
    populateAccountForm();
    populateGlobalForm();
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
    $("modalBackdrop").classList.add("hidden");
  }

  function callBridgeAction(action, params = {}) {
    if (!state.bridge) return;
    setBusy(1);
    state.bridge.runAction(JSON.stringify({ action, account_id: state.currentAccountId, ...params }));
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
    $("btnHeroPrimary").addEventListener("click", () => callBridgeAction("check_egress"));
    $("btnHeroRestart").addEventListener("click", () => callBridgeAction("mihomo_restart"));
    $("btnHeroStop").addEventListener("click", () => callBridgeAction("mihomo_stop"));
    $("btnGoSetup").addEventListener("click", () => {
      const acc = getCurrentAccount();
      switchView("account");
      if (acc?.first_missing_input) {
        setTimeout(() => {
          const inp = $(acc.first_missing_input);
          if (inp) {
            inp.focus();
            inp.scrollIntoView({ behavior: "smooth", block: "center" });
          }
        }, 60);
      }
    });
    $("btnAlignTz").addEventListener("click", () => {
      const tz = $("btnAlignTz").dataset.targetTz;
      if (!tz || !state.currentAccountId) return;
      state.bridge?.alignAccountTimezone(state.currentAccountId, tz, (resStr) => {
        const res = JSON.parse(resStr);
        if (res.ok) showToast(`已一键对齐时区为 ${res.timezone}`, "ok");
        else showToast(res.error || "对齐失败", "bad");
      });
    });

    // 启动台按钮
    document.querySelectorAll("[data-launch]").forEach((btn) => {
      btn.addEventListener("click", () => callBridgeAction("launch", { target: btn.dataset.launch }));
    });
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
    $("btnPurityDetail").addEventListener("click", () => {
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

    // Clash Verge 一键节点导入弹窗
    $("btnOpenClashImport").addEventListener("click", () => {
      const accId = state.currentAccountId;
      if (!accId) return;
      state.bridge?.listClashVergeNodes((resStr) => {
        const res = JSON.parse(resStr);
        if (!res.ok || !res.found) {
          showToast(res.error || "未检测到本机 Clash Verge Rev 节点配置", "warn");
          return;
        }
        const nodes = res.nodes || [];
        const profiles = res.profiles || [];
        if (nodes.length === 0) {
          showToast("Clash Verge 中未发现可导入的有效节点", "warn");
          return;
        }
        const profOpts = [`<option value="">全部订阅 (${nodes.length})</option>`]
          .concat(profiles.map((p) => `<option value="${esc(p.file)}">${esc(p.name)} (${p.node_count})</option>`))
          .join("");
        openModal(
          `从 Clash Verge 导入节点 → ${accId}`,
          `<div class="clash-toolbar">
             <select id="cvProfileFilter">${profOpts}</select>
             <input type="text" id="cvSearchInput" placeholder="搜索节点名 / 协议 (ss, vless, http...)">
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
            row.innerHTML = `
              <div class="clash-node-info">
                <div class="clash-node-name">${esc(n.name)}</div>
                <div class="clash-node-meta mono">${esc(n.type.toUpperCase())} · ${esc(n.server_hint)}:${esc(n.port)} · ${esc(n.profile_name)}</div>
              </div>
              <div class="clash-node-btns">
                <button type="button" class="btn btn-primary btn-sm" data-imp="relay">设为主中转</button>
                <button type="button" class="btn btn-subtle btn-sm" data-imp="fallback">+备用池</button>
                ${n.can_exit ? `<button type="button" class="btn btn-secondary btn-sm" data-imp="exit">设为出口</button>` : ""}
              </div>
            `;
            row.querySelectorAll("[data-imp]").forEach((b) => {
              b.addEventListener("click", () => {
                const role = b.dataset.imp;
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
                      showToast(`已脱敏导入「${n.name}」到 ${accId}.${role}`, "ok");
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
    });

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
    $("f_relay_type").addEventListener("change", updateRelayFieldVisibility);
    $("btnPresetDetectedProxy").addEventListener("click", () => {
      const lp = state.data?.detected?.local_proxy;
      if (!lp?.ok) return;
      $("f_relay_type").value = lp.scheme || "http";
      $("f_relay_server").value = lp.host || "127.0.0.1";
      $("f_relay_port").value = lp.port;
      $("f_relay_username").value = "";
      $("f_relay_password").value = "";
      showToast(`已填入本机活跃代理 (${lp.host}:${lp.port})`, "ok");
    });
    $("btnPresetVerge").addEventListener("click", () => {
      $("f_relay_type").value = "http";
      $("f_relay_server").value = "127.0.0.1";
      $("f_relay_port").value = 7897;
      $("f_relay_password").value = "";
      showToast("已填入本机 Clash Verge (127.0.0.1:7897)", "ok");
    });
    $("btnPreset7890").addEventListener("click", () => {
      $("f_relay_type").value = "http";
      $("f_relay_server").value = "127.0.0.1";
      $("f_relay_port").value = 7890;
      $("f_relay_password").value = "";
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
        showToast(`已自动拆分填入 ${p.type.toUpperCase()} (${p.server}:${p.port})`, "ok");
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
    // 保存账号（支持「仅保存」或「保存并自动试连锁定出口 IP 与地理时区」）
    const buildAccountSavePayload = () => {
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
          ipv6: $("f_ipv6").checked,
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
          browser_default: $("f_browser_default").value,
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
    };

    $("btnCfgSave").addEventListener("click", () => {
      const payload = buildAccountSavePayload();
      state.bridge?.saveAccount(JSON.stringify(payload), (resStr) => {
        const res = JSON.parse(resStr);
        if (res.ok) showToast(`已保存 ${payload.account_id}（配置与密钥已分离落盘）`, "ok");
        else showToast(res.error || "保存失败", "bad");
      });
    });

    $("btnCfgSaveAndLock").addEventListener("click", () => {
      const payload = buildAccountSavePayload();
      state.bridge?.saveAccount(JSON.stringify(payload), (resStr) => {
        const res = JSON.parse(resStr);
        if (!res.ok) {
          showToast(res.error || "保存失败", "bad");
          return;
        }
        showToast("已保存，正在试连并自动锁定真实出口 IP 与时区…", "info");
        callBridgeAction("probe_and_lock");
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

    // 删除账号
    $("btnCfgDelete").addEventListener("click", () => {
      const id = state.currentAccountId;
      if (!id) return;
      openModal(
        "确认移除账号",
        `<p style="margin:0;color:var(--text-secondary)">确定从 config/accounts.yaml 移除账号 <strong style="color:#fff">${esc(id)}</strong>？（不会删除历史 Profile 数据目录）</p>`,
        [
          { label: "取消", cls: "btn-subtle", onClick: closeModal },
          {
            label: "确认删除",
            cls: "btn-danger-soft",
            onClick: () => {
              state.bridge?.deleteAccount(id, (resStr) => {
                const res = JSON.parse(resStr);
                if (res.ok) {
                  closeModal();
                  state.currentAccountId = null;
                  showToast(`已移除账号 ${id}`, "warn");
                } else {
                  showToast(res.error || "删除失败", "bad");
                }
              });
            },
          },
        ]
      );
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
      state.bridge?.saveGlobalSettings(JSON.stringify(payload), (resStr) => {
        const res = JSON.parse(resStr);
        if (res.ok) showToast("全局设置已保存", "ok");
        else showToast(res.error || "保存失败", "bad");
      });
    });

    $("modalClose").addEventListener("click", closeModal);
    $("modalBackdrop").addEventListener("click", (e) => {
      if (e.target.id === "modalBackdrop") closeModal();
    });
  }

  function applyStatePayload(jsonStr) {
    const incoming = JSON.parse(jsonStr);
    state.data = incoming;
    const accounts = incoming.accounts || [];
    if (!state.currentAccountId || !accounts.some((a) => a.account_id === state.currentAccountId)) {
      state.currentAccountId = accounts[0]?.account_id || null;
      if (accounts[0]) state.codeBackend = accounts[0].claude_code?.backend || "native";
    }
    renderAll();
  }

  function initWebChannel() {
    if (typeof QWebChannel === "undefined" || !window.qt?.webChannelTransport) {
      appendLog("WARN", "未检测到 Qt WebChannel 传输层");
      return;
    }
    new QWebChannel(window.qt.webChannelTransport, (channel) => {
      state.bridge = channel.objects.bridge;

      state.bridge.stateUpdated.connect((jsonStr) => applyStatePayload(jsonStr));
      state.bridge.logAppended.connect((jsonStr) => {
        const item = JSON.parse(jsonStr);
        appendLog(item.level, item.message, item.ts);
      });
      state.bridge.actionFinished.connect((jsonStr) => {
        setBusy(-1);
        const res = JSON.parse(jsonStr);
        if (res.toast) showToast(res.toast, res.ok ? "ok" : "bad");
      });

      state.bridge.getBootstrapState((jsonStr) => {
        applyStatePayload(jsonStr);
        appendLog("INFO", `客户端已就绪 · 配置：${state.data?.config_path || ""}`);
      });
    });
  }

  bindEvents();
  initWebChannel();
})();
