(function () {
  const $ = (id) => document.getElementById(id);
  const views = { overview: '概览', peers: '节点', flows: '连接审计', routing: '选路与中继', join: '入网绑定' };
  let lastStatus = null;
  let lastUpdateInfo = null;
  let didInitialRoute = false;

  // Detect macOS desktop window to reserve traffic-light safe area
  if (/Mac/i.test(navigator.platform || navigator.userAgent)) {
    document.documentElement.classList.add('is-mac');
  }

  // Theme toggle
  const savedTheme = localStorage.getItem('pg_desktop_theme');
  if (savedTheme) document.documentElement.setAttribute('data-theme', savedTheme);
  $('themeBtn').addEventListener('click', () => {
    const cur = document.documentElement.getAttribute('data-theme');
    const next = cur === 'dark' ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', next);
    localStorage.setItem('pg_desktop_theme', next);
  });

  function switchView(v) {
    document.querySelectorAll('#nav button').forEach((b) => b.classList.toggle('on', b.dataset.view === v));
    document.querySelectorAll('.view').forEach((s) => s.classList.toggle('on', s.id === 'view-' + v));
    $('topTitle').textContent = views[v] || v;
  }

  // Navigation
  document.querySelectorAll('#nav button[data-view]').forEach((btn) => {
    btn.addEventListener('click', () => switchView(btn.dataset.view));
  });
  $('goJoinBtn')?.addEventListener('click', () => switchView('join'));

  function showToast(msg) {
    const el = $('toast');
    el.textContent = msg;
    el.classList.add('show');
    clearTimeout(showToast._t);
    showToast._t = setTimeout(() => el.classList.remove('show'), 2200);
  }

  function copyText(text) {
    if (!text || text === '—') return;
    navigator.clipboard?.writeText(text).then(() => showToast('已复制 ' + text)).catch(() => showToast(text));
  }

  function fmtBytes(b) {
    if (!b) return '0 B';
    const units = ['B', 'KB', 'MB', 'GB', 'TB'];
    let i = 0, v = b;
    while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
    return (i === 0 ? v : v.toFixed(1)) + ' ' + units[i];
  }

  function shortRelayName(relayId) {
    if (!relayId) return '';
    const r = (lastStatus?.relays || []).find((x) => x.id === relayId);
    const name = r ? r.name : relayId;
    return name.replace(' (节点跳板)', '').replace('控制面内置备用中继 (WSS)', '备用 WSS');
  }

  function pathBadge(pt, relayId) {
    const rn = relayId ? shortRelayName(relayId) : '';
    const suffix = rn ? ` · ${esc(rn)}` : '';
    switch (pt) {
      case 'direct': return '<span class="pill green">局域网直连</span>';
      case 'lan-relay':
      case 'campus-relay': return `<span class="pill green">内网中继${suffix}</span>`;
      case 'relay-udp':
      case 'bj-udp': return `<span class="pill accent">边缘 UDP${suffix}</span>`;
      case 'relay-wss':
      case 'bj-wss': return `<span class="pill amber">边缘 WSS${suffix}</span>`;
      case 'fallback-wss':
      case 'hk-wss': return `<span class="pill amber">备用 WSS${suffix}</span>`;
      default: return '<span class="pill">待机</span>';
    }
  }

  async function api(path, method = 'GET', body = null) {
    const opts = { method, headers: {} };
    if (body) {
      opts.headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(body);
    }
    const res = await fetch(path, opts);
    const data = await res.json();
    if (!res.ok || data.error) throw new Error(data.error || ('HTTP ' + res.status));
    return data;
  }

  function renderPeerRow(p) {
    const dotCls = p.online ? 'ok' : '';
    const rtt = p.rtt_ms > 0 ? p.rtt_ms.toFixed(1) + ' ms' : '—';
    const subs = p.approved_routes && p.approved_routes.length ? (' · 子网 ' + p.approved_routes.join(',')) : '';
    const portText = !p.allowed_ports ? '仅入站' : (p.allowed_ports === '*' ? '全端口' : ('端口 ' + p.allowed_ports));
    const ports = portText + subs;
    const hostBadge = p.hostname ? `<span class="pill host-pill" data-copy="${esc(p.hostname)}" title="点击复制主机名">${esc(p.hostname)}</span>` : '';
    let routeBadge = '';
    if (p.route_mode === 'relay') {
      const rn = shortRelayName(p.route_relay_id);
      routeBadge = `<span class="pill accent" title="管理员策略强制经中继转发">${rn ? ('指定中转: ' + esc(rn)) : '策略: 仅中继'}</span>`;
    } else if (p.route_mode === 'relay-fallback') {
      const rn = shortRelayName(p.route_relay_id);
      routeBadge = `<span class="pill" title="直连优先，不通走指定中转">兜底: ${esc(rn)}</span>`;
    } else if (p.route_mode === 'direct') {
      routeBadge = `<span class="pill green" title="管理员策略指定仅直连">策略: 仅直连</span>`;
    }
    const copyTarget = p.hostname || p.overlay_ip;
    return `<div class="peer-row">
      <div class="peer-name"><span class="dot ${dotCls}"></span><span class="peer-label">${esc(p.name)}</span>${hostBadge}</div>
      <div class="mono peer-ip" data-copy="${esc(p.overlay_ip)}" title="点击复制 IP">${esc(p.overlay_ip)}</div>
      <div class="peer-path">${pathBadge(p.path_type, p.relay_id)} ${routeBadge} <span class="card-sub rtt-text">${rtt}</span></div>
      <div class="card-sub peer-ports" title="${esc(ports)}">${esc(ports)}</div>
      <button class="btn btn-sm" data-copy="${esc(copyTarget)}" title="复制 ${esc(copyTarget)}">复制</button>
    </div>`;
  }

  function esc(s) {
    return String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  }

  function render(st) {
    lastStatus = st;
    if (st.version && $('versionBadge')) {
      const label = st.version.startsWith('v') ? st.version : ('v' + st.version);
      $('versionBadge').childNodes[0].textContent = label;
    }
    if (!didInitialRoute) {
      didInitialRoute = true;
      if (!st.joined) switchView('join');
    }
    if ($('onboardCta')) $('onboardCta').style.display = st.joined ? 'none' : '';
    const dot = $('sideDot');
    dot.className = 'dot ' + (st.running ? (st.control_online ? 'ok' : 'warn') : (st.last_error ? 'err' : ''));
    $('sideStatus').textContent = st.running ? (st.control_online ? '已连接' : '离线缓存运行') : '已断开';

    const tbtn = $('toggleBtn');
    if (st.running) {
      tbtn.textContent = '断开';
      tbtn.className = 'btn danger';
    } else {
      tbtn.textContent = '连接';
      tbtn.className = 'btn primary';
    }

    const uiMode = (st.mode === 'fallback') ? 'relay' : (st.mode || 'auto');
    document.querySelectorAll('#modeSeg button').forEach((b) => {
      b.classList.toggle('on', b.dataset.mode === uiMode);
    });

    const relays = st.relays || [];
    const prefRelay = st.preferred_relay_id || '';
    const rSel = $('relaySelect');
    if (rSel) {
      if (uiMode === 'relay' && relays.length > 0) {
        rSel.style.display = '';
        const optsHtml = `<option value="">自动选最优中继</option>` +
          relays.map((r) => `<option value="${esc(r.id)}">${esc(r.name)}</option>`).join('');
        if (rSel.dataset.sig !== optsHtml) {
          rSel.innerHTML = optsHtml;
          rSel.dataset.sig = optsHtml;
        }
        if (document.activeElement !== rSel) rSel.value = prefRelay;
      } else {
        rSel.style.display = 'none';
      }
    }

    $('netLabel').textContent = st.joined ? `${st.network_name || 'PeerGate'} · ${st.node_name || ''}` : '未加入网络，请在左侧「入网绑定」输入邀请码';
    $('heroIP').textContent = st.overlay_ip || '—';
    $('cidrPill').textContent = 'CIDR: ' + (st.network_cidr || '—');
    $('hostPill').textContent = st.hostname || ('*.' + (st.host_domain || 'pg'));
    $('hostPill').dataset.copy = st.hostname || '';
    const usPill = $('userspacePill');
    if (usPill) {
      if (st.userspace) {
        usPill.style.display = '';
        usPill.textContent = st.proxy_addr ? ('用户态 · ' + st.proxy_addr) : '用户态';
        usPill.dataset.copy = st.proxy_addr ? ('socks5h://' + st.proxy_addr) : '';
      } else {
        usPill.style.display = 'none';
      }
    }
    $('pathPill').innerHTML = st.running ? (!st.approved ? '<span class="pill amber">待审批</span>' : pathBadge(st.primary_path)) : '已停止';
    $('ctrlStatus').textContent = st.control_online ? '控制面在线 · ' + st.server_url : (st.last_error || ('控制面离线 · ' + (st.server_url || '')));
    $('nodeNameLabel').textContent = st.role ? ('角色: ' + st.role) : '';
    if ($('hostsToggle')) $('hostsToggle').checked = Boolean(st.manage_hosts);
    if ($('jumpRelayToggle')) $('jumpRelayToggle').checked = Boolean(st.jump_relay_wanted || st.jump_relay?.enabled);
    if ($('jumpRelayStatus')) {
      const jr = st.jump_relay;
      if (jr && jr.active) {
        $('jumpRelayStatus').textContent = `● 跳板运行中 · UDP :${jr.udp_port} / WSS :${jr.wss_port} · 当前转发节点 ${jr.active_peers || 0} · 累计 ${fmtBytes(jr.relayed_bytes || 0)}`;
      } else if (jr && jr.error) {
        $('jumpRelayStatus').textContent = `⚠ 跳板启动异常：${jr.error}`;
      } else if (st.jump_relay_wanted || jr?.enabled) {
        $('jumpRelayStatus').textContent = '○ 已请求开启跳板，等待控制面下发配置（管理员设备将自动生效）';
      } else {
        $('jumpRelayStatus').textContent = '状态：未开启（可在 Web 控制台「拓扑与中转」中将已开启跳板的节点指定为两两中转）';
      }
    }
    if ($('routesInput') && document.activeElement !== $('routesInput')) {
      $('routesInput').value = (st.advertised_routes || []).join(', ');
    }
    if ($('approvedRoutesLabel')) {
      $('approvedRoutesLabel').textContent = '已审批子网：' + ((st.approved_routes && st.approved_routes.length) ? st.approved_routes.join(', ') : '无');
    }

    const peers = st.peers || [];
    const flows = st.active_flows || [];
    $('peerCount').textContent = peers.length;
    $('flowCount').textContent = flows.length;
    $('statPeers').textContent = `${peers.filter((p) => p.online).length} / ${peers.length}`;
    $('statRTT').textContent = st.avg_rtt_ms > 0 ? st.avg_rtt_ms.toFixed(1) + ' ms' : '—';
    $('statTx').textContent = fmtBytes(st.tx_bytes);
    $('statRx').textContent = fmtBytes(st.rx_bytes);

    const peerHtml = peers.length
      ? peers.map(renderPeerRow).join('')
      : (st.joined && !st.approved
          ? '<div class="empty">设备已提交入网，正在等待管理员审批通过…</div>'
          : '<div class="empty">暂无已授权节点</div>');
    $('overviewPeers').innerHTML = peerHtml;
    $('allPeers').innerHTML = peerHtml;

    if ($('relayPolicySub')) {
      const onlyLan = relays.length > 0 && relays.every((r) => r.region === 'lan' || r.region === 'campus');
      $('relayPolicySub').textContent = onlyLan
        ? '当前仅下发管理员白名单允许的内网中继节点（已按策略屏蔽公网中继）'
        : '自动模式严格遵守：P0 局域网直连 → P1 内网跳板 → P2 边缘 UDP → P3 边缘 WSS → P4 备用 WSS';
    }

    $('flowsBody').innerHTML = flows.length
      ? flows.map((f) => `<tr>
          <td>${f.action === 'blocked' ? '<span class="pill red">拦截</span>' : (f.active ? '<span class="pill green">活跃</span>' : '<span class="pill">结束</span>')}</td>
          <td>${esc(f.src_name)} <span class="mono card-sub">${esc(f.src_ip)}</span></td>
          <td>${esc(f.dst_name)} <span class="mono">${esc(f.dst_ip)}:${f.dst_port}</span></td>
          <td class="mono">${esc(f.protocol)}</td>
          <td>${pathBadge(f.path_type)}</td>
          <td>${esc(f.rule_name)}</td>
          <td class="mono">${fmtBytes(f.bytes_tx)} / ${fmtBytes(f.bytes_rx)}</td>
        </tr>`).join('')
      : '<tr><td colspan="7" class="empty">暂无连接记录</td></tr>';

    $('relaysBody').innerHTML = relays.length
      ? relays.map((r) => {
          const pinned = uiMode === 'relay' && prefRelay === r.id;
          return `<tr>
          <td><b>${esc(r.name)}</b></td>
          <td><span class="pill">${esc(r.region)}</span></td>
          <td class="mono">P${r.priority}</td>
          <td class="mono">${esc(r.udp_addr || '—')}</td>
          <td class="mono">${esc(r.wss_url || '—')}</td>
          <td class="mono">${r.cert_sha256 ? esc(r.cert_sha256.slice(0, 12)) + '…' : 'CA'}</td>
          <td><button class="btn ${pinned ? 'primary' : ''}" data-pin-relay="${esc(pinned ? '' : r.id)}">${pinned ? '已指定 ✓' : '指定此中继'}</button></td>
        </tr>`;
        }).join('')
      : '<tr><td colspan="7" class="empty">未配置中继</td></tr>';

    $('localEps').textContent = (st.direct_endpoints && st.direct_endpoints.length)
      ? st.direct_endpoints.join('  ·  ')
      : '未监听或未获取到局域网地址';
  }

  document.addEventListener('click', async (e) => {
    const cp = e.target.closest('[data-copy]');
    if (cp) { copyText(cp.dataset.copy); return; }
    const pin = e.target.closest('[data-pin-relay]');
    if (pin) {
      const rid = pin.dataset.pinRelay;
      try {
        const st = await api('/api/mode', 'POST', { mode: 'relay', relay_id: rid });
        render(st);
        showToast(rid ? '已指定中继节点' : '已切换为自动选择最优中继');
      } catch (err) { showToast(err.message); }
    }
  });
  $('heroIP').addEventListener('click', () => copyText($('heroIP').textContent));

  $('toggleBtn').addEventListener('click', async () => {
    const btn = $('toggleBtn');
    const starting = !lastStatus?.running;
    btn.disabled = true;
    if (starting) btn.textContent = '连接中…';
    try {
      const st = await api(starting ? '/api/up' : '/api/down', 'POST');
      render(st);
      showToast(st.running ? '隧道已启动' : '隧道已断开');
    } catch (err) {
      showToast(err.message);
      if (lastStatus) render(lastStatus);
    } finally {
      btn.disabled = false;
    }
  });

  $('probeBtn').addEventListener('click', async () => {
    try { await api('/api/probe', 'POST'); showToast('已触发局域网直连探测'); }
    catch (err) { showToast(err.message); }
  });

  document.querySelectorAll('#modeSeg button').forEach((btn) => {
    btn.addEventListener('click', async () => {
      try {
        const st = await api('/api/mode', 'POST', { mode: btn.dataset.mode });
        render(st);
        showToast('已切换模式：' + btn.textContent);
      } catch (err) { showToast(err.message); }
    });
  });

  $('relaySelect')?.addEventListener('change', async (e) => {
    try {
      const rid = e.target.value;
      const st = await api('/api/mode', 'POST', { mode: 'relay', relay_id: rid });
      render(st);
      showToast(rid ? ('已指定中继：' + e.target.selectedOptions[0].textContent) : '已恢复自动选最优中继');
    } catch (err) { showToast(err.message); }
  });

  $('hostsToggle')?.addEventListener('change', async (e) => {
    try {
      const st = await api('/api/hosts', 'POST', { enabled: e.target.checked });
      render(st);
      showToast(e.target.checked ? '已启用自动 hosts 主机名同步' : '已关闭并清理 PeerGate hosts 区块');
    } catch (err) { showToast(err.message); }
  });

  $('jumpRelayToggle')?.addEventListener('change', async (e) => {
    try {
      const st = await api('/api/jump-relay', 'POST', { enabled: e.target.checked });
      render(st);
      showToast(e.target.checked ? '已请求开启本机跳板中继模式' : '已关闭本机跳板中继模式');
    } catch (err) { showToast(err.message); }
  });

  $('routesForm')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const raw = $('routesInput').value.split(',').map((s) => s.trim()).filter(Boolean);
      const st = await api('/api/routes', 'POST', { routes: raw });
      render(st);
      showToast(raw.length ? '已上报广播子网（请到控制面批准生效）' : '已清空广播子网');
    } catch (err) { showToast('子网保存失败: ' + err.message); }
  });

  $('joinForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const res = await api('/api/join', 'POST', {
        server_url: $('joinServer').value.trim(),
        code: $('joinCode').value.trim(),
        name: $('joinName').value.trim(),
        preferred_ip: $('joinIP').value.trim(),
        auto_start: true,
      });
      if (res.status) render(res.status);
      showToast(res.start_error ? ('已入网，启动隧道提示: ' + res.start_error) : '入网成功并已连接');
      document.querySelector('#nav button[data-view="overview"]').click();
    } catch (err) { showToast('入网失败: ' + err.message); }
  });

  const UPDATE_CHECK_INTERVAL_MS = 24 * 60 * 60 * 1000;
  const LAST_CHECK_KEY = 'pg_last_update_check_ts';
  const DISMISSED_VER_KEY = 'pg_dismissed_update_ver';
  const DISMISSED_TS_KEY = 'pg_dismissed_update_ts';

  function shouldShowUpdateBanner(info) {
    if (!info || !info.update_available || !info.latest_version) return false;
    const dismissedVer = localStorage.getItem(DISMISSED_VER_KEY) || '';
    const dismissedTs = Number(localStorage.getItem(DISMISSED_TS_KEY) || '0');
    if (dismissedVer === info.latest_version && (Date.now() - dismissedTs) < UPDATE_CHECK_INTERVAL_MS) {
      return false;
    }
    return true;
  }

  function renderUpdateBanner(info) {
    const banner = $('updateBanner');
    if (!banner) return;
    if (!shouldShowUpdateBanner(info)) {
      banner.style.display = 'none';
      return;
    }
    $('updateBannerText').textContent = `发现新版本 v${info.latest_version}（当前 v${info.current_version}），升级不影响现有配置`;
    if ($('bannerApplyBtn')) {
      $('bannerApplyBtn').style.display = info.can_auto_apply ? '' : 'none';
    }
    banner.style.display = 'flex';
  }

  async function checkForUpdate(force = false, openModal = false) {
    if (openModal) {
      $('updateModal').style.display = 'flex';
      $('updTitle').textContent = '检查更新';
      $('updMeta').textContent = '正在检查最新版本…';
      $('updNotes').textContent = '';
      $('updApplyBtn').style.display = 'none';
      $('updOpenBtn').style.display = 'none';
    }
    try {
      const info = await api('/api/update' + (force ? '?force=1' : ''));
      lastUpdateInfo = info;
      localStorage.setItem(LAST_CHECK_KEY, String(Date.now()));
      $('updateDot')?.classList.toggle('show', Boolean(info.update_available));
      if ($('versionBadge')) {
        $('versionBadge').title = info.update_available
          ? `发现新版本 v${info.latest_version}，点击立即更新`
          : '点击检查更新';
      }
      renderUpdateBanner(info);
      if (openModal) renderUpdateModal(info);
    } catch (err) {
      if (openModal) {
        $('updTitle').textContent = '检查更新失败';
        $('updMeta').textContent = err.message;
        $('updNotes').textContent = '请检查当前网络连接或稍后重试。';
      }
    }
  }

  function maybeDailyUpdateCheck() {
    const lastTs = Number(localStorage.getItem(LAST_CHECK_KEY) || '0');
    if (Date.now() - lastTs >= UPDATE_CHECK_INTERVAL_MS) {
      checkForUpdate(false, false);
    }
  }

  window.__pgOpenUpdateModal = () => checkForUpdate(false, true);

  $('bannerDetailBtn')?.addEventListener('click', () => {
    if (lastUpdateInfo) {
      $('updateModal').style.display = 'flex';
      renderUpdateModal(lastUpdateInfo);
    } else {
      checkForUpdate(false, true);
    }
  });
  $('bannerApplyBtn')?.addEventListener('click', () => {
    if (lastUpdateInfo) {
      $('updateModal').style.display = 'flex';
      renderUpdateModal(lastUpdateInfo);
      $('updApplyBtn')?.click();
    } else {
      checkForUpdate(false, true);
    }
  });
  $('bannerDismissBtn')?.addEventListener('click', () => {
    if (lastUpdateInfo?.latest_version) {
      localStorage.setItem(DISMISSED_VER_KEY, lastUpdateInfo.latest_version);
      localStorage.setItem(DISMISSED_TS_KEY, String(Date.now()));
    }
    if ($('updateBanner')) $('updateBanner').style.display = 'none';
  });

  function renderUpdateModal(info) {
    if (info.update_available) {
      $('updTitle').textContent = `发现新版本 v${info.latest_version}`;
      const sizeMB = info.asset_size ? ` · ${(info.asset_size / 1048576).toFixed(1)} MB` : '';
      $('updMeta').textContent = `当前版本 v${info.current_version} → 最新版本 v${info.latest_version}${sizeMB}`;
      $('updNotes').textContent = info.release_notes || '包含最新功能优化与稳定性修复（下载时自动校验 SHA-256）。';
      $('updApplyBtn').style.display = info.can_auto_apply ? '' : 'none';
      $('updApplyBtn').disabled = false;
      $('updApplyBtn').textContent = '立即自动更新';
    } else {
      $('updTitle').textContent = '当前已是最新版本';
      $('updMeta').textContent = `当前版本 v${info.current_version}（最新 v${info.latest_version}）`;
      $('updNotes').textContent = info.release_notes || '无需更新。';
      $('updApplyBtn').style.display = 'none';
    }
    $('updOpenBtn').style.display = info.release_url ? '' : 'none';
  }

  $('versionBadge')?.addEventListener('click', () => checkForUpdate(true, true));
  $('checkUpdateBtn')?.addEventListener('click', () => checkForUpdate(true, true));
  $('updRecheckBtn')?.addEventListener('click', () => checkForUpdate(true, true));
  $('updCloseBtn')?.addEventListener('click', () => { $('updateModal').style.display = 'none'; });
  $('updateModal')?.addEventListener('click', (e) => {
    if (e.target === $('updateModal')) $('updateModal').style.display = 'none';
  });
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && $('updateModal')?.style.display === 'flex') {
      $('updateModal').style.display = 'none';
    }
  });
  document.addEventListener('contextmenu', (e) => {
    if (!e.target.closest('input, textarea, [contenteditable="true"]')) {
      e.preventDefault();
    }
  });
  $('updOpenBtn')?.addEventListener('click', async () => {
    if (!lastUpdateInfo?.release_url) return;
    try { await api('/api/open-url', 'POST', { url: lastUpdateInfo.release_url }); }
    catch (err) { showToast(err.message); }
  });
  $('updApplyBtn')?.addEventListener('click', async () => {
    const btn = $('updApplyBtn');
    btn.disabled = true;
    btn.textContent = '正在下载并校验 SHA-256…';
    try {
      const res = await api('/api/update/apply', 'POST');
      showToast(res.message || '更新已启动');
      $('updMeta').textContent = res.message || '正在重启应用…';
      if (!res.relaunching) btn.disabled = false;
    } catch (err) {
      btn.disabled = false;
      btn.textContent = '立即自动更新';
      showToast(err.message);
      $('updMeta').textContent = '更新失败: ' + err.message;
    }
  });

  async function poll() {
    try { render(await api('/api/status')); } catch (_) {}
  }
  poll();
  setInterval(poll, 2500);
  setTimeout(() => checkForUpdate(false, false), 3000);
  setInterval(maybeDailyUpdateCheck, 60 * 60 * 1000);
  document.addEventListener('visibilitychange', () => {
    if (!document.hidden) maybeDailyUpdateCheck();
  });
})();
