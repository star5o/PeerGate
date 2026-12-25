import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  ChevronRight,
  Command,
  Copy,
  Eye,
  EyeOff,
  RefreshCw,
  Sparkles,
  Trash2,
} from 'lucide-react';
import {
  ACLRule,
  api,
  AuditLogItem,
  CIDRPreset,
  FlowEvent,
  fmtBytes,
  fmtTime,
  GroupItem,
  InviteItem,
  isVersionOutdated,
  Network,
  NodeItem,
  OIDCSettings,
  RelayItem,
  TopologySnapshot,
  UpdateInfo,
  UserItem,
} from './api';
import { AccessPanel } from './components/AccessPanel';
import { CommandPalette } from './components/CommandPalette';
import { FloatingDock, TabKey } from './components/FloatingDock';
import { MemberPortal } from './components/MemberPortal';
import { NodeDrawer } from './components/NodeDrawer';
import { PeerGateLogo } from './components/PeerGateLogo';
import { QRCodeModal } from './components/QRCodeModal';
import { SettingsPanel } from './components/SettingsPanel';
import { ShareAccessModal } from './components/ShareAccessModal';
import { TopologyPanel } from './components/TopologyPanel';

function PathBadge({ path }: { path: string }) {
  const map: Record<string, { label: string; cls: string }> = {
    direct: { label: '局域网直连', cls: 'bg-emerald-500/12 text-emerald-700 dark:text-emerald-400 border-emerald-500/20' },
    'lan-relay': { label: '内网中继', cls: 'bg-teal-500/12 text-teal-700 dark:text-teal-400 border-teal-500/20' },
    'relay-udp': { label: '边缘 UDP', cls: 'bg-indigo-500/12 text-indigo-700 dark:text-indigo-400 border-indigo-500/20' },
    'relay-wss': { label: '边缘 WSS', cls: 'bg-amber-500/12 text-amber-700 dark:text-amber-400 border-amber-500/20' },
    'fallback-wss': { label: '备用 WSS', cls: 'bg-purple-500/12 text-purple-700 dark:text-purple-400 border-purple-500/20' },
    'campus-relay': { label: '内网中继', cls: 'bg-teal-500/12 text-teal-700 dark:text-teal-400 border-teal-500/20' },
    'bj-udp': { label: '边缘 UDP', cls: 'bg-indigo-500/12 text-indigo-700 dark:text-indigo-400 border-indigo-500/20' },
    'bj-wss': { label: '边缘 WSS', cls: 'bg-amber-500/12 text-amber-700 dark:text-amber-400 border-amber-500/20' },
    'hk-wss': { label: '备用 WSS', cls: 'bg-purple-500/12 text-purple-700 dark:text-purple-400 border-purple-500/20' },
  };
  const info = map[path] || { label: path || '离线', cls: 'bg-muted text-muted-foreground border-border' };
  return (
    <span className={`inline-flex items-center rounded-md border px-2 py-0.5 text-[11px] font-medium ${info.cls}`}>
      {info.label}
    </span>
  );
}

export default function App() {
  const [authChecked, setAuthChecked] = useState(false);
  const [authed, setAuthed] = useState(false);
  const [currentUser, setCurrentUser] = useState<UserItem | null>(null);
  const [isAdmin, setIsAdmin] = useState(false);
  const [isOwner, setIsOwner] = useState(false);
  const [oidcLogin, setOidcLogin] = useState<{ enabled: boolean; provider: string; displayName: string }>({
    enabled: false, provider: 'github', displayName: 'GitHub',
  });
  const [publicURL, setPublicURL] = useState(() => (typeof window !== 'undefined' ? window.location.origin : 'https://pg.example.com'));
  const [username, setUsername] = useState('admin');
  const [password, setPassword] = useState('');
  const [loginErr, setLoginErr] = useState(() =>
    typeof window !== 'undefined' ? new URLSearchParams(window.location.search).get('auth_error') || '' : '',
  );

  const [dark, setDark] = useState(() => localStorage.getItem('pg_theme') === 'dark');
  const [tab, setTab] = useState<TabKey>('devices');
  const [devicesView, setDevicesView] = useState<'list' | 'topology'>('list');
  const [auditView, setAuditView] = useState<'flows' | 'ops'>('flows');
  const [cmdOpen, setCmdOpen] = useState(false);
  const [shareOpen, setShareOpen] = useState(false);
  const [shareTargetIDs, setShareTargetIDs] = useState<string[]>([]);
  const [drawerNodeID, setDrawerNodeID] = useState<string | null>(null);
  const [toast, setToast] = useState('');

  const [networks, setNetworks] = useState<Network[]>([]);
  const [activeNetID, setActiveNetID] = useState('net-default');
  const [overview, setOverview] = useState<any>(null);
  const [nodes, setNodes] = useState<NodeItem[]>([]);
  const [rules, setRules] = useState<ACLRule[]>([]);
  const [users, setUsers] = useState<UserItem[]>([]);
  const [groups, setGroups] = useState<GroupItem[]>([]);
  const [invites, setInvites] = useState<InviteItem[]>([]);
  const [relays, setRelays] = useState<RelayItem[]>([]);
  const [topology, setTopology] = useState<TopologySnapshot | null>(null);
  const [relaySecret, setRelaySecret] = useState('');
  const [updateInfo, setUpdateInfo] = useState<UpdateInfo | null>(null);
  const [showSecret, setShowSecret] = useState(false);
  const [flows, setFlows] = useState<FlowEvent[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLogItem[]>([]);
  const [auditQuery, setAuditQuery] = useState('');
  const [cidrPresets, setCidrPresets] = useState<CIDRPreset[]>([]);
  const [qrInvite, setQrInvite] = useState<InviteItem | null>(null);

  const [flowFilter, setFlowFilter] = useState<'all' | 'active' | 'blocked'>('all');
  const [flowQuery, setFlowQuery] = useState('');
  const [newRelay, setNewRelay] = useState({
    name: '边缘中继-01',
    region: 'edge' as 'lan' | 'edge' | 'fallback',
    priority: 50,
    udp_addr: '',
    wss_url: '',
    cert_sha256: '',
    enabled: true,
  });
  const [retDays, setRetDays] = useState(30);
  const [hostDomain, setHostDomain] = useState('pg');
  const [requireApproval, setRequireApproval] = useState(false);
  const [oidcCfg, setOidcCfg] = useState<OIDCSettings>({
    enabled: false,
    provider: 'github',
    display_name: 'GitHub',
    issuer_url: '',
    client_id: '',
    client_secret: '',
    has_client_secret: false,
    allowed_domains: '',
    auto_create_member: true,
    default_group_id: 'grp-visitors',
  });

  const notify = useCallback((msg: string) => {
    setToast(msg);
    setTimeout(() => setToast((cur) => (cur === msg ? '' : cur)), 2800);
  }, []);

  useEffect(() => {
    document.documentElement.classList.toggle('dark', dark);
    localStorage.setItem('pg_theme', dark ? 'dark' : 'light');
  }, [dark]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setCmdOpen((o) => !o);
      } else if (e.key === 'Escape') {
        setCmdOpen(false);
        setQrInvite(null);
        setShareOpen(false);
        setDrawerNodeID(null);
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);

  useEffect(() => {
    api('/api/v1/auth/me')
      .then((d) => {
        setAuthed(Boolean(d.authenticated));
        setIsAdmin(Boolean(d.is_admin));
        setIsOwner(Boolean(d.is_owner));
        setCurrentUser(d.user || null);
        if (d.public_url) setPublicURL(d.public_url);
        if (d.host_domain) setHostDomain(d.host_domain);
        setOidcLogin({
          enabled: Boolean(d.oidc_enabled),
          provider: d.oidc_provider || 'github',
          displayName: d.oidc_display_name || 'GitHub',
        });
      })
      .finally(() => setAuthChecked(true));
  }, []);

  const staticLoadedRef = useRef(false);
  const inFlightRef = useRef(false);
  const reqSeqRef = useRef(0);

  const loadAll = useCallback(async (opts?: { background?: boolean; forceStatic?: boolean }) => {
    if (!authed || !isAdmin) return;
    if (opts?.background && inFlightRef.current) return;
    inFlightRef.current = true;
    const seq = ++reqSeqRef.current;
    try {
      const params = new URLSearchParams({ network_id: activeNetID });
      const needTopo = (tab === 'devices' && devicesView === 'topology') || tab === 'relays';
      const needAudit = tab === 'audit' && auditView === 'ops';
      const needStatic = Boolean(opts?.forceStatic) || !staticLoadedRef.current || tab === 'settings';
      if (needTopo) params.set('include_topology', '1');
      if (needAudit) {
        params.set('include_audit', '1');
        if (auditQuery.trim()) params.set('audit_q', auditQuery.trim());
      }
      if (needStatic) params.set('include_static', '1');

      const snap = await api<any>(`/api/v1/console/snapshot?${params.toString()}`);
      if (seq !== reqSeqRef.current) return; // Ignore stale out-of-order response.

      const ov = snap.overview;
      if (ov) {
        setOverview(ov);
        setNetworks(ov.networks || []);
        if (ov.network_id && ov.network_id !== activeNetID) setActiveNetID(ov.network_id);
      }
      setNodes(snap.nodes || []);
      setRules(snap.rules || []);
      setUsers(snap.users || []);
      setGroups(snap.groups || []);
      setInvites(snap.invites || []);
      setRelays(snap.relays || []);
      setRelaySecret(snap.relay_secret || '');
      if (snap.topology) setTopology(snap.topology);
      if (Array.isArray(snap.audit_logs)) setAuditLogs(snap.audit_logs);
      if (Array.isArray(snap.cidr_presets)) {
        setCidrPresets(snap.cidr_presets);
        staticLoadedRef.current = true;
      }
      if (snap.settings) {
        const st = snap.settings;
        if (st.audit_retention_days) setRetDays(Number(st.audit_retention_days) || 30);
        if (st.host_domain) setHostDomain(st.host_domain);
        setRequireApproval(Boolean(st.require_device_approval));
        if (st.oidc) {
          setOidcCfg((prev) => ({ ...st.oidc, client_secret: prev.client_secret || '' }));
        }
      }
    } catch (e: any) {
      if (String(e.message).includes('401')) setAuthed(false);
    } finally {
      if (seq === reqSeqRef.current) {
        inFlightRef.current = false;
      }
    }
  }, [authed, isAdmin, activeNetID, tab, devicesView, auditView, auditQuery]);

  const loadFlows = useCallback(async () => {
    if (!authed || !isAdmin || tab !== 'audit' || auditView !== 'flows') return;
    const params = new URLSearchParams({ network_id: activeNetID, limit: '200' });
    if (flowFilter === 'active') params.set('active', 'true');
    if (flowFilter === 'blocked') params.set('action', 'blocked');
    if (flowQuery.trim()) params.set('q', flowQuery.trim());
    try {
      const res = await api(`/api/v1/flows?${params.toString()}`);
      setFlows(res.flows || []);
    } catch (_) {}
  }, [authed, isAdmin, activeNetID, tab, auditView, flowFilter, flowQuery]);

  useEffect(() => {
    const delay = tab === 'audit' && auditView === 'ops' && auditQuery ? 250 : 0;
    const t = setTimeout(() => { loadAll(); }, delay);
    return () => clearTimeout(t);
  }, [loadAll, tab, auditView, auditQuery]);

  useEffect(() => {
    if (tab !== 'audit' || auditView !== 'flows') return;
    const delay = flowQuery ? 250 : 0;
    const t = setTimeout(() => { loadFlows(); }, delay);
    return () => clearTimeout(t);
  }, [loadFlows, tab, auditView, flowQuery]);

  const checkServerUpdate = useCallback(
    async (force = false) => {
      if (!authed || !isAdmin) return;
      try {
        const info = await api<UpdateInfo>(`/api/v1/update${force ? '?force=1' : ''}`);
        setUpdateInfo(info);
        if (force) {
          notify(info.update_available ? `发现新版本 v${info.latest_version}` : `当前已是最新版本 v${info.current_version}`);
        }
      } catch (err: any) {
        if (force) notify('检查更新失败: ' + err.message);
      }
    },
    [authed, isAdmin, notify],
  );

  useEffect(() => {
    checkServerUpdate(false);
    if (!authed || !isAdmin) return;
    const id = setInterval(() => {
      checkServerUpdate(false);
    }, 24 * 60 * 60 * 1000);
    return () => clearInterval(id);
  }, [checkServerUpdate, authed, isAdmin]);

  useEffect(() => {
    if (!authed || !isAdmin) return;
    const tick = () => {
      if (typeof document !== 'undefined' && document.hidden) return;
      loadAll({ background: true });
      loadFlows();
    };
    const id = setInterval(tick, 8000);
    const onVis = () => {
      if (!document.hidden) {
        loadAll({ background: true });
        loadFlows();
      }
    };
    document.addEventListener('visibilitychange', onVis);
    return () => {
      clearInterval(id);
      document.removeEventListener('visibilitychange', onVis);
    };
  }, [authed, isAdmin, loadAll, loadFlows]);

  const hasLegacyAdminAllRule = useMemo(
    () =>
      rules.some(
        (r) =>
          r.enabled &&
          r.action === 'allow' &&
          r.src_type === 'group' &&
          r.src_id === 'grp-admins' &&
          r.dst_type === 'all',
      ),
    [rules],
  );

  const handleTightenAdmin = useCallback(async () => {
    try {
      await api('/api/v1/acl/tighten-admin-default', {
        method: 'POST',
        body: JSON.stringify({ network_id: activeNetID }),
      });
      await loadAll();
      notify('已将管理员默认规则收紧为仅管理员互访，访客将彻底看不到您的个人设备');
    } catch (err: any) {
      notify(err.message);
    }
  }, [activeNetID, loadAll, notify]);

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoginErr('');
    try {
      const res = await api('/api/v1/auth/login', {
        method: 'POST',
        body: JSON.stringify({ username: username.trim() || 'admin', password }),
      });
      setAuthed(true);
      setCurrentUser(res.user || null);
      setIsAdmin(Boolean(res.is_admin));
      setIsOwner(res.user?.role === 'owner');
      setPassword('');
    } catch (err: any) {
      setLoginErr(err.message || '登录失败');
    }
  };

  const handleLogout = async () => {
    await api('/api/v1/auth/logout', { method: 'POST' });
    setAuthed(false);
    setCurrentUser(null);
    setIsAdmin(false);
    setIsOwner(false);
  };

  const openShareModal = (presetNodeIds: string[] = []) => {
    setShareTargetIDs(presetNodeIds);
    setShareOpen(true);
  };

  if (!authChecked) {
    return <div className="min-h-screen flex items-center justify-center text-sm text-muted-foreground">正在连接 PeerGate 控制面...</div>;
  }

  if (!authed) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-background p-4">
        <form onSubmit={handleLogin} className="w-full max-w-sm rounded-xl border border-border bg-card p-6 shadow-xs space-y-3">
          <div className="flex items-center gap-2.5 mb-2">
            <PeerGateLogo className="h-9 w-9 shrink-0 shadow-sm" />
            <div>
              <h1 className="text-base font-semibold">PeerGate Console</h1>
              <p className="text-xs text-muted-foreground">零信任私有组网控制面 · 多用户门户</p>
            </div>
          </div>
          <div>
            <label className="block text-xs font-medium text-muted-foreground mb-1">用户名</label>
            <input
              type="text"
              autoFocus
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              placeholder="admin 或您的成员账号"
              className="w-full rounded-lg border border-input bg-background px-3 py-2 text-sm outline-none focus:ring-2 focus:ring-ring"
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-muted-foreground mb-1">密码</label>
            <input
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="输入登录密码"
              className="w-full rounded-lg border border-input bg-background px-3 py-2 text-sm outline-none focus:ring-2 focus:ring-ring"
            />
          </div>
          {loginErr && <p className="text-xs text-red-600">{loginErr}</p>}
          <button type="submit" className="w-full rounded-lg bg-primary py-2 text-sm font-medium text-primary-foreground hover:opacity-90">
            登录
          </button>
          {oidcLogin.enabled && (
            <div className="pt-2 border-t border-border">
              <a
                href="/api/v1/auth/oidc/start"
                className="flex w-full items-center justify-center gap-2 rounded-lg border border-border bg-muted/40 py-2 text-xs font-medium hover:bg-muted"
              >
                使用 {oidcLogin.displayName} 登录
              </a>
            </div>
          )}
        </form>
      </div>
    );
  }

  if (!isAdmin && currentUser) {
    return <MemberPortal user={currentUser} dark={dark} onToggleTheme={() => setDark((d) => !d)} onLogout={handleLogout} />;
  }

  const currentNet = networks.find((n) => n.id === activeNetID) || networks[0];
  const drawerNode = nodes.find((n) => n.id === drawerNodeID) || null;
  const copy = (text: string, label = '内容') => {
    navigator.clipboard?.writeText(text);
    notify(`已复制${label}`);
  };

  return (
    <div className="min-h-screen bg-background text-foreground">
      <div className="mx-auto max-w-7xl px-4 pt-7 pb-28 sm:px-6 md:px-8 lg:px-12">
        {/* Clean top utility bar */}
        <header className="mb-6 flex flex-wrap items-center justify-between gap-3 border-b border-border pb-4">
          <div className="flex items-center gap-3">
            <PeerGateLogo className="h-8 w-8 shrink-0 shadow-sm" />
            <div>
              <div className="flex items-center gap-2">
                <span className="text-sm font-semibold tracking-tight">PeerGate</span>
                <span className="rounded-md border border-border bg-muted px-1.5 py-0.5 font-mono text-[11px] text-muted-foreground">
                  {currentNet?.cidr || '10.8.0.0/24'}
                </span>
              </div>
              <p className="text-xs text-muted-foreground flex flex-wrap items-center gap-1.5">
                <span>
                  {publicURL} · v{overview?.version || '0.3.0'} · {currentUser?.username || 'admin'} ({currentUser?.role || 'owner'})
                </span>
                {updateInfo?.update_available ? (
                  <a
                    href={updateInfo.release_url}
                    target="_blank"
                    rel="noreferrer"
                    className="rounded bg-amber-500/15 px-1.5 py-0.5 font-mono text-[10px] font-medium text-amber-700 hover:underline dark:text-amber-400"
                  >
                    新版本 v{updateInfo.latest_version} ↗
                  </a>
                ) : (
                  <button
                    type="button"
                    onClick={() => checkServerUpdate(true)}
                    className="rounded border border-border px-1.5 py-0.5 text-[10px] hover:bg-muted"
                  >
                    检查更新
                  </button>
                )}
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              onClick={() => openShareModal()}
              className="inline-flex items-center gap-1.5 rounded-lg bg-primary px-3 py-1.5 text-xs font-medium text-primary-foreground shadow-2xs hover:opacity-90"
            >
              <Sparkles className="h-3.5 w-3.5" />
              分享设备 / 邀请访客
            </button>

            <button
              onClick={() => setCmdOpen(true)}
              className="inline-flex items-center gap-1.5 rounded-lg border border-border bg-card px-2.5 py-1.5 text-xs text-muted-foreground hover:bg-muted"
            >
              <Command className="h-3.5 w-3.5" />
              <kbd className="rounded bg-muted px-1 font-mono text-[10px]">⌘K</kbd>
            </button>

            {networks.length > 1 && (
              <select
                value={activeNetID}
                onChange={(e) => setActiveNetID(e.target.value)}
                className="rounded-lg border border-border bg-card px-2.5 py-1.5 text-xs font-medium outline-none"
              >
                {networks.map((n) => (
                  <option key={n.id} value={n.id}>
                    {n.name} ({n.cidr})
                  </option>
                ))}
              </select>
            )}

            <button
              onClick={() => {
                loadAll();
                loadFlows();
                notify('已刷新状态');
              }}
              className="inline-flex items-center gap-1.5 rounded-lg border border-border bg-card px-2.5 py-1.5 text-xs hover:bg-muted"
            >
              <RefreshCw className="h-3.5 w-3.5" />
            </button>
          </div>
        </header>

        {/* TAB 1: DEVICES & TOPOLOGY */}
        {tab === 'devices' && (
          <div className="space-y-5">
            <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
              <StatCard
                label="在线设备"
                value={`${overview?.online_nodes ?? 0} / ${overview?.total_nodes ?? 0}`}
                sub={`网段 ${currentNet?.cidr || ''} · 配置 v${overview?.config_version ?? 1}`}
              />
              <StatCard
                label="可用中继 / 跳板"
                value={`${relays.filter((r) => r.online).length} / ${relays.length}`}
                sub={`其中内网跳板 ${relays.filter((r) => r.node_id && r.online).length} 台在线`}
              />
              <StatCard
                label="活跃连接"
                value={String(overview?.active_flows ?? 0)}
                sub={overview?.blocked_flows > 0 ? `已拦截 ${overview.blocked_flows} 次越权访问` : '零信任 ACL 正常守护'}
                accent={overview?.blocked_flows > 0 ? 'red' : undefined}
              />
              <StatCard
                label="累计流量"
                value={fmtBytes((overview?.total_tx_bytes || 0) + (overview?.total_rx_bytes || 0))}
                sub={`↑ ${fmtBytes(overview?.total_tx_bytes || 0)} · ↓ ${fmtBytes(overview?.total_rx_bytes || 0)}`}
              />
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="inline-flex rounded-xl border border-border bg-muted/50 p-1 text-xs">
                <button
                  onClick={() => setDevicesView('list')}
                  className={`rounded-lg px-3.5 py-1.5 font-medium transition-all ${
                    devicesView === 'list' ? 'bg-card text-foreground shadow-2xs' : 'text-muted-foreground hover:text-foreground'
                  }`}
                >
                  设备列表 ({nodes.length})
                </button>
                <button
                  onClick={() => setDevicesView('topology')}
                  className={`rounded-lg px-3.5 py-1.5 font-medium transition-all ${
                    devicesView === 'topology' ? 'bg-card text-foreground shadow-2xs' : 'text-muted-foreground hover:text-foreground'
                  }`}
                >
                  拓扑矩阵与两两指定中转
                </button>
              </div>
              <span className="text-xs text-muted-foreground">点击任意设备可打开详情抽屉，查看它的可见设备与中继视角</span>
            </div>

            {devicesView === 'list' ? (
              <div className="rounded-xl border border-border bg-card p-5">
                <div className="overflow-x-auto">
                  <table className="w-full text-xs">
                    <thead>
                      <tr className="border-b border-border text-left text-muted-foreground">
                        <th className="py-2 pr-3 font-medium">设备 / 身份</th>
                        <th className="py-2 pr-3 font-medium">覆盖 IP / 主机名</th>
                        <th className="py-2 pr-3 font-medium">状态与路径</th>
                        <th className="py-2 pr-3 font-medium">延迟 / 流量</th>
                        <th className="py-2 pr-3 font-medium">系统 / 版本</th>
                        <th className="py-2 text-right font-medium">操作</th>
                      </tr>
                    </thead>
                    <tbody>
                      {nodes.map((n) => (
                        <tr
                          key={n.id}
                          onClick={() => setDrawerNodeID(n.id)}
                          className="cursor-pointer border-b border-border/60 last:border-0 transition-colors hover:bg-muted/35"
                        >
                          <td className="py-3 pr-3">
                            <div className="flex items-center gap-2">
                              <span className={`h-2 w-2 rounded-full ${n.online ? 'bg-emerald-500' : 'bg-zinc-300 dark:bg-zinc-600'}`} />
                              <span className="font-semibold">{n.name}</span>
                              {n.relay_active && (
                                <span className="rounded bg-teal-500/12 px-1.5 py-0.5 text-[10px] text-teal-700 dark:text-teal-400">
                                  跳板中继
                                </span>
                              )}
                              {!n.approved && <span className="rounded bg-amber-500/15 px-1.5 py-0.5 text-[10px] text-amber-600">待审批</span>}
                              {n.disabled && <span className="rounded bg-red-500/12 px-1.5 py-0.5 text-[10px] text-red-600">已禁用</span>}
                            </div>
                            <div className="mt-0.5 text-[11px] text-muted-foreground">
                              {n.display_name || n.username || '—'} · {n.role}
                              {n.group_names?.length ? ` · [${n.group_names.join(', ')}]` : ''}
                            </div>
                          </td>
                          <td className="py-3 pr-3" onClick={(e) => e.stopPropagation()}>
                            <button
                              onClick={() => copy(n.overlay_ip, n.overlay_ip)}
                              className="inline-flex items-center gap-1 font-mono hover:text-primary"
                            >
                              {n.overlay_ip} <Copy className="h-3 w-3 opacity-50" />
                            </button>
                            {n.hostname && (
                              <div>
                                <button
                                  onClick={() => copy(n.hostname, n.hostname)}
                                  className="font-mono text-[10px] text-primary hover:underline"
                                >
                                  {n.hostname}
                                </button>
                              </div>
                            )}
                          </td>
                          <td className="py-3 pr-3">
                            <PathBadge path={n.online ? n.primary_path : 'offline'} />
                            <div className="mt-0.5 text-[10px] text-muted-foreground">{n.last_seen ? fmtTime(n.last_seen) : '从未上线'}</div>
                          </td>
                          <td className="py-3 pr-3 font-mono">
                            <div>{n.avg_rtt_ms > 0 ? `${n.avg_rtt_ms.toFixed(1)} ms` : '—'}</div>
                            <div className="text-[10px] text-muted-foreground">{fmtBytes(n.tx_bytes)} / {fmtBytes(n.rx_bytes)}</div>
                          </td>
                          <td className="py-3 pr-3 text-muted-foreground">
                            <div className="flex flex-wrap items-center gap-1.5">
                              <span>{n.os || '—'} {n.arch}</span>
                              {n.version && (
                                <span className="rounded bg-muted px-1.5 py-0.5 font-mono text-[10px] text-foreground">
                                  v{n.version.replace(/^v/i, '')}
                                </span>
                              )}
                              {isVersionOutdated(n.version, updateInfo?.latest_version || overview?.version) && (
                                <span className="rounded bg-amber-500/15 px-1.5 py-0.5 text-[10px] text-amber-700 dark:text-amber-400">
                                  可更新
                                </span>
                              )}
                            </div>
                          </td>
                          <td className="py-3 text-right" onClick={(e) => e.stopPropagation()}>
                            <div className="inline-flex items-center gap-1.5">
                              {!n.approved && (
                                <button
                                  onClick={async () => {
                                    await api(`/api/v1/nodes/${n.id}/approve`, { method: 'POST', body: JSON.stringify({ approved: true }) });
                                    loadAll();
                                    notify(`已批准设备 ${n.name} 入网`);
                                  }}
                                  className="rounded-md bg-emerald-600 px-2 py-1 text-white hover:opacity-90"
                                >
                                  批准
                                </button>
                              )}
                              <button
                                onClick={() => openShareModal([n.id])}
                                className="rounded-md border border-border px-2 py-1 hover:bg-muted"
                                title="一键把这台设备分享给访客"
                              >
                                分享
                              </button>
                              <button
                                onClick={() => setDrawerNodeID(n.id)}
                                className="inline-flex items-center gap-0.5 rounded-md border border-border px-2 py-1 hover:bg-muted"
                              >
                                详情 <ChevronRight className="h-3 w-3" />
                              </button>
                            </div>
                          </td>
                        </tr>
                      ))}
                      {nodes.length === 0 && (
                        <tr>
                          <td colSpan={6} className="py-10 text-center text-muted-foreground">
                            当前网络暂无设备，点击右上角「分享设备 / 邀请访客」或前往「访问与分享」生成邀请码
                          </td>
                        </tr>
                      )}
                    </tbody>
                  </table>
                </div>
              </div>
            ) : (
              <TopologyPanel networkId={activeNetID} topology={topology} onRefresh={loadAll} notify={notify} />
            )}
          </div>
        )}

        {/* TAB 2: ACCESS & SHARING */}
        {tab === 'access' && (
          <AccessPanel
            networkId={activeNetID}
            nodes={nodes}
            groups={groups}
            users={users}
            invites={invites}
            rules={rules}
            relays={relays}
            hasLegacyAdminAllRule={hasLegacyAdminAllRule}
            onRefresh={loadAll}
            onOpenShare={() => openShareModal()}
            onShowQR={setQrInvite}
            onTightenAdmin={handleTightenAdmin}
            notify={notify}
          />
        )}

        {/* TAB 3: RELAYS */}
        {tab === 'relays' && (
          <div className="space-y-4">
            <div className="rounded-xl border border-border bg-card p-5">
              <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
                <div>
                  <h2 className="text-sm font-semibold">中继共享密钥（部署独立无状态中继用）</h2>
                  <p className="text-xs text-muted-foreground">
                    边缘中继无数据库、不依赖公网域名（31443 采用 TLS SHA-256 指纹固定）；普通节点跳板在设备详情中一键开关即可
                  </p>
                </div>
                <div className="flex items-center gap-2">
                  <code className="rounded-md border border-border bg-muted px-2.5 py-1 font-mono text-xs">
                    {showSecret ? relaySecret : '••••••••••••••••••••••••••••••••'}
                  </code>
                  <button onClick={() => setShowSecret((s) => !s)} className="rounded-md border border-border p-1.5 hover:bg-muted">
                    {showSecret ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
                  </button>
                  <button onClick={() => copy(relaySecret, '中继密钥')} className="rounded-md border border-border px-2.5 py-1 text-xs hover:bg-muted">
                    复制
                  </button>
                </div>
              </div>
              <form
                onSubmit={async (e) => {
                  e.preventDefault();
                  await api('/api/v1/relays', { method: 'POST', body: JSON.stringify(newRelay) });
                  loadAll();
                  notify('中继已保存并下发给所有在线节点');
                }}
                className="grid gap-2.5 md:grid-cols-6 pt-2 border-t border-border"
              >
                <input
                  required
                  placeholder="中继名称"
                  value={newRelay.name}
                  onChange={(e) => setNewRelay({ ...newRelay, name: e.target.value })}
                  className="rounded-lg border border-input bg-background px-2.5 py-1.5 text-xs"
                />
                <select
                  value={newRelay.region}
                  onChange={(e) =>
                    setNewRelay({
                      ...newRelay,
                      region: e.target.value as any,
                      priority: e.target.value === 'lan' ? 10 : e.target.value === 'edge' ? 50 : 90,
                    })
                  }
                  className="rounded-lg border border-input bg-background px-2 py-1.5 text-xs"
                >
                  <option value="lan">lan (内网中继 P10)</option>
                  <option value="edge">edge (边缘主力中继 P50)</option>
                  <option value="fallback">fallback (控制面/备用 P90)</option>
                </select>
                <input
                  placeholder="UDP 地址 (ip:31820)"
                  value={newRelay.udp_addr}
                  onChange={(e) => setNewRelay({ ...newRelay, udp_addr: e.target.value })}
                  className="rounded-lg border border-input bg-background px-2.5 py-1.5 text-xs font-mono"
                />
                <input
                  placeholder="WSS URL (wss://ip:31443/ws/relay)"
                  value={newRelay.wss_url}
                  onChange={(e) => setNewRelay({ ...newRelay, wss_url: e.target.value })}
                  className="rounded-lg border border-input bg-background px-2.5 py-1.5 text-xs font-mono"
                />
                <input
                  placeholder="TLS SHA-256 指纹 (自签证书)"
                  value={newRelay.cert_sha256}
                  onChange={(e) => setNewRelay({ ...newRelay, cert_sha256: e.target.value })}
                  className="rounded-lg border border-input bg-background px-2.5 py-1.5 text-xs font-mono"
                />
                <button type="submit" className="rounded-lg bg-primary px-3 py-1.5 text-xs font-medium text-primary-foreground">
                  添加中继
                </button>
              </form>
            </div>

            <div className="rounded-xl border border-border bg-card p-5">
              <div className="mb-3 flex items-center justify-between">
                <h2 className="text-sm font-semibold">全部中继与内嵌跳板（按优先级排序）</h2>
                <button
                  onClick={() => setTab('access')}
                  className="text-xs text-primary hover:underline"
                >
                  去设置分组中继白名单 →
                </button>
              </div>
              <div className="space-y-2">
                {relays.map((r) => (
                  <div
                    key={r.id}
                    className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border px-3.5 py-2.5 text-xs"
                  >
                    <div className="space-y-0.5">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className={`h-2 w-2 rounded-full ${r.online ? 'bg-emerald-500' : 'bg-zinc-300 dark:bg-zinc-600'}`} />
                        <span className="font-semibold">{r.name}</span>
                        <span className="rounded bg-muted px-1.5 py-0.5 font-mono text-[10px]">
                          {r.region} · P{r.priority}
                        </span>
                        {r.version && (
                          <span className="rounded bg-primary/10 px-1.5 py-0.5 font-mono text-[10px] text-primary">
                            v{r.version.replace(/^v/i, '')}
                          </span>
                        )}
                        {isVersionOutdated(r.version, updateInfo?.latest_version || overview?.version) && (
                          <span className="rounded bg-amber-500/15 px-1.5 py-0.5 text-[10px] text-amber-700 dark:text-amber-400">
                            可更新
                          </span>
                        )}
                        {r.online && (
                          <span className="text-[10px] text-muted-foreground">
                            {r.source === 'builtin' ? '控制面内置' : r.source === 'node-jump' ? '节点跳板' : '独立中继'}
                            {typeof r.active_peers === 'number' && r.active_peers > 0 ? ` · ${r.active_peers} 连接` : ''}
                            {typeof r.avg_rtt_ms === 'number' && r.avg_rtt_ms > 0.2 ? ` · ${r.avg_rtt_ms.toFixed(1)} ms` : ''}
                            {typeof r.relayed_bytes === 'number' && r.relayed_bytes > 0 ? ` · ${fmtBytes(r.relayed_bytes)}` : ''}
                          </span>
                        )}
                      </div>
                      <div className="font-mono text-muted-foreground">
                        {r.udp_addr ? `UDP: ${r.udp_addr}` : ''} {r.wss_url ? ` · WSS: ${r.wss_url}` : ''}{' '}
                        {r.cert_sha256 ? ` · Pin: ${r.cert_sha256.slice(0, 12)}…` : ''}
                      </div>
                    </div>
                    {r.node_id ? (
                      <button
                        onClick={() => {
                          setTab('devices');
                          setDrawerNodeID(r.node_id || null);
                        }}
                        className="rounded border border-border px-2.5 py-1 text-[11px] hover:bg-muted"
                      >
                        设备详情
                      </button>
                    ) : (
                      <button
                        onClick={async () => {
                          await api(`/api/v1/relays/${r.id}`, { method: 'DELETE' });
                          loadAll();
                          notify('已删除中继');
                        }}
                        className="rounded border border-border p-1 text-red-600 hover:bg-red-500/10"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    )}
                  </div>
                ))}
              </div>
            </div>
          </div>
        )}

        {/* TAB 4: SECURITY AUDIT (FLOWS + ADMIN OPS) */}
        {tab === 'audit' && (
          <div className="space-y-4">
            <div className="inline-flex rounded-xl border border-border bg-muted/50 p-1 text-xs">
              <button
                onClick={() => setAuditView('flows')}
                className={`rounded-lg px-3.5 py-1.5 font-medium transition-all ${
                  auditView === 'flows' ? 'bg-card text-foreground shadow-2xs' : 'text-muted-foreground hover:text-foreground'
                }`}
              >
                实时连接流（谁连了谁）
              </button>
              <button
                onClick={() => setAuditView('ops')}
                className={`rounded-lg px-3.5 py-1.5 font-medium transition-all ${
                  auditView === 'ops' ? 'bg-card text-foreground shadow-2xs' : 'text-muted-foreground hover:text-foreground'
                }`}
              >
                管理操作审计日志
              </button>
            </div>

            {auditView === 'flows' ? (
              <div className="rounded-xl border border-border bg-card p-5 space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div>
                    <h2 className="text-sm font-semibold">实时连接与拦截审计</h2>
                    <p className="text-xs text-muted-foreground">展示源设备、目标端口、实际路径、命中规则与收发字节</p>
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    <div className="inline-flex rounded-lg border border-border bg-muted p-0.5 text-xs">
                      {(['all', 'active', 'blocked'] as const).map((k) => (
                        <button
                          key={k}
                          onClick={() => setFlowFilter(k)}
                          className={`rounded-md px-2.5 py-1 ${flowFilter === k ? 'bg-card font-medium shadow-2xs' : 'text-muted-foreground'}`}
                        >
                          {k === 'all' ? '全部' : k === 'active' ? '仅活跃' : '仅拦截'}
                        </button>
                      ))}
                    </div>
                    <input
                      value={flowQuery}
                      onChange={(e) => setFlowQuery(e.target.value)}
                      placeholder="按设备/IP/端口搜索..."
                      className="rounded-lg border border-input bg-background px-2.5 py-1.5 text-xs w-48"
                    />
                  </div>
                </div>
                <div className="overflow-x-auto">
                  <table className="w-full text-xs">
                    <thead>
                      <tr className="border-b border-border text-left text-muted-foreground">
                        <th className="py-2 pr-2">状态</th>
                        <th className="py-2 pr-2">来源设备</th>
                        <th className="py-2 pr-2">目标:端口</th>
                        <th className="py-2 pr-2">协议</th>
                        <th className="py-2 pr-2">实际路径</th>
                        <th className="py-2 pr-2">命中规则</th>
                        <th className="py-2 pr-2">TX / RX</th>
                        <th className="py-2">最后活跃</th>
                      </tr>
                    </thead>
                    <tbody>
                      {flows.map((f) => (
                        <tr key={f.flow_key} className="border-b border-border/60 last:border-0">
                          <td className="py-2.5 pr-2">
                            {f.action === 'blocked' ? (
                              <span className="rounded bg-red-500/12 px-1.5 py-0.5 text-red-600 dark:text-red-400 font-medium">已拦截</span>
                            ) : f.active ? (
                              <span className="rounded bg-emerald-500/12 px-1.5 py-0.5 text-emerald-600 dark:text-emerald-400 font-medium">活跃中</span>
                            ) : (
                              <span className="rounded bg-muted px-1.5 py-0.5 text-muted-foreground">已结束</span>
                            )}
                          </td>
                          <td className="py-2.5 pr-2">
                            <span className="font-medium">{f.src_name}</span>{' '}
                            <span className="font-mono text-muted-foreground">{f.src_ip}</span>
                          </td>
                          <td className="py-2.5 pr-2">
                            <span className="font-medium">{f.dst_name}</span>{' '}
                            <span className="font-mono">{f.dst_ip}:{f.dst_port}</span>
                          </td>
                          <td className="py-2.5 pr-2 font-mono uppercase">{f.protocol}</td>
                          <td className="py-2.5 pr-2"><PathBadge path={f.path_type} /></td>
                          <td className="py-2.5 pr-2 text-muted-foreground">{f.rule_name}</td>
                          <td className="py-2.5 pr-2 font-mono">{fmtBytes(f.bytes_tx)} / {fmtBytes(f.bytes_rx)}</td>
                          <td className="py-2.5 text-muted-foreground">{fmtTime(f.last_seen)}</td>
                        </tr>
                      ))}
                      {flows.length === 0 && (
                        <tr>
                          <td colSpan={8} className="py-10 text-center text-muted-foreground">暂无匹配的连接审计记录</td>
                        </tr>
                      )}
                    </tbody>
                  </table>
                </div>
              </div>
            ) : (
              <div className="rounded-xl border border-border bg-card p-5 space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div>
                    <h2 className="text-sm font-semibold">管理与安全操作审计日志</h2>
                    <p className="text-xs text-muted-foreground">记录登录、分享授权、分组中继变更、设备审批与 ACL 调整</p>
                  </div>
                  <input
                    value={auditQuery}
                    onChange={(e) => setAuditQuery(e.target.value)}
                    placeholder="按操作者 / 动作 / IP 搜索..."
                    className="rounded-lg border border-input bg-background px-2.5 py-1.5 text-xs w-56"
                  />
                </div>
                <div className="overflow-x-auto">
                  <table className="w-full text-xs">
                    <thead>
                      <tr className="border-b border-border text-left text-muted-foreground">
                        <th className="py-2 pr-2">时间</th>
                        <th className="py-2 pr-2">操作者</th>
                        <th className="py-2 pr-2">动作</th>
                        <th className="py-2 pr-2">目标</th>
                        <th className="py-2 pr-2">详情</th>
                        <th className="py-2">来源 IP</th>
                      </tr>
                    </thead>
                    <tbody>
                      {auditLogs.map((a) => (
                        <tr key={a.id} className="border-b border-border/60 last:border-0">
                          <td className="py-2 pr-2 text-muted-foreground whitespace-nowrap">{fmtTime(a.created_at)}</td>
                          <td className="py-2 pr-2 font-medium">
                            {a.actor_name} <span className="text-[10px] font-mono text-muted-foreground">{a.actor_role}</span>
                          </td>
                          <td className="py-2 pr-2 font-mono">{a.action}</td>
                          <td className="py-2 pr-2 font-mono text-muted-foreground">{a.target_type}:{a.target_id}</td>
                          <td className="py-2 pr-2 text-muted-foreground">{a.detail || '—'}</td>
                          <td className="py-2 font-mono text-muted-foreground">{a.remote_ip || '—'}</td>
                        </tr>
                      ))}
                      {auditLogs.length === 0 && (
                        <tr>
                          <td colSpan={6} className="py-10 text-center text-muted-foreground">暂无操作审计记录</td>
                        </tr>
                      )}
                    </tbody>
                  </table>
                </div>
              </div>
            )}
          </div>
        )}

        {/* TAB 5: SETTINGS (SECURITY + USERS + NETWORKS) */}
        {tab === 'settings' && (
          <SettingsPanel
            isOwner={isOwner}
            publicURL={publicURL}
            users={users}
            groups={groups}
            networks={networks}
            cidrPresets={cidrPresets}
            retDays={retDays}
            hostDomain={hostDomain}
            requireApproval={requireApproval}
            oidcCfg={oidcCfg}
            onSelectNetwork={setActiveNetID}
            onRefresh={loadAll}
            notify={notify}
          />
        )}
      </div>

      <FloatingDock
        active={tab}
        onSelect={setTab}
        dark={dark}
        onToggleTheme={() => setDark((d) => !d)}
        onLogout={handleLogout}
        activeFlowsCount={overview?.active_flows ?? 0}
        blockedFlowsCount={overview?.blocked_flows ?? 0}
        pendingNodesCount={overview?.pending_nodes ?? 0}
      />

      <ShareAccessModal
        open={shareOpen}
        onClose={() => setShareOpen(false)}
        networkId={activeNetID}
        nodes={nodes}
        groups={groups}
        relays={relays}
        hasLegacyAdminAllRule={hasLegacyAdminAllRule}
        initialTargetNodeIds={shareTargetIDs}
        onCreated={(inv) => {
          loadAll();
          setQrInvite(inv);
        }}
        notify={notify}
      />

      <NodeDrawer
        node={drawerNode}
        allNodes={nodes}
        onClose={() => setDrawerNodeID(null)}
        onRefresh={loadAll}
        onShareNode={(id) => openShareModal([id])}
        onTightenAdmin={handleTightenAdmin}
        notify={notify}
      />

      <QRCodeModal invite={qrInvite} publicURL={publicURL} onClose={() => setQrInvite(null)} />

      <CommandPalette
        open={cmdOpen}
        onClose={() => setCmdOpen(false)}
        onNavigate={setTab}
        onOpenShare={() => openShareModal()}
        onSelectNode={(n) => setDrawerNodeID(n.id)}
        nodes={nodes}
      />

      {toast && (
        <div className="fixed right-5 top-5 z-50 rounded-lg border border-border bg-foreground px-3.5 py-2 text-xs font-medium text-background shadow-lg">
          {toast}
        </div>
      )}
    </div>
  );
}

function StatCard({ label, value, sub, accent }: { label: string; value: string; sub: string; accent?: 'red' }) {
  return (
    <div className="rounded-xl border border-border bg-card p-4">
      <div className="text-xs text-muted-foreground">{label}</div>
      <div className={`mt-1.5 font-mono text-xl font-semibold tracking-tight ${accent === 'red' ? 'text-red-600 dark:text-red-400' : ''}`}>
        {value}
      </div>
      <div className="mt-1 text-[11px] text-muted-foreground truncate">{sub}</div>
    </div>
  );
}
