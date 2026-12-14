import React, { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  Check,
  Command,
  Copy,
  Eye,
  EyeOff,
  Plus,
  QrCode,
  RefreshCw,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  UserX,
} from 'lucide-react';
import {
  ACLRule,
  api,
  AuditLogItem,
  CIDRInfo,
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
import { CommandPalette } from './components/CommandPalette';
import { FloatingDock, TabKey } from './components/FloatingDock';
import { MemberPortal } from './components/MemberPortal';
import { PeerGateLogo } from './components/PeerGateLogo';
import { QRCodeModal } from './components/QRCodeModal';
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
  const [loginErr, setLoginErr] = useState(() => {
    if (typeof window !== 'undefined') {
      return new URLSearchParams(window.location.search).get('auth_error') || '';
    }
    return '';
  });

  const [dark, setDark] = useState(() => localStorage.getItem('pg_theme') === 'dark');
  const [tab, setTab] = useState<TabKey>('overview');
  const [cmdOpen, setCmdOpen] = useState(false);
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

  // Flow filters
  const [flowFilter, setFlowFilter] = useState<'all' | 'active' | 'blocked'>('all');
  const [flowQuery, setFlowQuery] = useState('');

  // Form states
  const [newNet, setNewNet] = useState({ name: '', cidr: '10.8.0.0/24', default_action: 'deny' as 'deny' | 'allow', description: '' });
  const [cidrCheck, setCidrCheck] = useState<{ valid: boolean; info?: CIDRInfo; error?: string } | null>(null);
  const [editNet, setEditNet] = useState<{ id: string; name: string; cidr: string; default_action: 'deny' | 'allow'; description: string; remap_nodes: boolean } | null>(null);

  const [newACL, setNewACL] = useState({
    name: '', priority: 100, action: 'allow' as 'allow' | 'deny',
    src_type: 'group' as ACLRule['src_type'], src_id: 'grp-visitors',
    dst_type: 'node' as ACLRule['dst_type'], dst_id: '',
    protocols: 'tcp', ports: '22', note: '',
  });
  const [newGroup, setNewGroup] = useState({ name: '', description: '' });
  const [newUser, setNewUser] = useState({ username: '', display_name: '', email: '', password: '', role: 'member', group_id: 'grp-visitors', note: '' });
  const [newInvite, setNewInvite] = useState({ group_id: 'grp-visitors', role: 'visitor', name_prefix: '', max_uses: 1, node_ttl_hours: 0, auto_approve: false, note: '' });
  const [newRelay, setNewRelay] = useState({ name: '边缘中继-01', region: 'edge' as 'lan' | 'edge' | 'fallback', priority: 50, udp_addr: '', wss_url: '', cert_sha256: '', enabled: true });
  const [newPwd, setNewPwd] = useState('');
  const [retDays, setRetDays] = useState(30);
  const [hostDomain, setHostDomain] = useState('pg');
  const [requireApproval, setRequireApproval] = useState(false);
  const [oidcCfg, setOidcCfg] = useState<OIDCSettings>({
    enabled: false, provider: 'github', display_name: 'GitHub', issuer_url: '', client_id: '', client_secret: '',
    has_client_secret: false, allowed_domains: '', auto_create_member: true, default_group_id: 'grp-visitors',
  });

  const notify = useCallback((msg: string) => {
    setToast(msg);
    setTimeout(() => setToast((cur) => (cur === msg ? '' : cur)), 2600);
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

  const loadAll = useCallback(async () => {
    if (!authed || !isAdmin) return;
    try {
      const [ov, ns, rl, us, gs, invs, rls, pr, st, au, topo] = await Promise.all([
        api(`/api/v1/overview?network_id=${encodeURIComponent(activeNetID)}`),
        api(`/api/v1/nodes?network_id=${encodeURIComponent(activeNetID)}`),
        api(`/api/v1/acl?network_id=${encodeURIComponent(activeNetID)}`),
        api('/api/v1/users'),
        api('/api/v1/groups'),
        api(`/api/v1/invites?network_id=${encodeURIComponent(activeNetID)}`),
        api(`/api/v1/relays?network_id=${encodeURIComponent(activeNetID)}`),
        api('/api/v1/cidr/presets'),
        api('/api/v1/settings'),
        api(`/api/v1/audit?limit=150&q=${encodeURIComponent(auditQuery.trim())}`),
        api(`/api/v1/topology?network_id=${encodeURIComponent(activeNetID)}`),
      ]);
      setOverview(ov);
      setNetworks(ov.networks || []);
      if (ov.network_id && ov.network_id !== activeNetID) setActiveNetID(ov.network_id);
      setNodes(ns.nodes || []);
      setRules(rl.rules || []);
      setUsers(us.users || []);
      setGroups(gs.groups || []);
      setInvites(invs.invites || []);
      setRelays(rls.relays || []);
      setTopology(topo);
      setRelaySecret(rls.relay_secret || '');
      setCidrPresets(pr.presets || []);
      setAuditLogs(au.logs || []);
      if (st.audit_retention_days) setRetDays(Number(st.audit_retention_days) || 30);
      if (st.host_domain) setHostDomain(st.host_domain);
      setRequireApproval(Boolean(st.require_device_approval));
      if (st.oidc) {
        setOidcCfg((prev) => ({ ...st.oidc, client_secret: prev.client_secret || '' }));
      }
    } catch (e: any) {
      if (String(e.message).includes('401')) setAuthed(false);
    }
  }, [authed, isAdmin, activeNetID, auditQuery]);

  const loadFlows = useCallback(async () => {
    if (!authed || !isAdmin) return;
    const params = new URLSearchParams({ network_id: activeNetID, limit: '200' });
    if (flowFilter === 'active') params.set('active', 'true');
    if (flowFilter === 'blocked') params.set('action', 'blocked');
    if (flowQuery.trim()) params.set('q', flowQuery.trim());
    try {
      const res = await api(`/api/v1/flows?${params.toString()}`);
      setFlows(res.flows || []);
    } catch (_) {}
  }, [authed, activeNetID, flowFilter, flowQuery]);

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  const checkServerUpdate = useCallback(async (force = false) => {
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
  }, [authed, isAdmin]);

  useEffect(() => {
    checkServerUpdate(false);
  }, [checkServerUpdate]);

  useEffect(() => {
    loadFlows();
  }, [loadFlows]);

  useEffect(() => {
    if (!authed) return;
    const id = setInterval(() => {
      loadAll();
      loadFlows();
    }, 5000);
    return () => clearInterval(id);
  }, [authed, loadAll, loadFlows]);

  const validateCIDRLive = async (val: string) => {
    if (!val.trim()) { setCidrCheck(null); return; }
    try {
      const res = await api('/api/v1/cidr/validate', { method: 'POST', body: JSON.stringify({ cidr: val }) });
      setCidrCheck(res);
    } catch (_) {}
  };

  useEffect(() => {
    if (authed && tab === 'networks') validateCIDRLive(newNet.cidr);
  }, [authed, tab, newNet.cidr]);

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoginErr('');
    try {
      const res = await api('/api/v1/auth/login', { method: 'POST', body: JSON.stringify({ username: username.trim() || 'admin', password }) });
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
  const copy = (text: string, label = '内容') => {
    navigator.clipboard?.writeText(text);
    notify(`已复制${label}`);
  };

  return (
    <div className="min-h-screen bg-background text-foreground">
      <div className="mx-auto max-w-7xl px-4 pt-8 pb-28 sm:px-6 md:px-8 lg:px-12">
        {/* WorkBuddy-style clean top utility bar */}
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
                <span>{publicURL} · v{overview?.version || '0.2.8'} · {currentUser?.username || 'admin'} ({currentUser?.role || 'owner'})</span>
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
              onClick={() => setCmdOpen(true)}
              className="inline-flex items-center gap-2 rounded-lg border border-border bg-card px-3 py-1.5 text-xs text-muted-foreground hover:bg-muted"
            >
              <Command className="h-3.5 w-3.5" />
              <span>快捷命令</span>
              <kbd className="rounded bg-muted px-1 font-mono text-[10px]">⌘K</kbd>
            </button>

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

            <button
              onClick={() => { loadAll(); loadFlows(); notify('已刷新状态'); }}
              className="inline-flex items-center gap-1.5 rounded-lg border border-border bg-card px-2.5 py-1.5 text-xs hover:bg-muted"
            >
              <RefreshCw className="h-3.5 w-3.5" />
              刷新
            </button>
          </div>
        </header>

        {/* OVERVIEW */}
        {tab === 'overview' && (
          <div className="space-y-6">
            <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
              <StatCard label="在线设备" value={`${overview?.online_nodes ?? 0} / ${overview?.total_nodes ?? 0}`} sub={`当前网段 ${currentNet?.cidr || ''}`} />
              <StatCard label="活跃连接" value={String(overview?.active_flows ?? 0)} sub="端到端直连 / 中转实时统计" />
              <StatCard label="已拦截访问" value={String(overview?.blocked_flows ?? 0)} sub="进程内 ACL 拦截尝试" accent={overview?.blocked_flows > 0 ? 'red' : undefined} />
              <StatCard label="累计流量 (TX/RX)" value={`${fmtBytes(overview?.total_tx_bytes || 0)}`} sub={`接收 ${fmtBytes(overview?.total_rx_bytes || 0)}`} />
            </div>

            <div className="grid gap-4 md:grid-cols-3">
              <div className="rounded-xl border border-border bg-card p-5 md:col-span-2">
                <div className="flex items-center justify-between mb-3">
                  <div>
                    <h2 className="text-sm font-semibold">实时连接速览（谁连了谁）</h2>
                    <p className="text-xs text-muted-foreground">无需 SNAT，目标机精准上报源设备身份、端口、路径与规则</p>
                  </div>
                  <button onClick={() => setTab('flows')} className="text-xs text-muted-foreground hover:text-foreground">查看全部 →</button>
                </div>
                <div className="overflow-x-auto">
                  <table className="w-full text-xs">
                    <thead>
                      <tr className="border-b border-border text-left text-muted-foreground">
                        <th className="py-2 pr-2 font-medium">状态</th>
                        <th className="py-2 pr-2 font-medium">来源</th>
                        <th className="py-2 pr-2 font-medium">目标:端口</th>
                        <th className="py-2 pr-2 font-medium">路径</th>
                        <th className="py-2 font-medium">流量</th>
                      </tr>
                    </thead>
                    <tbody>
                      {flows.slice(0, 6).map((f) => (
                        <tr key={f.flow_key} className="border-b border-border/60 last:border-0">
                          <td className="py-2 pr-2">
                            {f.action === 'blocked'
                              ? <span className="rounded bg-red-500/12 px-1.5 py-0.5 text-red-600 dark:text-red-400">拦截</span>
                              : f.active
                                ? <span className="rounded bg-emerald-500/12 px-1.5 py-0.5 text-emerald-600 dark:text-emerald-400">活跃</span>
                                : <span className="rounded bg-muted px-1.5 py-0.5 text-muted-foreground">结束</span>}
                          </td>
                          <td className="py-2 pr-2">{f.src_name} <span className="font-mono text-muted-foreground">{f.src_ip}</span></td>
                          <td className="py-2 pr-2 font-mono">{f.dst_name} :{f.dst_port}</td>
                          <td className="py-2 pr-2"><PathBadge path={f.path_type} /></td>
                          <td className="py-2 font-mono text-muted-foreground">{fmtBytes(f.bytes_tx + f.bytes_rx)}</td>
                        </tr>
                      ))}
                      {flows.length === 0 && (
                        <tr><td colSpan={5} className="py-8 text-center text-muted-foreground">暂无连接记录，设备连接后自动上报</td></tr>
                      )}
                    </tbody>
                  </table>
                </div>
              </div>

              <div className="rounded-xl border border-border bg-card p-5 space-y-4">
                <div>
                  <h2 className="text-sm font-semibold">路径分布 & 内置备用中继</h2>
                  <p className="text-xs text-muted-foreground mt-0.5">同局域网流量默认直连，公网仅按优先级回退中继</p>
                </div>
                <div className="space-y-2">
                  {Object.entries(overview?.path_dist || {}).map(([k, v]: any) => (
                    <div key={k} className="flex items-center justify-between text-xs">
                      <PathBadge path={k} />
                      <span className="font-mono font-medium">{v} 台</span>
                    </div>
                  ))}
                  {Object.keys(overview?.path_dist || {}).length === 0 && (
                    <p className="text-xs text-muted-foreground">当前无在线节点</p>
                  )}
                </div>
                <div className="border-t border-border pt-3 text-xs space-y-1.5">
                  <div className="flex justify-between"><span className="text-muted-foreground">HK 内置 WSS 在线</span><span className="font-mono">{overview?.hk_relay_stats?.wss_peers ?? 0} peers</span></div>
                  <div className="flex justify-between"><span className="text-muted-foreground">HK 中转字节</span><span className="font-mono">{fmtBytes(overview?.hk_relay_stats?.relayed_bytes ?? 0)}</span></div>
                  <div className="flex justify-between"><span className="text-muted-foreground">配置版本</span><span className="font-mono">v{overview?.config_version ?? 1}</span></div>
                </div>
              </div>
            </div>
          </div>
        )}

        {/* NODES */}
        {tab === 'nodes' && (
          <div className="rounded-xl border border-border bg-card p-5">
            <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
              <div>
                <h2 className="text-sm font-semibold">设备列表（{nodes.length}）</h2>
                <p className="text-xs text-muted-foreground">点击覆盖 IP 可一键复制；禁用或踢出会在 1 秒内断开设备隧道</p>
              </div>
              <button onClick={() => setTab('users')} className="inline-flex items-center gap-1.5 rounded-lg bg-primary px-3 py-1.5 text-xs font-medium text-primary-foreground">
                <Plus className="h-3.5 w-3.5" /> 生成入网邀请码
              </button>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-xs">
                <thead>
                  <tr className="border-b border-border text-left text-muted-foreground">
                    <th className="py-2 pr-3 font-medium">设备 / 归属</th>
                    <th className="py-2 pr-3 font-medium">覆盖 IP</th>
                    <th className="py-2 pr-3 font-medium">状态与路径</th>
                    <th className="py-2 pr-3 font-medium">延迟 / 流量</th>
                    <th className="py-2 pr-3 font-medium">系统 / 版本 / 模式</th>
                    <th className="py-2 text-right font-medium">操作</th>
                  </tr>
                </thead>
                <tbody>
                  {nodes.map((n) => (
                    <tr key={n.id} className="border-b border-border/60 last:border-0">
                      <td className="py-3 pr-3">
                        <div className="flex items-center gap-2">
                          <span className={`h-2 w-2 rounded-full ${n.online ? 'bg-emerald-500' : 'bg-zinc-300 dark:bg-zinc-600'}`} />
                          <span className="font-medium">{n.name}</span>
                          {!n.approved && <span className="rounded bg-amber-500/15 px-1.5 py-0.5 text-[10px] text-amber-600">待审批</span>}
                          {n.disabled && <span className="rounded bg-red-500/12 px-1.5 py-0.5 text-[10px] text-red-600">已禁用</span>}
                        </div>
                        <div className="mt-0.5 text-[11px] text-muted-foreground">
                          {n.display_name || n.username || '—'} · {n.role} {n.group_names?.length ? `· [${n.group_names.join(', ')}]` : ''}
                        </div>
                        {(n.advertised_routes?.length > 0 || n.approved_routes?.length > 0) && (
                          <div className="mt-1 flex flex-wrap items-center gap-1">
                            {Array.from(new Set([...(n.advertised_routes || []), ...(n.approved_routes || [])])).map((rt) => {
                              const ok = (n.approved_routes || []).includes(rt);
                              return (
                                <button
                                  key={rt}
                                  title={ok ? '点击撤销该子网路由审批' : '点击批准转发该子网'}
                                  onClick={async () => {
                                    const next = ok
                                      ? (n.approved_routes || []).filter((x) => x !== rt)
                                      : [...(n.approved_routes || []), rt];
                                    await api(`/api/v1/nodes/${n.id}/routes`, { method: 'PUT', body: JSON.stringify({ approved_routes: next }) });
                                    loadAll();
                                    notify(ok ? `已撤销子网 ${rt}` : `已批准转发子网 ${rt}`);
                                  }}
                                  className={`rounded border px-1.5 py-0.5 font-mono text-[10px] ${
                                    ok
                                      ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400'
                                      : 'border-amber-500/30 bg-amber-500/10 text-amber-700 dark:text-amber-400'
                                  }`}
                                >
                                  {ok ? '✓ ' : '待批 '}{rt}
                                </button>
                              );
                            })}
                          </div>
                        )}
                      </td>
                      <td className="py-3 pr-3">
                        <button onClick={() => copy(n.overlay_ip, n.overlay_ip)} className="inline-flex items-center gap-1 font-mono hover:text-primary">
                          {n.overlay_ip} <Copy className="h-3 w-3 opacity-50" />
                        </button>
                        {n.hostname && (
                          <div>
                            <button onClick={() => copy(n.hostname, n.hostname)} className="font-mono text-[10px] text-primary hover:underline">
                              {n.hostname}
                            </button>
                          </div>
                        )}
                        {n.direct_endpoints?.length > 0 && (
                          <div className="font-mono text-[10px] text-muted-foreground truncate max-w-[170px]" title={n.direct_endpoints.join(', ')}>
                            LAN: {n.direct_endpoints[0]}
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
                        <div className="text-[10px] font-mono">mode: {n.mode || 'auto'}</div>
                      </td>
                      <td className="py-3 text-right">
                        <div className="inline-flex items-center gap-1">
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
                            onClick={async () => {
                              await api(`/api/v1/nodes/${n.id}/jump-relay`, {
                                method: 'PUT',
                                body: JSON.stringify({ enabled: !n.relay_enabled }),
                              });
                              loadAll();
                              notify(n.relay_enabled ? `已关闭 ${n.name} 跳板模式` : `已为 ${n.name} 开启跳板模式`);
                            }}
                            title="允许该普通客户端节点一键作为两两节点之间的无状态中转跳板"
                            className={`rounded-md border px-2 py-1 ${
                              n.relay_active
                                ? 'border-emerald-500/40 bg-emerald-500/12 text-emerald-700 dark:text-emerald-400'
                                : n.relay_enabled
                                ? 'border-amber-500/40 bg-amber-500/12 text-amber-700 dark:text-amber-400'
                                : 'border-border hover:bg-muted'
                            }`}
                          >
                            {n.relay_active ? '跳板中' : n.relay_enabled ? '跳板待启' : '开跳板'}
                          </button>
                          <button
                            onClick={async () => {
                              await api(`/api/v1/nodes/${n.id}`, {
                                method: 'PUT',
                                body: JSON.stringify({ name: n.name, role: n.role, overlay_ip: n.overlay_ip, disabled: !n.disabled, expires_at: n.expires_at }),
                              });
                              loadAll();
                              notify(n.disabled ? '已重新启用设备' : '已禁用并断开设备');
                            }}
                            className="rounded-md border border-border px-2 py-1 hover:bg-muted"
                          >
                            {n.disabled ? '启用' : '禁用'}
                          </button>
                          {n.online && (
                            <button
                              title="立即踢下线"
                              onClick={async () => { await api(`/api/v1/nodes/${n.id}/kick`, { method: 'POST' }); loadAll(); notify('已踢下线'); }}
                              className="rounded-md border border-border p-1 text-amber-600 hover:bg-amber-500/10"
                            >
                              <UserX className="h-3.5 w-3.5" />
                            </button>
                          )}
                          <button
                            title="删除设备"
                            onClick={async () => {
                              if (!confirm(`确认删除设备 ${n.name} (${n.overlay_ip})？`)) return;
                              await api(`/api/v1/nodes/${n.id}`, { method: 'DELETE' });
                              loadAll();
                              notify('已删除设备');
                            }}
                            className="rounded-md border border-border p-1 text-red-600 hover:bg-red-500/10"
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                  {nodes.length === 0 && (
                    <tr><td colSpan={6} className="py-10 text-center text-muted-foreground">当前网络暂无设备，先到「成员与邀请」生成一个邀请码入网</td></tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {/* TOPOLOGY & PAIRWISE RELAY */}
        {tab === 'topology' && (
          <TopologyPanel
            networkId={activeNetID}
            topology={topology}
            onRefresh={loadAll}
            notify={notify}
          />
        )}

        {/* ACL RULES */}
        {tab === 'acl' && (
          <div className="space-y-4">
            <form
              onSubmit={async (e) => {
                e.preventDefault();
                try {
                  await api('/api/v1/acl', { method: 'POST', body: JSON.stringify({ ...newACL, network_id: activeNetID, enabled: true }) });
                  setNewACL({ ...newACL, name: '', note: '' });
                  loadAll();
                  notify('ACL 规则已下发，1 秒内热生效');
                } catch (err: any) { notify(err.message); }
              }}
              className="rounded-xl border border-border bg-card p-5"
            >
              <div className="mb-3">
                <h2 className="text-sm font-semibold">新增访问控制规则（ACL）</h2>
                <p className="text-xs text-muted-foreground">例：允许「visitors」分组访问目标设备「gpu-01」的 22,8888 端口；其余未放行流量默认拒绝</p>
              </div>
              <div className="grid gap-3 md:grid-cols-6">
                <input
                  required placeholder="规则名（如：访客访问 gpu-01 SSH）" value={newACL.name}
                  onChange={(e) => setNewACL({ ...newACL, name: e.target.value })}
                  className="rounded-lg border border-input bg-background px-2.5 py-1.5 text-xs md:col-span-2"
                />
                <select value={newACL.action} onChange={(e) => setNewACL({ ...newACL, action: e.target.value as any })} className="rounded-lg border border-input bg-background px-2 py-1.5 text-xs">
                  <option value="allow">允许 (ALLOW)</option>
                  <option value="deny">拒绝 (DENY)</option>
                </select>
                <select value={newACL.src_type} onChange={(e) => setNewACL({ ...newACL, src_type: e.target.value as any, src_id: '' })} className="rounded-lg border border-input bg-background px-2 py-1.5 text-xs">
                  <option value="group">来源: 分组</option>
                  <option value="user">来源: 用户</option>
                  <option value="node">来源: 设备</option>
                  <option value="all">来源: 全部</option>
                </select>
                {newACL.src_type !== 'all' ? (
                  <select value={newACL.src_id} onChange={(e) => setNewACL({ ...newACL, src_id: e.target.value })} className="rounded-lg border border-input bg-background px-2 py-1.5 text-xs md:col-span-2">
                    <option value="">选择来源...</option>
                    {newACL.src_type === 'group' && groups.map((g) => <option key={g.id} value={g.id}>{g.name}</option>)}
                    {newACL.src_type === 'user' && users.map((u) => <option key={u.id} value={u.id}>{u.display_name || u.username}</option>)}
                    {newACL.src_type === 'node' && nodes.map((n) => <option key={n.id} value={n.id}>{n.name} ({n.overlay_ip})</option>)}
                  </select>
                ) : <div className="md:col-span-2 flex items-center text-xs text-muted-foreground px-2">所有节点</div>}

                <select value={newACL.dst_type} onChange={(e) => setNewACL({ ...newACL, dst_type: e.target.value as any, dst_id: '' })} className="rounded-lg border border-input bg-background px-2 py-1.5 text-xs">
                  <option value="node">目标: 设备</option>
                  <option value="group">目标: 分组</option>
                  <option value="cidr">目标: 子网 CIDR</option>
                  <option value="all">目标: 全部</option>
                </select>
                {newACL.dst_type === 'cidr' ? (
                  <input
                    required
                    placeholder="目标私网 CIDR，如 192.168.1.0/24"
                    value={newACL.dst_id}
                    onChange={(e) => setNewACL({ ...newACL, dst_id: e.target.value })}
                    className="rounded-lg border border-input bg-background px-2.5 py-1.5 text-xs font-mono md:col-span-2"
                  />
                ) : newACL.dst_type !== 'all' ? (
                  <select value={newACL.dst_id} onChange={(e) => setNewACL({ ...newACL, dst_id: e.target.value })} className="rounded-lg border border-input bg-background px-2 py-1.5 text-xs md:col-span-2">
                    <option value="">选择目标...</option>
                    {newACL.dst_type === 'node' && nodes.map((n) => <option key={n.id} value={n.id}>{n.name} ({n.overlay_ip})</option>)}
                    {newACL.dst_type === 'group' && groups.map((g) => <option key={g.id} value={g.id}>{g.name}</option>)}
                  </select>
                ) : <div className="md:col-span-2 flex items-center text-xs text-muted-foreground px-2">全网所有设备</div>}

                <input placeholder="协议 (all/tcp/udp/icmp)" value={newACL.protocols} onChange={(e) => setNewACL({ ...newACL, protocols: e.target.value })} className="rounded-lg border border-input bg-background px-2.5 py-1.5 text-xs font-mono" />
                <input placeholder="端口 (* 或 22,8888)" value={newACL.ports} onChange={(e) => setNewACL({ ...newACL, ports: e.target.value })} className="rounded-lg border border-input bg-background px-2.5 py-1.5 text-xs font-mono" />
                <button type="submit" className="rounded-lg bg-primary px-3 py-1.5 text-xs font-medium text-primary-foreground">添加并热下发</button>
              </div>
            </form>

            <div className="rounded-xl border border-border bg-card p-5">
              <h2 className="text-sm font-semibold mb-3">生效中的权限规则（按优先级从低到高匹配）</h2>
              <div className="overflow-x-auto">
                <table className="w-full text-xs">
                  <thead>
                    <tr className="border-b border-border text-left text-muted-foreground">
                      <th className="py-2 pr-2">优先级</th>
                      <th className="py-2 pr-2">规则名称</th>
                      <th className="py-2 pr-2">动作</th>
                      <th className="py-2 pr-2">来源 → 目标</th>
                      <th className="py-2 pr-2">协议 / 端口</th>
                      <th className="py-2 text-right">状态 / 操作</th>
                    </tr>
                  </thead>
                  <tbody>
                    {rules.map((r) => (
                      <tr key={r.id} className="border-b border-border/60 last:border-0">
                        <td className="py-2.5 pr-2 font-mono text-muted-foreground">{r.priority}</td>
                        <td className="py-2.5 pr-2 font-medium">{r.name}</td>
                        <td className="py-2.5 pr-2">
                          {r.action === 'allow'
                            ? <span className="inline-flex items-center gap-1 rounded bg-emerald-500/12 px-2 py-0.5 text-emerald-700 dark:text-emerald-400"><ShieldCheck className="h-3 w-3" />ALLOW</span>
                            : <span className="inline-flex items-center gap-1 rounded bg-red-500/12 px-2 py-0.5 text-red-600 dark:text-red-400"><ShieldAlert className="h-3 w-3" />DENY</span>}
                        </td>
                        <td className="py-2.5 pr-2 font-mono">
                          {r.src_type}:{r.src_id || '*'} <span className="text-muted-foreground">→</span> {r.dst_type}:{r.dst_id || '*'}
                        </td>
                        <td className="py-2.5 pr-2 font-mono">{r.protocols} / {r.ports}</td>
                        <td className="py-2.5 text-right">
                          <div className="inline-flex items-center gap-1.5">
                            <button
                              onClick={async () => {
                                await api(`/api/v1/acl/${r.id}`, { method: 'PUT', body: JSON.stringify({ ...r, enabled: !r.enabled }) });
                                loadAll();
                                notify(r.enabled ? '已关闭规则并掐断违规连接' : '已启用规则');
                              }}
                              className={`rounded-md border px-2 py-1 ${r.enabled ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400' : 'border-border text-muted-foreground'}`}
                            >
                              {r.enabled ? '启用中' : '已暂停'}
                            </button>
                            <button
                              onClick={async () => { await api(`/api/v1/acl/${r.id}`, { method: 'DELETE' }); loadAll(); notify('规则已删除'); }}
                              className="rounded-md border border-border p-1 text-red-600 hover:bg-red-500/10"
                            >
                              <Trash2 className="h-3.5 w-3.5" />
                            </button>
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        )}

        {/* USERS, GROUPS & INVITES */}
        {tab === 'users' && (
          <div className="grid gap-4 lg:grid-cols-2">
            <div className="rounded-xl border border-border bg-card p-5 space-y-4">
              <div>
                <h2 className="text-sm font-semibold">一键生成入网邀请码（协作者 / 访客 / 新设备）</h2>
                <p className="text-xs text-muted-foreground">生成后直接发邀请码或展示二维码给 Android / 桌面端扫码入网</p>
              </div>
              <form
                onSubmit={async (e) => {
                  e.preventDefault();
                  try {
                    const inv = await api<InviteItem>('/api/v1/invites', {
                      method: 'POST',
                      body: JSON.stringify({ ...newInvite, network_id: activeNetID }),
                    });
                    loadAll();
                    setQrInvite(inv);
                    notify(`已生成邀请码 ${inv.code}`);
                  } catch (err: any) { notify(err.message); }
                }}
                className="grid grid-cols-2 gap-2.5"
              >
                <select value={newInvite.group_id} onChange={(e) => setNewInvite({ ...newInvite, group_id: e.target.value })} className="rounded-lg border border-input bg-background px-2.5 py-1.5 text-xs">
                  <option value="">不自动进组</option>
                  {groups.map((g) => <option key={g.id} value={g.id}>分组: {g.name}</option>)}
                </select>
                <select value={newInvite.role} onChange={(e) => setNewInvite({ ...newInvite, role: e.target.value })} className="rounded-lg border border-input bg-background px-2.5 py-1.5 text-xs">
                  <option value="visitor">角色: visitor（访客/协作者）</option>
                  <option value="server">角色: server（目标服务器）</option>
                  <option value="admin">角色: admin（管理员设备）</option>
                </select>
                <input placeholder="设备前缀（如 dev-）" value={newInvite.name_prefix} onChange={(e) => setNewInvite({ ...newInvite, name_prefix: e.target.value })} className="rounded-lg border border-input bg-background px-2.5 py-1.5 text-xs" />
                <input type="number" min={1} placeholder="可用次数" value={newInvite.max_uses} onChange={(e) => setNewInvite({ ...newInvite, max_uses: Number(e.target.value) || 1 })} className="rounded-lg border border-input bg-background px-2.5 py-1.5 text-xs" />
                <input type="number" min={0} placeholder="设备有效小时 (0=永久)" value={newInvite.node_ttl_hours} onChange={(e) => setNewInvite({ ...newInvite, node_ttl_hours: Number(e.target.value) || 0 })} className="rounded-lg border border-input bg-background px-2.5 py-1.5 text-xs" />
                <label className="flex items-center gap-1.5 text-xs text-muted-foreground px-1">
                  <input type="checkbox" checked={newInvite.auto_approve} onChange={(e) => setNewInvite({ ...newInvite, auto_approve: e.target.checked })} />
                  免审批直接放行
                </label>
                <button type="submit" className="col-span-2 rounded-lg bg-primary px-3 py-1.5 text-xs font-medium text-primary-foreground">生成邀请码 + 二维码</button>
              </form>

              <div className="space-y-2 pt-2">
                {invites.map((inv) => (
                  <div key={inv.id} className="flex items-center justify-between rounded-lg border border-border bg-muted/30 px-3 py-2 text-xs">
                    <div>
                      <span className="font-mono font-semibold">{inv.code}</span>
                      <span className="ml-2 text-muted-foreground">{inv.group_name || '无组'} · {inv.role} · 已用 {inv.used_count}/{inv.max_uses}</span>
                    </div>
                    <div className="flex items-center gap-1">
                      <button onClick={() => setQrInvite(inv)} className="rounded border border-border bg-card p-1 hover:bg-muted" title="查看二维码与命令"><QrCode className="h-3.5 w-3.5" /></button>
                      <button onClick={() => copy(inv.code, inv.code)} className="rounded border border-border bg-card p-1 hover:bg-muted"><Copy className="h-3.5 w-3.5" /></button>
                      <button onClick={async () => { await api(`/api/v1/invites/${inv.id}`, { method: 'DELETE' }); loadAll(); }} className="rounded border border-border bg-card p-1 text-red-600"><Trash2 className="h-3.5 w-3.5" /></button>
                    </div>
                  </div>
                ))}
              </div>
            </div>

            <div className="space-y-4">
              <div className="rounded-xl border border-border bg-card p-5 space-y-3">
                <h2 className="text-sm font-semibold">权限分组（Groups）</h2>
                <form
                  onSubmit={async (e) => {
                    e.preventDefault();
                    await api('/api/v1/groups', { method: 'POST', body: JSON.stringify(newGroup) });
                    setNewGroup({ name: '', description: '' });
                    loadAll();
                    notify('已创建分组');
                  }}
                  className="flex gap-2"
                >
                  <input required placeholder="新分组名（如 gpu-users）" value={newGroup.name} onChange={(e) => setNewGroup({ ...newGroup, name: e.target.value })} className="flex-1 rounded-lg border border-input bg-background px-2.5 py-1.5 text-xs" />
                  <input placeholder="备注" value={newGroup.description} onChange={(e) => setNewGroup({ ...newGroup, description: e.target.value })} className="flex-1 rounded-lg border border-input bg-background px-2.5 py-1.5 text-xs" />
                  <button type="submit" className="rounded-lg bg-primary px-3 py-1.5 text-xs text-primary-foreground">新增</button>
                </form>
                <div className="space-y-1.5">
                  {groups.map((g) => (
                    <div key={g.id} className="flex items-center justify-between rounded-lg border border-border px-3 py-2 text-xs">
                      <div><span className="font-medium">{g.name}</span> <span className="text-muted-foreground">({g.member_count} 人) · {g.description}</span></div>
                      {g.id !== 'grp-admins' && (
                        <button onClick={async () => { await api(`/api/v1/groups/${g.id}`, { method: 'DELETE' }); loadAll(); }} className="text-red-600 hover:underline">删除</button>
                      )}
                    </div>
                  ))}
                </div>
              </div>

              <div className="rounded-xl border border-border bg-card p-5 space-y-3">
                <h2 className="text-sm font-semibold">成员账号管理（{users.length}）</h2>
                <form
                  onSubmit={async (e) => {
                    e.preventDefault();
                    try {
                      await api('/api/v1/users', {
                        method: 'POST',
                        body: JSON.stringify({
                          username: newUser.username,
                          display_name: newUser.display_name,
                          email: newUser.email,
                          password: newUser.password,
                          role: newUser.role,
                          group_ids: newUser.group_id ? [newUser.group_id] : [],
                          note: newUser.note,
                        }),
                      });
                      setNewUser({ username: '', display_name: '', email: '', password: '', role: 'member', group_id: 'grp-visitors', note: '' });
                      loadAll();
                      notify('成员账号已创建，可直接登录自助门户');
                    } catch (err: any) { notify(err.message); }
                  }}
                  className="grid grid-cols-2 gap-2 text-xs pb-3 border-b border-border"
                >
                  <input required placeholder="用户名 (如 alice)" value={newUser.username} onChange={(e) => setNewUser({ ...newUser, username: e.target.value })} className="rounded-lg border border-input bg-background px-2.5 py-1.5" />
                  <input placeholder="显示名称" value={newUser.display_name} onChange={(e) => setNewUser({ ...newUser, display_name: e.target.value })} className="rounded-lg border border-input bg-background px-2.5 py-1.5" />
                  <input type="password" placeholder="初始密码（>=6位，允许登录门户）" value={newUser.password} onChange={(e) => setNewUser({ ...newUser, password: e.target.value })} className="rounded-lg border border-input bg-background px-2.5 py-1.5" />
                  <select value={newUser.role} onChange={(e) => setNewUser({ ...newUser, role: e.target.value })} className="rounded-lg border border-input bg-background px-2 py-1.5">
                    <option value="member">member（自助门户成员）</option>
                    {isOwner && <option value="admin">admin（管理员）</option>}
                    {isOwner && <option value="owner">owner（所有者）</option>}
                  </select>
                  <select value={newUser.group_id} onChange={(e) => setNewUser({ ...newUser, group_id: e.target.value })} className="rounded-lg border border-input bg-background px-2 py-1.5">
                    <option value="">不自动进组</option>
                    {groups.map((g) => <option key={g.id} value={g.id}>分组: {g.name}</option>)}
                  </select>
                  <button type="submit" className="rounded-lg bg-primary px-3 py-1.5 font-medium text-primary-foreground">创建账号</button>
                </form>
                <div className="space-y-1.5">
                  {users.map((u) => (
                    <div key={u.id} className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border px-3 py-2 text-xs">
                      <div>
                        <span className="font-medium">{u.display_name || u.username}</span>
                        <span className="ml-1.5 font-mono text-muted-foreground">@{u.username}</span>
                        <span className="ml-2 rounded bg-muted px-1.5 py-0.5 font-mono text-[10px]">{u.role}</span>
                        {u.oidc_provider && <span className="ml-1 rounded bg-indigo-500/10 px-1.5 py-0.5 text-[10px] text-indigo-600">{u.oidc_provider}</span>}
                        {u.group_names?.length > 0 && <span className="ml-2 text-muted-foreground">[{u.group_names.join(', ')}]</span>}
                      </div>
                      <div className="flex items-center gap-2">
                        <button
                          onClick={async () => {
                            const pw = prompt(`为 ${u.username} 设置新登录密码（至少 6 位）：`);
                            if (!pw) return;
                            try {
                              await api(`/api/v1/users/${u.id}/password`, { method: 'PUT', body: JSON.stringify({ password: pw }) });
                              loadAll();
                              notify(`已重置 ${u.username} 密码`);
                            } catch (err: any) { notify(err.message); }
                          }}
                          className="text-primary hover:underline"
                        >
                          设密码
                        </button>
                        {u.id !== 'usr-admin' && (
                          <button onClick={async () => { await api(`/api/v1/users/${u.id}`, { method: 'DELETE' }); loadAll(); }} className="text-red-600 hover:underline">删除</button>
                        )}
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          </div>
        )}

        {/* FLOW AUDIT */}
        {tab === 'flows' && (
          <div className="rounded-xl border border-border bg-card p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h2 className="text-sm font-semibold">实时连接与历史审计（谁连了谁）</h2>
                <p className="text-xs text-muted-foreground">展示每条 L3/L4 连接的源设备、目标端口、实际路径（直连 / 边缘中继 / 备用中继）、命中 ACL 规则与流量</p>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <div className="inline-flex rounded-lg border border-border bg-muted p-0.5 text-xs">
                  {(['all', 'active', 'blocked'] as const).map((k) => (
                    <button key={k} onClick={() => setFlowFilter(k)} className={`rounded-md px-2.5 py-1 ${flowFilter === k ? 'bg-card font-medium shadow-2xs' : 'text-muted-foreground'}`}>
                      {k === 'all' ? '全部' : k === 'active' ? '仅活跃中' : '仅已拦截'}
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
                    <th className="py-2 pr-2">来源设备 (IP)</th>
                    <th className="py-2 pr-2">目标设备 (IP:端口)</th>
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
                        {f.action === 'blocked'
                          ? <span className="rounded bg-red-500/12 px-1.5 py-0.5 text-red-600 dark:text-red-400 font-medium">已拦截</span>
                          : f.active
                            ? <span className="rounded bg-emerald-500/12 px-1.5 py-0.5 text-emerald-600 dark:text-emerald-400 font-medium">活跃中</span>
                            : <span className="rounded bg-muted px-1.5 py-0.5 text-muted-foreground">已结束</span>}
                      </td>
                      <td className="py-2.5 pr-2"><span className="font-medium">{f.src_name}</span> <span className="font-mono text-muted-foreground">{f.src_ip}</span></td>
                      <td className="py-2.5 pr-2"><span className="font-medium">{f.dst_name}</span> <span className="font-mono">{f.dst_ip}:{f.dst_port}</span></td>
                      <td className="py-2.5 pr-2 font-mono uppercase">{f.protocol}</td>
                      <td className="py-2.5 pr-2"><PathBadge path={f.path_type} /></td>
                      <td className="py-2.5 pr-2 text-muted-foreground">{f.rule_name}</td>
                      <td className="py-2.5 pr-2 font-mono">{fmtBytes(f.bytes_tx)} / {fmtBytes(f.bytes_rx)}</td>
                      <td className="py-2.5 text-muted-foreground">{fmtTime(f.last_seen)}</td>
                    </tr>
                  ))}
                  {flows.length === 0 && (
                    <tr><td colSpan={8} className="py-10 text-center text-muted-foreground">暂无匹配的连接审计记录</td></tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {/* RELAYS */}
        {tab === 'relays' && (
          <div className="space-y-4">
            <div className="rounded-xl border border-border bg-card p-5">
              <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
                <div>
                  <h2 className="text-sm font-semibold">中继共享密钥（部署独立无状态中继节点用）</h2>
                  <p className="text-xs text-muted-foreground">边缘中继节点无需数据库，也不依赖公网域名（端口 31443 采用自签 TLS 证书 SHA-256 指纹固定）</p>
                </div>
                <div className="flex items-center gap-2">
                  <code className="rounded-md border border-border bg-muted px-2.5 py-1 font-mono text-xs">
                    {showSecret ? relaySecret : '••••••••••••••••••••••••••••••••'}
                  </code>
                  <button onClick={() => setShowSecret((s) => !s)} className="rounded-md border border-border p-1.5 hover:bg-muted">
                    {showSecret ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
                  </button>
                  <button onClick={() => copy(relaySecret, '中继密钥')} className="rounded-md border border-border px-2.5 py-1 text-xs hover:bg-muted">复制</button>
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
                <input required placeholder="中继名称" value={newRelay.name} onChange={(e) => setNewRelay({ ...newRelay, name: e.target.value })} className="rounded-lg border border-input bg-background px-2.5 py-1.5 text-xs" />
                <select value={newRelay.region} onChange={(e) => setNewRelay({ ...newRelay, region: e.target.value as any, priority: e.target.value === 'lan' ? 10 : e.target.value === 'edge' ? 50 : 90 })} className="rounded-lg border border-input bg-background px-2 py-1.5 text-xs">
                  <option value="lan">lan (内网中继 P10)</option>
                  <option value="edge">edge (边缘主力中继 P50)</option>
                  <option value="fallback">fallback (控制面/备用中继 P90)</option>
                </select>
                <input placeholder="UDP 地址 (ip:31820)" value={newRelay.udp_addr} onChange={(e) => setNewRelay({ ...newRelay, udp_addr: e.target.value })} className="rounded-lg border border-input bg-background px-2.5 py-1.5 text-xs font-mono" />
                <input placeholder="WSS URL (wss://ip:31443/ws/relay)" value={newRelay.wss_url} onChange={(e) => setNewRelay({ ...newRelay, wss_url: e.target.value })} className="rounded-lg border border-input bg-background px-2.5 py-1.5 text-xs font-mono" />
                <input placeholder="TLS SHA-256 指纹 (自签证书)" value={newRelay.cert_sha256} onChange={(e) => setNewRelay({ ...newRelay, cert_sha256: e.target.value })} className="rounded-lg border border-input bg-background px-2.5 py-1.5 text-xs font-mono" />
                <button type="submit" className="rounded-lg bg-primary px-3 py-1.5 text-xs font-medium text-primary-foreground">添加中继</button>
              </form>
            </div>

            <div className="rounded-xl border border-border bg-card p-5">
              <h2 className="text-sm font-semibold mb-3">已配置中继（按优先级排序）</h2>
              <div className="space-y-2">
                {relays.map((r) => (
                  <div key={r.id} className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border px-3.5 py-2.5 text-xs">
                    <div className="space-y-0.5">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className={`h-2 w-2 rounded-full ${r.online ? 'bg-emerald-500' : 'bg-zinc-300 dark:bg-zinc-600'}`} title={r.online ? '在线' : '未探测到在线'} />
                        <span className="font-semibold">{r.name}</span>
                        <span className="rounded bg-muted px-1.5 py-0.5 font-mono text-[10px]">{r.region} · P{r.priority}</span>
                        {r.version ? (
                          <span className="rounded bg-primary/10 px-1.5 py-0.5 font-mono text-[10px] text-primary">
                            v{r.version.replace(/^v/i, '')}
                          </span>
                        ) : (
                          <span className="rounded bg-muted px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground">
                            版本未知
                          </span>
                        )}
                        {isVersionOutdated(r.version, updateInfo?.latest_version || overview?.version) && (
                          <span className="rounded bg-amber-500/15 px-1.5 py-0.5 text-[10px] text-amber-700 dark:text-amber-400">
                            可更新
                          </span>
                        )}
                        {r.online && (
                          <span className="text-[10px] text-muted-foreground">
                            {r.source === 'builtin' ? '内置' : r.source === 'node-jump' ? '节点跳板' : r.source === 'client' ? '节点上报在线' : '直探在线'}
                            {typeof r.active_peers === 'number' && r.active_peers > 0 ? ` · ${r.active_peers} 连接` : ''}
                            {typeof r.avg_rtt_ms === 'number' && r.avg_rtt_ms > 0.2 ? ` · ${r.avg_rtt_ms.toFixed(1)} ms` : ''}
                            {typeof r.relayed_bytes === 'number' && r.relayed_bytes > 0 ? ` · ${fmtBytes(r.relayed_bytes)}` : ''}
                          </span>
                        )}
                      </div>
                      <div className="font-mono text-muted-foreground">
                        {r.udp_addr ? `UDP: ${r.udp_addr}` : ''} {r.wss_url ? ` · WSS: ${r.wss_url}` : ''} {r.cert_sha256 ? ` · Pin: ${r.cert_sha256.slice(0, 12)}…` : ''}
                      </div>
                    </div>
                    {r.node_id ? (
                      <button
                        onClick={() => setTab('topology')}
                        className="rounded border border-border px-2 py-1 text-[11px] hover:bg-muted"
                      >
                        管理跳板
                      </button>
                    ) : (
                      <button onClick={async () => { await api(`/api/v1/relays/${r.id}`, { method: 'DELETE' }); loadAll(); notify('已删除中继'); }} className="rounded border border-border p-1 text-red-600 hover:bg-red-500/10">
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    )}
                  </div>
                ))}
              </div>
            </div>
          </div>
        )}

        {/* CUSTOM PRIVATE CIDR NETWORKS */}
        {tab === 'networks' && (
          <div className="grid gap-4 lg:grid-cols-2">
            <div className="rounded-xl border border-border bg-card p-5 space-y-4">
              <div>
                <h2 className="text-sm font-semibold">创建自定义私有网段（RFC 1918 / CGNAT）</h2>
                <p className="text-xs text-muted-foreground">支持任意合法私有保留地址段（10.0.0.0/8、172.16.0.0/12、192.168.0.0/16、100.64.0.0/10，前缀 /16–/29）</p>
              </div>
              <div className="flex flex-wrap gap-1.5">
                {cidrPresets.map((p) => (
                  <button
                    key={p.cidr}
                    type="button"
                    onClick={() => setNewNet({ ...newNet, cidr: p.cidr })}
                    className={`rounded-lg border px-2.5 py-1 text-xs font-mono ${newNet.cidr === p.cidr ? 'border-primary bg-primary text-primary-foreground' : 'border-border bg-muted/40 hover:bg-muted'}`}
                  >
                    {p.label}
                  </button>
                ))}
              </div>
              <form
                onSubmit={async (e) => {
                  e.preventDefault();
                  try {
                    const n = await api<Network>('/api/v1/networks', { method: 'POST', body: JSON.stringify(newNet) });
                    setNewNet({ name: '', cidr: '10.66.0.0/24', default_action: 'deny', description: '' });
                    setActiveNetID(n.id);
                    loadAll();
                    notify(`已创建网络 ${n.name} (${n.cidr})`);
                  } catch (err: any) { notify(err.message); }
                }}
                className="space-y-3"
              >
                <div className="grid grid-cols-2 gap-2.5">
                  <input required placeholder="网络名称（如 研发测试网）" value={newNet.name} onChange={(e) => setNewNet({ ...newNet, name: e.target.value })} className="rounded-lg border border-input bg-background px-2.5 py-1.5 text-xs" />
                  <input required placeholder="自定义 CIDR，如 10.8.0.0/24" value={newNet.cidr} onChange={(e) => setNewNet({ ...newNet, cidr: e.target.value })} className="rounded-lg border border-input bg-background px-2.5 py-1.5 text-xs font-mono" />
                </div>
                {cidrCheck && (
                  <div className={`rounded-lg border p-2.5 text-xs ${cidrCheck.valid ? 'border-emerald-500/30 bg-emerald-500/8' : 'border-red-500/30 bg-red-500/8 text-red-600'}`}>
                    {cidrCheck.valid && cidrCheck.info ? (
                      <div className="space-y-1">
                        <div className="flex items-center gap-1.5 font-medium text-emerald-700 dark:text-emerald-400">
                          <Check className="h-3.5 w-3.5" />
                          有效私网段 ({cidrCheck.info.range_class}) · 可用范围 {cidrCheck.info.first_host} – {cidrCheck.info.last_host}（共 {cidrCheck.info.usable_hosts} 个主机）
                        </div>
                        {cidrCheck.info.warning && (
                          <div className="flex items-center gap-1.5 text-amber-700 dark:text-amber-400">
                            <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
                            <span>{cidrCheck.info.warning}</span>
                          </div>
                        )}
                      </div>
                    ) : (
                      <span>{cidrCheck.error}</span>
                    )}
                  </div>
                )}
                <div className="grid grid-cols-2 gap-2.5">
                  <select value={newNet.default_action} onChange={(e) => setNewNet({ ...newNet, default_action: e.target.value as any })} className="rounded-lg border border-input bg-background px-2.5 py-1.5 text-xs">
                    <option value="deny">默认策略: 零信任拒绝 (推荐)</option>
                    <option value="allow">默认策略: 全网互通</option>
                  </select>
                  <input placeholder="说明（选填）" value={newNet.description} onChange={(e) => setNewNet({ ...newNet, description: e.target.value })} className="rounded-lg border border-input bg-background px-2.5 py-1.5 text-xs" />
                </div>
                <button type="submit" disabled={cidrCheck !== null && !cidrCheck.valid} className="rounded-lg bg-primary px-4 py-1.5 text-xs font-medium text-primary-foreground disabled:opacity-40">
                  创建网络
                </button>
              </form>
            </div>

            <div className="rounded-xl border border-border bg-card p-5 space-y-3">
              <h2 className="text-sm font-semibold">已有网络与在线调整 CIDR</h2>
              {networks.map((n) => (
                <div key={n.id} className="rounded-lg border border-border p-3.5 text-xs space-y-2">
                  <div className="flex items-center justify-between">
                    <div>
                      <span className="font-semibold">{n.name}</span>
                      <span className="ml-2 rounded bg-muted px-1.5 py-0.5 font-mono">{n.cidr}</span>
                      <span className="ml-2 text-muted-foreground">{n.online_count}/{n.node_count} 在线</span>
                    </div>
                    <div className="flex items-center gap-1.5">
                      <button
                        onClick={() => setEditNet({ id: n.id, name: n.name, cidr: n.cidr, default_action: n.default_action, description: n.description, remap_nodes: true })}
                        className="rounded border border-border px-2 py-1 hover:bg-muted"
                      >
                        修改 CIDR
                      </button>
                      {n.id !== 'net-default' && (
                        <button onClick={async () => { await api(`/api/v1/networks/${n.id}`, { method: 'DELETE' }); loadAll(); }} className="rounded border border-border p-1 text-red-600"><Trash2 className="h-3.5 w-3.5" /></button>
                      )}
                    </div>
                  </div>
                  {n.warning && <div className="text-amber-600 dark:text-amber-400">⚠ {n.warning}</div>}
                </div>
              ))}

              {editNet && (
                <form
                  onSubmit={async (e) => {
                    e.preventDefault();
                    try {
                      await api(`/api/v1/networks/${editNet.id}`, { method: 'PUT', body: JSON.stringify(editNet) });
                      setEditNet(null);
                      loadAll();
                      notify('网络网段已更新并实时推送至全部节点');
                    } catch (err: any) { notify(err.message); }
                  }}
                  className="rounded-lg border border-primary/40 bg-muted/30 p-3.5 space-y-2.5 text-xs"
                >
                  <div className="font-semibold">编辑网络：{editNet.name}</div>
                  <div className="grid grid-cols-2 gap-2">
                    <input value={editNet.name} onChange={(e) => setEditNet({ ...editNet, name: e.target.value })} className="rounded border border-input bg-background px-2 py-1" />
                    <input value={editNet.cidr} onChange={(e) => setEditNet({ ...editNet, cidr: e.target.value })} className="rounded border border-input bg-background px-2 py-1 font-mono" />
                  </div>
                  <label className="flex items-center gap-2 text-muted-foreground">
                    <input type="checkbox" checked={editNet.remap_nodes} onChange={(e) => setEditNet({ ...editNet, remap_nodes: e.target.checked })} />
                    变更网段时自动按新 CIDR 重新分配已有节点的覆盖 IP 并实时下发
                  </label>
                  <div className="flex gap-2">
                    <button type="submit" className="rounded bg-primary px-3 py-1 text-primary-foreground">保存并推送</button>
                    <button type="button" onClick={() => setEditNet(null)} className="rounded border border-border px-3 py-1">取消</button>
                  </div>
                </form>
              )}
            </div>
          </div>
        )}

        {/* ADMIN OPERATION AUDIT LOG */}
        {tab === 'audit' && (
          <div className="rounded-xl border border-border bg-card p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h2 className="text-sm font-semibold">管理与安全操作审计日志</h2>
                <p className="text-xs text-muted-foreground">记录登录/防爆破限流、OIDC 认证、设备审批、子网路由授权、ACL 与用户变更</p>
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
                      <td className="py-2 pr-2 font-medium">{a.actor_name} <span className="text-[10px] font-mono text-muted-foreground">{a.actor_role}</span></td>
                      <td className="py-2 pr-2 font-mono">{a.action}</td>
                      <td className="py-2 pr-2 font-mono text-muted-foreground">{a.target_type}:{a.target_id}</td>
                      <td className="py-2 pr-2 text-muted-foreground">{a.detail || '—'}</td>
                      <td className="py-2 font-mono text-muted-foreground">{a.remote_ip || '—'}</td>
                    </tr>
                  ))}
                  {auditLogs.length === 0 && (
                    <tr><td colSpan={6} className="py-10 text-center text-muted-foreground">暂无操作审计记录</td></tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {/* SETTINGS */}
        {tab === 'settings' && (
          <div className="grid gap-4 lg:grid-cols-2">
            <div className="rounded-xl border border-border bg-card p-5 space-y-4">
              <h2 className="text-sm font-semibold">控制面与安全设置</h2>
              <form
                onSubmit={async (e) => {
                  e.preventDefault();
                  try {
                    await api('/api/v1/settings', {
                      method: 'PUT',
                      body: JSON.stringify({
                        new_password: newPwd,
                        audit_retention_days: retDays,
                        host_domain: hostDomain,
                        require_device_approval: requireApproval,
                      }),
                    });
                    setNewPwd('');
                    loadAll();
                    notify('控制面设置已保存');
                  } catch (err: any) { notify(err.message); }
                }}
                className="space-y-3 text-xs"
              >
                <div>
                  <label className="block text-muted-foreground mb-1">修改当前账号密码（留空则不改）</label>
                  <input type="password" value={newPwd} onChange={(e) => setNewPwd(e.target.value)} placeholder="至少 6 位" className="w-full rounded-lg border border-input bg-background px-3 py-2" />
                </div>
                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label className="block text-muted-foreground mb-1">零冲突 hosts 域名后缀</label>
                    <input value={hostDomain} onChange={(e) => setHostDomain(e.target.value)} placeholder="pg（生成 node.pg）" className="w-full rounded-lg border border-input bg-background px-3 py-2 font-mono" />
                  </div>
                  <div>
                    <label className="block text-muted-foreground mb-1">审计日志保留天数</label>
                    <input type="number" min={1} max={365} value={retDays} onChange={(e) => setRetDays(Number(e.target.value) || 30)} className="w-full rounded-lg border border-input bg-background px-3 py-2 font-mono" />
                  </div>
                </div>
                <label className="flex items-center gap-2 rounded-lg border border-border bg-muted/30 px-3 py-2.5">
                  <input type="checkbox" checked={requireApproval} onChange={(e) => setRequireApproval(e.target.checked)} />
                  <span>开启「新设备入网需管理员审批」（非管理员设备入网后隔离，批准后 1 秒恢复互通）</span>
                </label>
                <button type="submit" className="rounded-lg bg-primary px-4 py-2 font-medium text-primary-foreground">保存基础设置</button>
              </form>
            </div>

            <div className="rounded-xl border border-border bg-card p-5 space-y-4">
              <div>
                <h2 className="text-sm font-semibold">OIDC / GitHub 单点登录（SSO）</h2>
                <p className="text-xs text-muted-foreground">回调地址：<code className="font-mono">{publicURL}/api/v1/auth/oidc/callback</code></p>
              </div>
              <form
                onSubmit={async (e) => {
                  e.preventDefault();
                  try {
                    await api('/api/v1/settings', { method: 'PUT', body: JSON.stringify({ oidc: oidcCfg }) });
                    setOidcCfg((c) => ({ ...c, client_secret: '' }));
                    loadAll();
                    notify('OIDC / GitHub 配置已保存');
                  } catch (err: any) { notify(err.message); }
                }}
                className="space-y-2.5 text-xs"
              >
                <label className="flex items-center gap-2">
                  <input type="checkbox" checked={oidcCfg.enabled} onChange={(e) => setOidcCfg({ ...oidcCfg, enabled: e.target.checked })} />
                  <span>启用 OIDC / GitHub 登录</span>
                </label>
                <div className="grid grid-cols-2 gap-2.5">
                  <select value={oidcCfg.provider} onChange={(e) => setOidcCfg({ ...oidcCfg, provider: e.target.value as any, display_name: e.target.value === 'github' ? 'GitHub' : 'OIDC SSO' })} className="rounded-lg border border-input bg-background px-2.5 py-2">
                    <option value="github">GitHub OAuth App</option>
                    <option value="oidc">通用 OIDC Provider</option>
                  </select>
                  <input placeholder="按钮显示名称" value={oidcCfg.display_name} onChange={(e) => setOidcCfg({ ...oidcCfg, display_name: e.target.value })} className="rounded-lg border border-input bg-background px-2.5 py-2" />
                </div>
                {oidcCfg.provider === 'oidc' && (
                  <input placeholder="Issuer URL (如 https://accounts.google.com)" value={oidcCfg.issuer_url} onChange={(e) => setOidcCfg({ ...oidcCfg, issuer_url: e.target.value })} className="w-full rounded-lg border border-input bg-background px-2.5 py-2 font-mono" />
                )}
                <div className="grid grid-cols-2 gap-2.5">
                  <input placeholder="Client ID" value={oidcCfg.client_id} onChange={(e) => setOidcCfg({ ...oidcCfg, client_id: e.target.value })} className="rounded-lg border border-input bg-background px-2.5 py-2 font-mono" />
                  <input type="password" placeholder={oidcCfg.has_client_secret ? '已配置（留空不改）' : 'Client Secret'} value={oidcCfg.client_secret || ''} onChange={(e) => setOidcCfg({ ...oidcCfg, client_secret: e.target.value })} className="rounded-lg border border-input bg-background px-2.5 py-2 font-mono" />
                </div>
                <div className="grid grid-cols-2 gap-2.5">
                  <input placeholder="允许的邮箱域名（逗号分隔，留空不限）" value={oidcCfg.allowed_domains} onChange={(e) => setOidcCfg({ ...oidcCfg, allowed_domains: e.target.value })} className="rounded-lg border border-input bg-background px-2.5 py-2" />
                  <select value={oidcCfg.default_group_id} onChange={(e) => setOidcCfg({ ...oidcCfg, default_group_id: e.target.value })} className="rounded-lg border border-input bg-background px-2.5 py-2">
                    {groups.map((g) => <option key={g.id} value={g.id}>默认分组: {g.name}</option>)}
                  </select>
                </div>
                <label className="flex items-center gap-2 text-muted-foreground">
                  <input type="checkbox" checked={oidcCfg.auto_create_member} onChange={(e) => setOidcCfg({ ...oidcCfg, auto_create_member: e.target.checked })} />
                  <span>首次 SSO 登录时自动创建 member 账号</span>
                </label>
                <button type="submit" disabled={!isOwner} className="rounded-lg bg-primary px-4 py-2 font-medium text-primary-foreground disabled:opacity-40">
                  {isOwner ? '保存 SSO 配置' : '仅 Owner 可修改 SSO'}
                </button>
              </form>
            </div>
          </div>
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

      <QRCodeModal invite={qrInvite} publicURL={publicURL} onClose={() => setQrInvite(null)} />
      <CommandPalette open={cmdOpen} onClose={() => setCmdOpen(false)} onNavigate={setTab} nodes={nodes} />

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
