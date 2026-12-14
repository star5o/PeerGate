import React, { useCallback, useEffect, useState } from 'react';
import { Copy, KeyRound, Laptop, LogOut, Moon, Plus, QrCode, RefreshCw, Shield, Sun, Trash2 } from 'lucide-react';
import { api, FlowEvent, fmtBytes, fmtTime, InviteItem, Network, NodeItem, UserItem } from '../api';
import { QRCodeModal } from './QRCodeModal';

interface PermittedPeer {
  node_id: string;
  name: string;
  hostname?: string;
  overlay_ip: string;
  approved_routes?: string[];
  online: boolean;
  os: string;
  role: string;
  allowed_ports?: string;
}

interface Props {
  user: UserItem;
  dark: boolean;
  onToggleTheme: () => void;
  onLogout: () => void;
}

export function MemberPortal({ user, dark, onToggleTheme, onLogout }: Props) {
  const [netID, setNetID] = useState('net-default');
  const [networks, setNetworks] = useState<Network[]>([]);
  const [myNodes, setMyNodes] = useState<NodeItem[]>([]);
  const [peers, setPeers] = useState<PermittedPeer[]>([]);
  const [myInvites, setMyInvites] = useState<InviteItem[]>([]);
  const [myFlows, setMyFlows] = useState<FlowEvent[]>([]);
  const [publicURL, setPublicURL] = useState(() => (typeof window !== 'undefined' ? window.location.origin : ''));
  const [requireApproval, setRequireApproval] = useState(false);
  const [qrInvite, setQrInvite] = useState<InviteItem | null>(null);
  const [prefix, setPrefix] = useState('');
  const [curPwd, setCurPwd] = useState('');
  const [newPwd, setNewPwd] = useState('');
  const [toast, setToast] = useState('');

  const notify = (msg: string) => {
    setToast(msg);
    setTimeout(() => setToast((cur) => (cur === msg ? '' : cur)), 2600);
  };

  const load = useCallback(async () => {
    try {
      const d = await api(`/api/v1/me/portal?network_id=${encodeURIComponent(netID)}`);
      setNetworks(d.networks || []);
      if (d.network_id && d.network_id !== netID) setNetID(d.network_id);
      if (d.public_url) setPublicURL(d.public_url);
      setRequireApproval(Boolean(d.require_device_approval));
      setMyNodes(d.my_nodes || []);
      setPeers(d.permitted_peers || []);
      setMyInvites(d.my_invites || []);
      setMyFlows(d.my_flows || []);
    } catch (e: any) {
      notify(e.message || '加载失败');
    }
  }, [netID]);

  useEffect(() => {
    load();
    const t = setInterval(load, 6000);
    return () => clearInterval(t);
  }, [load]);

  const copy = (text: string, label = text) => {
    navigator.clipboard?.writeText(text);
    notify(`已复制 ${label}`);
  };

  return (
    <div className="min-h-screen bg-background text-foreground">
      <div className="mx-auto max-w-5xl px-4 py-8 space-y-6">
        <header className="flex flex-wrap items-center justify-between gap-3 border-b border-border pb-4">
          <div className="flex items-center gap-3">
            <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-primary text-primary-foreground">
              <Shield className="h-5 w-5" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <span className="text-sm font-semibold">PeerGate 成员自助门户</span>
                <span className="rounded bg-muted px-1.5 py-0.5 text-[11px] font-mono text-muted-foreground">
                  {user.display_name || user.username} ({user.role})
                </span>
              </div>
              <p className="text-xs text-muted-foreground">
                分组：{user.group_names?.length ? user.group_names.join(', ') : '默认成员'}
                {requireApproval ? ' · 新设备入网需管理员审批' : ''}
              </p>
            </div>
          </div>
          <div className="flex items-center gap-2">
            {networks.length > 1 && (
              <select value={netID} onChange={(e) => setNetID(e.target.value)} className="rounded-lg border border-border bg-card px-2.5 py-1.5 text-xs">
                {networks.map((n) => <option key={n.id} value={n.id}>{n.name} ({n.cidr})</option>)}
              </select>
            )}
            <button onClick={load} className="inline-flex items-center gap-1 rounded-lg border border-border bg-card px-2.5 py-1.5 text-xs hover:bg-muted">
              <RefreshCw className="h-3.5 w-3.5" /> 刷新
            </button>
            <button onClick={onToggleTheme} className="rounded-lg border border-border bg-card p-1.5 hover:bg-muted">
              {dark ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
            </button>
            <button onClick={onLogout} className="inline-flex items-center gap-1 rounded-lg border border-border bg-card px-2.5 py-1.5 text-xs text-red-600 hover:bg-red-500/10">
              <LogOut className="h-3.5 w-3.5" /> 退出
            </button>
          </div>
        </header>

        {/* My Devices + Self-service Invite */}
        <div className="grid gap-4 lg:grid-cols-3">
          <div className="rounded-xl border border-border bg-card p-5 lg:col-span-2 space-y-3">
            <div className="flex items-center justify-between">
              <div>
                <h2 className="text-sm font-semibold flex items-center gap-1.5"><Laptop className="h-4 w-4" /> 我的设备（{myNodes.length}）</h2>
                <p className="text-xs text-muted-foreground">可随时查看自己名下的在线设备，或解绑不再使用的旧电脑/手机</p>
              </div>
            </div>
            <div className="space-y-2">
              {myNodes.map((n) => (
                <div key={n.id} className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border px-3.5 py-2.5 text-xs">
                  <div>
                    <div className="flex items-center gap-2">
                      <span className={`h-2 w-2 rounded-full ${n.online ? 'bg-emerald-500' : 'bg-zinc-400'}`} />
                      <span className="font-semibold">{n.name}</span>
                      {!n.approved && <span className="rounded bg-amber-500/15 px-1.5 py-0.5 text-[10px] text-amber-600">待管理员审批</span>}
                      {n.disabled && <span className="rounded bg-red-500/15 px-1.5 py-0.5 text-[10px] text-red-600">已禁用</span>}
                    </div>
                    <div className="mt-1 flex flex-wrap items-center gap-2 font-mono text-[11px] text-muted-foreground">
                      <button onClick={() => copy(n.overlay_ip)} className="hover:text-foreground">{n.overlay_ip}</button>
                      {n.hostname && <button onClick={() => copy(n.hostname)} className="hover:text-foreground">· {n.hostname}</button>}
                      <span>· {n.os || '—'} · {n.primary_path}</span>
                    </div>
                  </div>
                  <div className="flex items-center gap-1.5">
                    <button
                      onClick={async () => {
                        const next = prompt('输入新的设备名称：', n.name);
                        if (!next || next.trim() === n.name) return;
                        await api(`/api/v1/me/nodes/${n.id}`, { method: 'PUT', body: JSON.stringify({ name: next.trim() }) });
                        load();
                        notify('设备名已更新');
                      }}
                      className="rounded border border-border px-2 py-1 hover:bg-muted"
                    >
                      改名
                    </button>
                    <button
                      onClick={async () => {
                        if (!confirm(`确认解绑并删除设备 ${n.name} (${n.overlay_ip})？`)) return;
                        await api(`/api/v1/me/nodes/${n.id}`, { method: 'DELETE' });
                        load();
                        notify('设备已解绑');
                      }}
                      className="rounded border border-border p-1 text-red-600 hover:bg-red-500/10"
                      title="解绑设备"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </div>
                </div>
              ))}
              {myNodes.length === 0 && (
                <div className="py-8 text-center text-xs text-muted-foreground">名下暂无设备，请在右侧生成个人入网邀请码添加新设备</div>
              )}
            </div>
          </div>

          <div className="rounded-xl border border-border bg-card p-5 space-y-3">
            <div>
              <h2 className="text-sm font-semibold">自助接入新设备</h2>
              <p className="text-xs text-muted-foreground">生成仅绑定您个人账号的一次性邀请码与二维码</p>
            </div>
            <div className="space-y-2 text-xs">
              <input
                value={prefix}
                onChange={(e) => setPrefix(e.target.value)}
                placeholder="设备名前缀（选填，如 laptop）"
                className="w-full rounded-lg border border-input bg-background px-2.5 py-1.5"
              />
              <button
                onClick={async () => {
                  try {
                    const inv = await api<InviteItem>('/api/v1/me/invites', {
                      method: 'POST',
                      body: JSON.stringify({ network_id: netID, name_prefix: prefix }),
                    });
                    setPrefix('');
                    setQrInvite(inv);
                    load();
                    notify(`已生成个人邀请码 ${inv.code}`);
                  } catch (e: any) { notify(e.message); }
                }}
                className="w-full inline-flex items-center justify-center gap-1.5 rounded-lg bg-primary px-3 py-2 font-medium text-primary-foreground"
              >
                <Plus className="h-3.5 w-3.5" /> 生成我的设备邀请码
              </button>
            </div>
            {myInvites.length > 0 && (
              <div className="space-y-1.5 pt-2 border-t border-border">
                <div className="text-[11px] text-muted-foreground">我生成的邀请码</div>
                {myInvites.slice(0, 5).map((inv) => (
                  <div key={inv.id} className="flex items-center justify-between rounded border border-border bg-muted/30 px-2.5 py-1.5 text-xs">
                    <span className="font-mono">{inv.code} <span className="text-muted-foreground">({inv.used_count}/{inv.max_uses})</span></span>
                    <div className="flex items-center gap-1">
                      <button onClick={() => setQrInvite(inv)} className="p-1 hover:bg-muted rounded"><QrCode className="h-3.5 w-3.5" /></button>
                      <button onClick={() => copy(inv.code)} className="p-1 hover:bg-muted rounded"><Copy className="h-3.5 w-3.5" /></button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>

        {/* Permitted Target Peers */}
        <div className="rounded-xl border border-border bg-card p-5 space-y-3">
          <div>
            <h2 className="text-sm font-semibold">我可访问的授权节点（{peers.length}）</h2>
            <p className="text-xs text-muted-foreground">仅列出 ACL 允许您访问的目标节点与端口；点击 IP 或 <code>*.pg</code> 主机名即可复制</p>
          </div>
          <div className="grid gap-2.5 sm:grid-cols-2">
            {peers.map((p) => (
              <div key={p.node_id} className="flex items-center justify-between rounded-lg border border-border px-3.5 py-2.5 text-xs">
                <div className="space-y-0.5">
                  <div className="flex items-center gap-2">
                    <span className={`h-2 w-2 rounded-full ${p.online ? 'bg-emerald-500' : 'bg-zinc-400'}`} />
                    <span className="font-semibold">{p.name}</span>
                    {p.hostname && (
                      <button onClick={() => copy(p.hostname!)} className="rounded bg-muted px-1.5 py-0.5 font-mono text-[10px] hover:text-primary">
                        {p.hostname}
                      </button>
                    )}
                  </div>
                  <div className="font-mono text-[11px] text-muted-foreground">
                    {p.overlay_ip} · 允许端口: {p.allowed_ports || '*'}
                  </div>
                  {p.approved_routes && p.approved_routes.length > 0 && (
                    <div className="font-mono text-[10px] text-emerald-600 dark:text-emerald-400">
                      可访问子网: {p.approved_routes.join(', ')}
                    </div>
                  )}
                </div>
                <button onClick={() => copy(p.hostname || p.overlay_ip)} className="rounded border border-border px-2 py-1 hover:bg-muted">
                  复制
                </button>
              </div>
            ))}
            {peers.length === 0 && (
              <div className="col-span-2 py-6 text-center text-xs text-muted-foreground">管理员尚未为您或所在分组放行任何目标节点</div>
            )}
          </div>
        </div>

        {/* Own Flows + Change Password */}
        <div className="grid gap-4 lg:grid-cols-3">
          <div className="rounded-xl border border-border bg-card p-5 lg:col-span-2 space-y-2">
            <h2 className="text-sm font-semibold">我的最近连接记录</h2>
            <div className="overflow-x-auto">
              <table className="w-full text-xs">
                <thead>
                  <tr className="border-b border-border text-left text-muted-foreground">
                    <th className="py-1.5 pr-2">状态</th>
                    <th className="py-1.5 pr-2">源 → 目标:端口</th>
                    <th className="py-1.5 pr-2">流量</th>
                    <th className="py-1.5">时间</th>
                  </tr>
                </thead>
                <tbody>
                  {myFlows.slice(0, 15).map((f) => (
                    <tr key={f.flow_key} className="border-b border-border/60 last:border-0">
                      <td className="py-2 pr-2">
                        {f.action === 'blocked' ? <span className="text-red-600">拦截</span> : f.active ? <span className="text-emerald-600">活跃</span> : '结束'}
                      </td>
                      <td className="py-2 pr-2 font-mono">{f.src_name} → {f.dst_name}:{f.dst_port}</td>
                      <td className="py-2 pr-2 font-mono text-muted-foreground">{fmtBytes(f.bytes_tx + f.bytes_rx)}</td>
                      <td className="py-2 text-muted-foreground">{fmtTime(f.last_seen)}</td>
                    </tr>
                  ))}
                  {myFlows.length === 0 && (
                    <tr><td colSpan={4} className="py-6 text-center text-muted-foreground">暂无连接记录</td></tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>

          <form
            onSubmit={async (e) => {
              e.preventDefault();
              try {
                await api('/api/v1/auth/change-password', {
                  method: 'POST',
                  body: JSON.stringify({ current_password: curPwd, new_password: newPwd }),
                });
                setCurPwd('');
                setNewPwd('');
                notify('密码修改成功');
              } catch (err: any) { notify(err.message); }
            }}
            className="rounded-xl border border-border bg-card p-5 space-y-2.5 text-xs"
          >
            <h2 className="text-sm font-semibold flex items-center gap-1.5"><KeyRound className="h-4 w-4" /> 修改我的密码</h2>
            {user.has_password && (
              <input type="password" required value={curPwd} onChange={(e) => setCurPwd(e.target.value)} placeholder="当前密码" className="w-full rounded-lg border border-input bg-background px-2.5 py-1.5" />
            )}
            <input type="password" required minLength={6} value={newPwd} onChange={(e) => setNewPwd(e.target.value)} placeholder="新密码（至少 6 位）" className="w-full rounded-lg border border-input bg-background px-2.5 py-1.5" />
            <button type="submit" className="w-full rounded-lg bg-primary py-1.5 font-medium text-primary-foreground">保存新密码</button>
          </form>
        </div>
      </div>

      <QRCodeModal invite={qrInvite} publicURL={publicURL} onClose={() => setQrInvite(null)} />
      {toast && (
        <div className="fixed right-5 top-5 z-50 rounded-lg border border-border bg-foreground px-3.5 py-2 text-xs font-medium text-background shadow-lg">
          {toast}
        </div>
      )}
    </div>
  );
}
