import React, { useState } from 'react';
import {
  AlertTriangle,
  ChevronDown,
  ChevronRight,
  Copy,
  Eye,
  EyeOff,
  Globe,
  Lock,
  Plus,
  QrCode,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Trash2,
} from 'lucide-react';
import {
  ACLRule,
  api,
  EffectiveAccessSummary,
  GroupItem,
  InviteItem,
  NodeItem,
  RelayItem,
  UserItem,
} from '../api';

interface Props {
  networkId: string;
  nodes: NodeItem[];
  groups: GroupItem[];
  users: UserItem[];
  invites: InviteItem[];
  rules: ACLRule[];
  relays: RelayItem[];
  hasLegacyAdminAllRule: boolean;
  onRefresh: () => void;
  onOpenShare: () => void;
  onShowQR: (inv: InviteItem) => void;
  onTightenAdmin: () => Promise<void>;
  notify: (msg: string) => void;
}

export function AccessPanel({
  networkId,
  nodes,
  groups,
  users,
  invites,
  rules,
  relays,
  hasLegacyAdminAllRule,
  onRefresh,
  onOpenShare,
  onShowQR,
  onTightenAdmin,
  notify,
}: Props) {
  const [editingGroup, setEditingGroup] = useState<string | null>(null);
  const [groupRelayMode, setGroupRelayMode] = useState<'all' | 'lan' | 'custom'>('all');
  const [groupRelayIDs, setGroupRelayIDs] = useState<string[]>([]);
  const [groupDisableDirect, setGroupDisableDirect] = useState(false);

  const [previewGroupID, setPreviewGroupID] = useState<string | null>(null);
  const [groupPreview, setGroupPreview] = useState<EffectiveAccessSummary | null>(null);

  const [newGroup, setNewGroup] = useState({ name: '', description: '' });
  const [showAddGroup, setShowAddGroup] = useState(false);

  const [showAclAdvanced, setShowAclAdvanced] = useState(false);
  const [newACL, setNewACL] = useState({
    name: '',
    priority: 100,
    action: 'allow' as 'allow' | 'deny',
    src_type: 'group' as ACLRule['src_type'],
    src_id: 'grp-visitors',
    dst_type: 'node' as ACLRule['dst_type'],
    dst_id: '',
    protocols: 'all',
    ports: '*',
    note: '',
  });

  const enabledRelays = relays.filter((r) => r.enabled);

  const copy = (text: string, label: string) => {
    navigator.clipboard?.writeText(text);
    notify(`已复制 ${label}`);
  };

  const humanizeTarget = (type: string, id: string): string => {
    if (type === 'all' || type === '*') return '全网所有设备';
    if (type === 'group') {
      const g = groups.find((x) => x.id === id);
      return g ? `分组: ${g.name}` : `分组: ${id}`;
    }
    if (type === 'node') {
      const n = nodes.find((x) => x.id === id);
      return n ? `${n.name} (${n.overlay_ip})` : id;
    }
    if (type === 'user') {
      const u = users.find((x) => x.id === id);
      return u ? `用户: ${u.display_name || u.username}` : id;
    }
    if (type === 'cidr') return `子网: ${id}`;
    return `${type}:${id || '*'}`;
  };

  const describeGroupRelays = (g: GroupItem): { label: string; restricted: boolean } => {
    const ar = g.allowed_relays || [];
    if (ar.length === 0) return { label: '全部可用中继', restricted: false };
    if (ar.includes('lan') && ar.length === 1) return { label: '仅内网跳板 (LAN)', restricted: true };
    if (ar.includes('none')) return { label: '禁止中继（仅直连）', restricted: true };
    const names = ar.map((id) => {
      if (id === 'lan') return '内网跳板';
      const r = relays.find((x) => x.id === id);
      return r ? r.name.replace(' (节点跳板)', '') : id;
    });
    return { label: `仅允许: ${names.join('、')}`, restricted: true };
  };

  const openEditGroup = (g: GroupItem) => {
    if (editingGroup === g.id) {
      setEditingGroup(null);
      return;
    }
    setEditingGroup(g.id);
    const ar = g.allowed_relays || [];
    if (ar.length === 0) {
      setGroupRelayMode('all');
      setGroupRelayIDs([]);
    } else if (ar.length === 1 && ar[0] === 'lan') {
      setGroupRelayMode('lan');
      setGroupRelayIDs(enabledRelays.filter((r) => r.region === 'lan' || r.region === 'campus').map((r) => r.id));
    } else {
      setGroupRelayMode('custom');
      setGroupRelayIDs(ar);
    }
    setGroupDisableDirect(Boolean(g.disable_direct));
  };

  const saveGroupPolicy = async (g: GroupItem) => {
    const allowed_relays =
      groupRelayMode === 'all' ? [] : groupRelayMode === 'lan' ? ['lan'] : groupRelayIDs;
    if (groupRelayMode === 'custom' && allowed_relays.length === 0) {
      notify('自定义中继白名单请至少选择 1 个中继');
      return;
    }
    try {
      await api(`/api/v1/groups/${g.id}`, {
        method: 'PUT',
        body: JSON.stringify({
          name: g.name,
          description: g.description,
          allowed_relays,
          disable_direct: groupDisableDirect,
        }),
      });
      setEditingGroup(null);
      onRefresh();
      if (previewGroupID === g.id) loadGroupPreview(g.id, true);
      notify(`已更新分组「${g.name}」的中继与选路策略（1 秒内热生效）`);
    } catch (err: any) {
      notify(err.message);
    }
  };

  const loadGroupPreview = async (gid: string, forceReload = false) => {
    if (!forceReload && previewGroupID === gid) {
      setPreviewGroupID(null);
      setGroupPreview(null);
      return;
    }
    setPreviewGroupID(gid);
    try {
      const res = await api<EffectiveAccessSummary>(
        `/api/v1/groups/${gid}/effective-access?network_id=${encodeURIComponent(networkId)}`,
      );
      setGroupPreview(res);
    } catch (_) {
      setGroupPreview(null);
    }
  };

  return (
    <div className="space-y-5">
      {hasLegacyAdminAllRule && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-amber-500/35 bg-amber-500/10 px-4 py-3 text-xs">
          <div className="flex items-start gap-2.5 text-amber-800 dark:text-amber-300">
            <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5" />
            <div>
              <div className="font-semibold">检测到旧规则「管理员全放行（admins → 全部设备）」</div>
              <div className="mt-0.5 opacity-90">
                该规则会让访客客户端的节点列表与 /etc/hosts 露出您的个人管理员设备名与 IP（虽连不通但可见）。收紧为「仅管理员互访 + 访问服务器」即可彻底隐身。
              </div>
            </div>
          </div>
          <button
            onClick={onTightenAdmin}
            className="shrink-0 rounded-lg bg-amber-600 px-3 py-1.5 font-medium text-white hover:opacity-90"
          >
            一键收紧（彻底隐藏个人设备）
          </button>
        </div>
      )}

      {/* Section 1: One-click Share & Active Invites */}
      <div className="rounded-xl border border-border bg-card p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold">设备分享与访客通行证（邀请码）</h2>
            <p className="text-xs text-muted-foreground">
              想让他人只连某几台机器并限定内网中继？点右侧「分享设备 / 邀请访客」一步配好权限与中继白名单
            </p>
          </div>
          <button
            onClick={onOpenShare}
            className="inline-flex items-center gap-1.5 rounded-lg bg-primary px-3.5 py-2 text-xs font-medium text-primary-foreground hover:opacity-90"
          >
            <Sparkles className="h-3.5 w-3.5" /> 分享设备 / 邀请访客
          </button>
        </div>

        {invites.length === 0 ? (
          <div className="rounded-xl border border-dashed border-border py-8 text-center text-xs text-muted-foreground">
            暂无有效邀请码，点击右上角「分享设备 / 邀请访客」一键生成
          </div>
        ) : (
          <div className="grid gap-2.5 md:grid-cols-2">
            {invites.map((inv) => (
              <div
                key={inv.id}
                className="flex items-center justify-between gap-2 rounded-xl border border-border bg-muted/25 px-3.5 py-2.5 text-xs"
              >
                <div className="min-w-0">
                  <div className="flex items-center gap-2">
                    <span className="font-mono font-semibold text-sm">{inv.code}</span>
                    <span className="rounded bg-primary/10 px-1.5 py-0.5 text-[10px] text-primary">
                      {inv.group_name || '无组'}
                    </span>
                    <span className="rounded bg-muted px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground">
                      {inv.used_count}/{inv.max_uses} 次
                    </span>
                  </div>
                  <div className="mt-0.5 text-[11px] text-muted-foreground truncate">
                    {inv.note || `${inv.role} · ${inv.auto_approve ? '免审批' : '需审批'}`}
                  </div>
                </div>
                <div className="flex shrink-0 items-center gap-1">
                  <button
                    onClick={() => onShowQR(inv)}
                    className="rounded-lg border border-border bg-card p-1.5 hover:bg-muted"
                    title="二维码与入网命令"
                  >
                    <QrCode className="h-3.5 w-3.5" />
                  </button>
                  <button
                    onClick={() => copy(inv.code, inv.code)}
                    className="rounded-lg border border-border bg-card p-1.5 hover:bg-muted"
                    title="复制邀请码"
                  >
                    <Copy className="h-3.5 w-3.5" />
                  </button>
                  <button
                    onClick={async () => {
                      await api(`/api/v1/invites/${inv.id}`, { method: 'DELETE' });
                      onRefresh();
                      notify('已删除邀请码');
                    }}
                    className="rounded-lg border border-border bg-card p-1.5 text-red-600 hover:bg-red-500/10"
                    title="删除邀请码"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Section 2: Groups & Relay Whitelist */}
      <div className="rounded-xl border border-border bg-card p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold">权限分组与中继白名单（硬锁定流量范围）</h2>
            <p className="text-xs text-muted-foreground">
              可按分组硬性限制允许使用的中继（例如仅允许校园网跳板，绝不下发公网中继票据），并可一键预览该分组的实际视角
            </p>
          </div>
          <button
            onClick={() => setShowAddGroup((v) => !v)}
            className="inline-flex items-center gap-1 rounded-lg border border-border px-2.5 py-1.5 text-xs hover:bg-muted"
          >
            <Plus className="h-3.5 w-3.5" /> 新建分组
          </button>
        </div>

        {showAddGroup && (
          <form
            onSubmit={async (e) => {
              e.preventDefault();
              try {
                await api('/api/v1/groups', { method: 'POST', body: JSON.stringify(newGroup) });
                setNewGroup({ name: '', description: '' });
                setShowAddGroup(false);
                onRefresh();
                notify('已创建分组');
              } catch (err: any) {
                notify(err.message);
              }
            }}
            className="flex flex-wrap gap-2 rounded-xl border border-border bg-muted/30 p-3 text-xs"
          >
            <input
              required
              placeholder="分组名（如 a100-guests）"
              value={newGroup.name}
              onChange={(e) => setNewGroup({ ...newGroup, name: e.target.value })}
              className="flex-1 min-w-[160px] rounded-lg border border-input bg-background px-2.5 py-1.5"
            />
            <input
              placeholder="说明（选填）"
              value={newGroup.description}
              onChange={(e) => setNewGroup({ ...newGroup, description: e.target.value })}
              className="flex-1 min-w-[180px] rounded-lg border border-input bg-background px-2.5 py-1.5"
            />
            <button type="submit" className="rounded-lg bg-primary px-3 py-1.5 text-primary-foreground">
              创建
            </button>
          </form>
        )}

        <div className="space-y-2.5">
          {groups.map((g) => {
            const relayDesc = describeGroupRelays(g);
            const isEditing = editingGroup === g.id;
            const isPreviewing = previewGroupID === g.id && groupPreview;
            return (
              <div key={g.id} className="rounded-xl border border-border p-3.5 text-xs space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-semibold text-sm">{g.name}</span>
                      <span className="rounded bg-muted px-1.5 py-0.5 text-[10px] text-muted-foreground">
                        {g.member_count} 成员
                      </span>
                      <span
                        className={`inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-[11px] ${
                          relayDesc.restricted
                            ? 'border-teal-500/30 bg-teal-500/10 text-teal-700 dark:text-teal-400'
                            : 'border-border bg-muted/40 text-muted-foreground'
                        }`}
                      >
                        {relayDesc.restricted ? <Lock className="h-3 w-3" /> : <Globe className="h-3 w-3" />}
                        {relayDesc.label}
                      </span>
                      {g.disable_direct && (
                        <span className="rounded-md bg-indigo-500/12 px-2 py-0.5 text-[11px] text-indigo-700 dark:text-indigo-400">
                          强制仅中继
                        </span>
                      )}
                    </div>
                    {g.description && <div className="text-[11px] text-muted-foreground">{g.description}</div>}
                  </div>
                  <div className="flex items-center gap-1.5">
                    <button
                      onClick={() => loadGroupPreview(g.id)}
                      className={`inline-flex items-center gap-1 rounded-lg border px-2.5 py-1 hover:bg-muted ${
                        previewGroupID === g.id ? 'border-primary text-primary' : 'border-border'
                      }`}
                    >
                      <Eye className="h-3.5 w-3.5" /> 视角预览
                    </button>
                    {g.id !== 'grp-admins' && (
                      <>
                        <button
                          onClick={() => openEditGroup(g)}
                          className={`rounded-lg border px-2.5 py-1 hover:bg-muted ${
                            isEditing ? 'border-primary text-primary' : 'border-border'
                          }`}
                        >
                          {isEditing ? '收起' : '中继白名单'}
                        </button>
                        <button
                          onClick={async () => {
                            if (!confirm(`确认删除分组「${g.name}」？`)) return;
                            await api(`/api/v1/groups/${g.id}`, { method: 'DELETE' });
                            onRefresh();
                            notify('已删除分组');
                          }}
                          className="rounded-lg border border-border p-1 text-red-600 hover:bg-red-500/10"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </button>
                      </>
                    )}
                  </div>
                </div>

                {isEditing && (
                  <div className="rounded-xl border border-primary/25 bg-muted/30 p-3.5 space-y-3">
                    <div className="flex flex-wrap gap-2">
                      {(['all', 'lan', 'custom'] as const).map((m) => (
                        <button
                          key={m}
                          type="button"
                          onClick={() => setGroupRelayMode(m)}
                          className={`rounded-lg border px-3 py-1.5 text-[11px] font-medium ${
                            groupRelayMode === m
                              ? 'border-primary bg-primary text-primary-foreground'
                              : 'border-border bg-background hover:bg-muted'
                          }`}
                        >
                          {m === 'all' ? '全部可用中继' : m === 'lan' ? '仅内网跳板 (LAN)' : '自定义中继白名单'}
                        </button>
                      ))}
                    </div>

                    {groupRelayMode === 'custom' && (
                      <div className="flex flex-wrap gap-1.5">
                        {enabledRelays.map((r) => {
                          const checked = groupRelayIDs.includes(r.id);
                          return (
                            <button
                              key={r.id}
                              type="button"
                              onClick={() =>
                                setGroupRelayIDs((prev) =>
                                  prev.includes(r.id) ? prev.filter((x) => x !== r.id) : [...prev, r.id],
                                )
                              }
                              className={`rounded-lg border px-2.5 py-1 text-[11px] ${
                                checked
                                  ? 'border-primary bg-primary text-primary-foreground'
                                  : 'border-border bg-background hover:bg-muted'
                              }`}
                            >
                              {r.name.replace(' (节点跳板)', '')} ({r.region} · P{r.priority})
                            </button>
                          );
                        })}
                      </div>
                    )}

                    <label className="flex items-center gap-2 text-muted-foreground cursor-pointer">
                      <input
                        type="checkbox"
                        checked={groupDisableDirect}
                        onChange={(e) => setGroupDisableDirect(e.target.checked)}
                      />
                      强制仅经所选中继转发（禁止直连探测，不向该分组暴露目标机局域网真实 IP）
                    </label>

                    <div className="flex gap-2">
                      <button
                        type="button"
                        onClick={() => saveGroupPolicy(g)}
                        className="rounded-lg bg-primary px-3 py-1.5 font-medium text-primary-foreground"
                      >
                        保存并立即热推送
                      </button>
                      <button
                        type="button"
                        onClick={() => setEditingGroup(null)}
                        className="rounded-lg border border-border px-3 py-1.5"
                      >
                        取消
                      </button>
                    </div>
                  </div>
                )}

                {isPreviewing && (
                  <div className="rounded-xl border border-border bg-muted/20 p-3.5 space-y-2.5">
                    {groupPreview.warnings && groupPreview.warnings.length > 0 && (
                      <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-[11px] text-amber-800 dark:text-amber-300">
                        {groupPreview.warnings.map((w, i) => (
                          <div key={i}>⚠ {w}</div>
                        ))}
                      </div>
                    )}
                    <div className="grid gap-3 md:grid-cols-2">
                      <div className="space-y-1">
                        <div className="flex items-center justify-between text-[11px] text-muted-foreground">
                          <span>客户端可见设备（{groupPreview.visible_peers.length}）</span>
                          <span className="inline-flex items-center gap-1 text-emerald-600 dark:text-emerald-400">
                            <EyeOff className="h-3 w-3" /> 完全隐藏 {groupPreview.hidden_node_count} 台
                          </span>
                        </div>
                        <div className="flex flex-wrap gap-1.5">
                          {groupPreview.visible_peers.length === 0 ? (
                            <span className="text-[11px] text-muted-foreground">无可见设备（尚未分配目标）</span>
                          ) : (
                            groupPreview.visible_peers.map((p) => (
                              <span
                                key={p.node_id}
                                className={`rounded-md border px-2 py-0.5 text-[11px] ${
                                  p.visibility === 'inbound_only'
                                    ? 'border-amber-500/30 bg-amber-500/10 text-amber-700 dark:text-amber-400'
                                    : 'border-emerald-500/25 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400'
                                }`}
                              >
                                {p.name} ({p.visibility === 'inbound_only' ? '仅入站露出' : p.outbound_ports === '*' ? '全端口' : p.outbound_ports})
                              </span>
                            ))
                          )}
                        </div>
                      </div>
                      <div className="space-y-1">
                        <div className="text-[11px] text-muted-foreground">
                          允许使用的中继（{groupPreview.allowed_relays.length}）
                          {groupPreview.blocked_relays.length > 0 && ` · 已屏蔽 ${groupPreview.blocked_relays.length} 个`}
                        </div>
                        <div className="flex flex-wrap gap-1.5">
                          {groupPreview.allowed_relays.map((r) => (
                            <span
                              key={r.id}
                              className="rounded-md border border-teal-500/25 bg-teal-500/10 px-2 py-0.5 text-[11px] text-teal-700 dark:text-teal-400"
                            >
                              ✓ {r.name.replace(' (节点跳板)', '')}
                            </span>
                          ))}
                          {groupPreview.blocked_relays.map((r) => (
                            <span
                              key={r.id}
                              className="rounded-md border border-border bg-muted/50 px-2 py-0.5 text-[11px] text-muted-foreground line-through"
                            >
                              {r.name.replace(' (节点跳板)', '')}
                            </span>
                          ))}
                        </div>
                      </div>
                    </div>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </div>

      {/* Section 3: Simplified ACL Rules */}
      <div className="rounded-xl border border-border bg-card p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold">访问控制规则（谁能连谁）</h2>
            <p className="text-xs text-muted-foreground">
              支持按分组或按单个设备放行/禁止（也可在「设备与拓扑」直接点开某台设备可视化勾选）；有状态防火墙自动放行回包
            </p>
          </div>
          <button
            type="button"
            onClick={() => setShowAclAdvanced((v) => !v)}
            className="inline-flex items-center gap-1 rounded-lg border border-border px-2.5 py-1.5 text-xs text-muted-foreground hover:bg-muted"
          >
            {showAclAdvanced ? <ChevronDown className="h-3.5 w-3.5" /> : <ChevronRight className="h-3.5 w-3.5" />}
            {showAclAdvanced ? '收起端口/拒绝/优先级' : '限制端口 / 高级选项'}
          </button>
        </div>

        <form
          onSubmit={async (e) => {
            e.preventDefault();
            if (newACL.src_type !== 'all' && !newACL.src_id) {
              notify('请选择来源');
              return;
            }
            if (newACL.dst_type !== 'all' && !newACL.dst_id) {
              notify('请选择目标');
              return;
            }
            const autoName =
              newACL.name.trim() ||
              `${humanizeTarget(newACL.src_type, newACL.src_id)} → ${humanizeTarget(newACL.dst_type, newACL.dst_id)}`;
            try {
              await api('/api/v1/acl', {
                method: 'POST',
                body: JSON.stringify({
                  ...newACL,
                  name: autoName,
                  protocols: showAclAdvanced ? newACL.protocols.trim() || 'all' : 'all',
                  ports: showAclAdvanced ? newACL.ports.trim() || '*' : '*',
                  action: showAclAdvanced ? newACL.action : 'allow',
                  network_id: networkId,
                  enabled: true,
                }),
              });
              setNewACL({ ...newACL, name: '', note: '' });
              onRefresh();
              notify('访问规则已下发，1 秒内热生效');
            } catch (err: any) {
              notify(err.message);
            }
          }}
          className="rounded-xl border border-border bg-muted/25 p-3.5 space-y-3 text-xs"
        >
          <div className="grid gap-2.5 md:grid-cols-12 items-center">
            <select
              value={newACL.src_type}
              onChange={(e) => setNewACL({ ...newACL, src_type: e.target.value as any, src_id: '' })}
              className="rounded-lg border border-input bg-background px-2 py-1.5 md:col-span-2"
            >
              <option value="group">来源: 分组</option>
              <option value="node">来源: 设备</option>
              <option value="user">来源: 用户</option>
              <option value="all">来源: 全部</option>
            </select>
            {newACL.src_type !== 'all' ? (
              <select
                value={newACL.src_id}
                onChange={(e) => setNewACL({ ...newACL, src_id: e.target.value })}
                className="rounded-lg border border-input bg-background px-2 py-1.5 md:col-span-3"
              >
                <option value="">选择来源…</option>
                {newACL.src_type === 'group' && groups.map((g) => <option key={g.id} value={g.id}>{g.name}</option>)}
                {newACL.src_type === 'node' && nodes.map((n) => <option key={n.id} value={n.id}>{n.name} ({n.overlay_ip})</option>)}
                {newACL.src_type === 'user' && users.map((u) => <option key={u.id} value={u.id}>{u.display_name || u.username}</option>)}
              </select>
            ) : (
              <div className="md:col-span-3 px-2 text-muted-foreground">全网所有设备</div>
            )}

            <div className="hidden md:flex justify-center text-muted-foreground font-mono md:col-span-1">→</div>

            <select
              value={newACL.dst_type}
              onChange={(e) => setNewACL({ ...newACL, dst_type: e.target.value as any, dst_id: '' })}
              className="rounded-lg border border-input bg-background px-2 py-1.5 md:col-span-2"
            >
              <option value="node">目标: 设备</option>
              <option value="group">目标: 分组</option>
              <option value="cidr">目标: 子网 CIDR</option>
              <option value="all">目标: 全部</option>
            </select>
            {newACL.dst_type === 'cidr' ? (
              <input
                required
                placeholder="如 192.168.1.0/24"
                value={newACL.dst_id}
                onChange={(e) => setNewACL({ ...newACL, dst_id: e.target.value })}
                className="rounded-lg border border-input bg-background px-2.5 py-1.5 font-mono md:col-span-2"
              />
            ) : newACL.dst_type !== 'all' ? (
              <select
                value={newACL.dst_id}
                onChange={(e) => setNewACL({ ...newACL, dst_id: e.target.value })}
                className="rounded-lg border border-input bg-background px-2 py-1.5 md:col-span-2"
              >
                <option value="">选择目标…</option>
                {newACL.dst_type === 'node' && nodes.map((n) => <option key={n.id} value={n.id}>{n.name} ({n.overlay_ip})</option>)}
                {newACL.dst_type === 'group' && groups.map((g) => <option key={g.id} value={g.id}>{g.name}</option>)}
              </select>
            ) : (
              <div className="md:col-span-2 px-2 text-muted-foreground">全网所有设备</div>
            )}

            <button
              type="submit"
              className="rounded-lg bg-primary px-3 py-1.5 font-medium text-primary-foreground md:col-span-2 hover:opacity-90"
            >
              添加规则
            </button>
          </div>

          {showAclAdvanced && (
            <div className="grid gap-2.5 md:grid-cols-5 pt-2 border-t border-border">
              <input
                placeholder="规则名称（留空自动命名）"
                value={newACL.name}
                onChange={(e) => setNewACL({ ...newACL, name: e.target.value })}
                className="rounded-lg border border-input bg-background px-2.5 py-1.5"
              />
              <select
                value={newACL.action}
                onChange={(e) => setNewACL({ ...newACL, action: e.target.value as any })}
                className="rounded-lg border border-input bg-background px-2 py-1.5"
              >
                <option value="allow">允许 (ALLOW)</option>
                <option value="deny">拒绝 (DENY)</option>
              </select>
              <input
                placeholder="协议 (all/tcp/udp/icmp)"
                value={newACL.protocols}
                onChange={(e) => setNewACL({ ...newACL, protocols: e.target.value })}
                className="rounded-lg border border-input bg-background px-2.5 py-1.5 font-mono"
              />
              <input
                placeholder="端口 (* 或 22,8888)"
                value={newACL.ports}
                onChange={(e) => setNewACL({ ...newACL, ports: e.target.value })}
                className="rounded-lg border border-input bg-background px-2.5 py-1.5 font-mono"
              />
              <input
                type="number"
                placeholder="优先级 (越小越先)"
                value={newACL.priority}
                onChange={(e) => setNewACL({ ...newACL, priority: Number(e.target.value) || 100 })}
                className="rounded-lg border border-input bg-background px-2.5 py-1.5 font-mono"
              />
            </div>
          )}
        </form>

        <div className="overflow-x-auto">
          <table className="w-full text-xs">
            <thead>
              <tr className="border-b border-border text-left text-muted-foreground">
                <th className="py-2 pr-2">规则</th>
                <th className="py-2 pr-2">动作</th>
                <th className="py-2 pr-2">来源 → 目标</th>
                <th className="py-2 pr-2">端口范围</th>
                <th className="py-2 text-right">操作</th>
              </tr>
            </thead>
            <tbody>
              {rules.map((r) => (
                <tr key={r.id} className="border-b border-border/60 last:border-0">
                  <td className="py-2.5 pr-2">
                    <div className="font-medium">{r.name}</div>
                    <div className="text-[10px] font-mono text-muted-foreground">优先级 P{r.priority}</div>
                  </td>
                  <td className="py-2.5 pr-2">
                    {r.action === 'allow' ? (
                      <span className="inline-flex items-center gap-1 rounded bg-emerald-500/12 px-2 py-0.5 text-emerald-700 dark:text-emerald-400">
                        <ShieldCheck className="h-3 w-3" /> 允许
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1 rounded bg-red-500/12 px-2 py-0.5 text-red-600 dark:text-red-400">
                        <ShieldAlert className="h-3 w-3" /> 拒绝
                      </span>
                    )}
                  </td>
                  <td className="py-2.5 pr-2">
                    <span className="font-medium">{humanizeTarget(r.src_type, r.src_id)}</span>
                    <span className="mx-1.5 text-muted-foreground">→</span>
                    <span className="font-medium">{humanizeTarget(r.dst_type, r.dst_id)}</span>
                  </td>
                  <td className="py-2.5 pr-2">
                    {(r.protocols === 'all' || r.protocols === '*') && (r.ports === '*' || r.ports === '') ? (
                      <span className="rounded bg-muted px-2 py-0.5 text-[11px] text-muted-foreground">全端口</span>
                    ) : (
                      <span className="font-mono text-[11px]">{r.protocols} / {r.ports}</span>
                    )}
                  </td>
                  <td className="py-2.5 text-right">
                    <div className="inline-flex items-center gap-1.5">
                      <button
                        onClick={async () => {
                          await api(`/api/v1/acl/${r.id}`, {
                            method: 'PUT',
                            body: JSON.stringify({ ...r, enabled: !r.enabled }),
                          });
                          onRefresh();
                          notify(r.enabled ? '已暂停规则并立即切断违规连接' : '已启用规则');
                        }}
                        className={`rounded-md border px-2 py-1 ${
                          r.enabled
                            ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400'
                            : 'border-border text-muted-foreground'
                        }`}
                      >
                        {r.enabled ? '启用中' : '已暂停'}
                      </button>
                      <button
                        onClick={async () => {
                          await api(`/api/v1/acl/${r.id}`, { method: 'DELETE' });
                          onRefresh();
                          notify('规则已删除');
                        }}
                        className="rounded-md border border-border p-1 text-red-600 hover:bg-red-500/10"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
              {rules.length === 0 && (
                <tr>
                  <td colSpan={5} className="py-8 text-center text-muted-foreground">
                    暂无访问规则（默认拒绝一切未授权访问）
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
