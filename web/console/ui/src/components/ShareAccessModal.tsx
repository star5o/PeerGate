import React, { useMemo, useState } from 'react';
import { Check, ChevronDown, ChevronRight, EyeOff, Globe, Lock, ShieldCheck, Sparkles, X } from 'lucide-react';
import { api, GroupItem, InviteItem, NodeItem, RelayItem } from '../api';

interface Props {
  open: boolean;
  onClose: () => void;
  networkId: string;
  nodes: NodeItem[];
  groups: GroupItem[];
  relays: RelayItem[];
  hasLegacyAdminAllRule: boolean;
  initialTargetNodeIds?: string[];
  onCreated: (invite: InviteItem) => void;
  notify: (msg: string) => void;
}

type RelayScope = 'all' | 'lan' | 'custom';

export function ShareAccessModal({
  open,
  onClose,
  networkId,
  nodes,
  groups,
  relays,
  hasLegacyAdminAllRule,
  initialTargetNodeIds,
  onCreated,
  notify,
}: Props) {
  const [targetIDs, setTargetIDs] = useState<string[]>(initialTargetNodeIds || []);
  const [relayScope, setRelayScope] = useState<RelayScope>('lan');
  const [customRelayIDs, setCustomRelayIDs] = useState<string[]>([]);
  const [disableDirect, setDisableDirect] = useState(false);

  const [groupMode, setGroupMode] = useState<'existing' | 'new'>('existing');
  const [groupID, setGroupID] = useState('grp-visitors');
  const [newGroupName, setNewGroupName] = useState('');

  const [maxUses, setMaxUses] = useState(3);
  const [namePrefix, setNamePrefix] = useState('');
  const [ttlHours, setTtlHours] = useState(0);
  const [autoApprove, setAutoApprove] = useState(true);
  const [tightenAdmin, setTightenAdmin] = useState(hasLegacyAdminAllRule);

  const [showPortAdvanced, setShowPortAdvanced] = useState(false);
  const [protocols, setProtocols] = useState('all');
  const [ports, setPorts] = useState('*');
  const [note, setNote] = useState('');
  const [submitting, setSubmitting] = useState(false);

  React.useEffect(() => {
    if (open) {
      setTargetIDs(initialTargetNodeIds && initialTargetNodeIds.length > 0 ? initialTargetNodeIds : []);
      setTightenAdmin(hasLegacyAdminAllRule);
      const lanRelays = relays.filter((r) => r.enabled && (r.region === 'lan' || r.region === 'campus'));
      if (lanRelays.length > 0) {
        setRelayScope('lan');
        setCustomRelayIDs(lanRelays.map((r) => r.id));
      } else {
        setRelayScope('all');
        setCustomRelayIDs([]);
      }
      setDisableDirect(false);
      setShowPortAdvanced(false);
      setProtocols('all');
      setPorts('*');
      setNote('');
    }
  }, [open, hasLegacyAdminAllRule]);

  const enabledRelays = useMemo(() => relays.filter((r) => r.enabled), [relays]);
  const lanRelays = useMemo(
    () => enabledRelays.filter((r) => r.region === 'lan' || r.region === 'campus'),
    [enabledRelays],
  );

  if (!open) return null;

  const toggleTarget = (id: string) => {
    setTargetIDs((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
  };

  const toggleCustomRelay = (id: string) => {
    setCustomRelayIDs((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
  };

  const computedAllowedRelays: string[] =
    relayScope === 'all' ? [] : relayScope === 'lan' ? ['lan'] : customRelayIDs;

  const effectiveRelaysPreview =
    relayScope === 'all'
      ? enabledRelays
      : relayScope === 'lan'
        ? lanRelays
        : enabledRelays.filter((r) => customRelayIDs.includes(r.id));

  const targetNodesSelected = nodes.filter((n) => targetIDs.includes(n.id));
  const hiddenCount = Math.max(0, nodes.filter((n) => !n.disabled && n.approved).length - targetNodesSelected.length);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (targetIDs.length === 0) {
      notify('请至少选择 1 台允许访客访问的目标设备');
      return;
    }
    if (relayScope === 'custom' && customRelayIDs.length === 0) {
      notify('自定义中继白名单请至少勾选 1 个中继');
      return;
    }
    if (groupMode === 'new' && !newGroupName.trim()) {
      notify('请输入新分组名称');
      return;
    }
    setSubmitting(true);
    try {
      const res = await api<{ invite: InviteItem; rules_created: number }>('/api/v1/share-access', {
        method: 'POST',
        body: JSON.stringify({
          network_id: networkId,
          group_id: groupMode === 'existing' ? groupID : '',
          group_name: groupMode === 'new' ? newGroupName.trim() : '',
          target_node_ids: targetIDs,
          protocols: showPortAdvanced ? protocols.trim() || 'all' : 'all',
          ports: showPortAdvanced ? ports.trim() || '*' : '*',
          allowed_relays: computedAllowedRelays,
          disable_direct: disableDirect,
          role: 'visitor',
          name_prefix: namePrefix.trim(),
          max_uses: maxUses,
          node_ttl_hours: ttlHours,
          auto_approve: autoApprove,
          tighten_admin_rule: tightenAdmin,
          note: note.trim(),
        }),
      });
      notify(`已生成访客邀请码 ${res.invite.code}，权限与中继策略已自动生效`);
      onCreated(res.invite);
      onClose();
    } catch (err: any) {
      notify('生成失败: ' + err.message);
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4 backdrop-blur-xs"
      onClick={onClose}
    >
      <div
        className="w-full max-w-2xl max-h-[90vh] overflow-y-auto rounded-2xl border border-border bg-card shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="sticky top-0 z-10 flex items-center justify-between border-b border-border bg-card/95 px-5 py-4 backdrop-blur-xs">
          <div className="flex items-center gap-2.5">
            <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-primary/10 text-primary">
              <Sparkles className="h-4 w-4" />
            </div>
            <div>
              <h2 className="text-sm font-semibold">一键分享设备 / 邀请访客</h2>
              <p className="text-xs text-muted-foreground">选设备、定中继范围、发邀请码，自动配置最小权限且隐藏其余设备</p>
            </div>
          </div>
          <button onClick={onClose} className="rounded-lg p-1.5 text-muted-foreground hover:bg-muted">
            <X className="h-4 w-4" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="p-5 space-y-5 text-xs">
          {/* Step 1: Select Target Devices */}
          <div className="space-y-2.5">
            <div className="flex items-center justify-between">
              <label className="text-xs font-semibold">1. 允许访客访问哪些设备？（可多选）</label>
              <button
                type="button"
                onClick={() => setShowPortAdvanced((v) => !v)}
                className="inline-flex items-center gap-1 text-[11px] text-muted-foreground hover:text-foreground"
              >
                {showPortAdvanced ? <ChevronDown className="h-3.5 w-3.5" /> : <ChevronRight className="h-3.5 w-3.5" />}
                {showPortAdvanced ? '收起端口限制' : '默认全端口（点击可限制端口）'}
              </button>
            </div>
            <div className="grid grid-cols-2 sm:grid-cols-3 gap-2">
              {nodes.filter((n) => !n.disabled).map((n) => {
                const selected = targetIDs.includes(n.id);
                return (
                  <button
                    key={n.id}
                    type="button"
                    onClick={() => toggleTarget(n.id)}
                    className={`flex items-center justify-between rounded-xl border px-3 py-2.5 text-left transition-all ${
                      selected
                        ? 'border-primary bg-primary/8 ring-1 ring-primary/30'
                        : 'border-border bg-background hover:bg-muted/50'
                    }`}
                  >
                    <div className="min-w-0">
                      <div className="flex items-center gap-1.5">
                        <span className={`h-2 w-2 shrink-0 rounded-full ${n.online ? 'bg-emerald-500' : 'bg-zinc-400'}`} />
                        <span className="font-medium truncate">{n.name}</span>
                      </div>
                      <div className="mt-0.5 font-mono text-[10px] text-muted-foreground">{n.overlay_ip}</div>
                    </div>
                    {selected && <Check className="h-4 w-4 shrink-0 text-primary" />}
                  </button>
                );
              })}
            </div>
            {showPortAdvanced && (
              <div className="grid grid-cols-2 gap-2.5 rounded-xl border border-border bg-muted/30 p-3">
                <div>
                  <label className="block text-[11px] text-muted-foreground mb-1">协议（默认 all）</label>
                  <input
                    value={protocols}
                    onChange={(e) => setProtocols(e.target.value)}
                    placeholder="all / tcp / udp / icmp"
                    className="w-full rounded-lg border border-input bg-background px-2.5 py-1.5 font-mono"
                  />
                </div>
                <div>
                  <label className="block text-[11px] text-muted-foreground mb-1">端口（* 表示全端口，或 22,8888）</label>
                  <input
                    value={ports}
                    onChange={(e) => setPorts(e.target.value)}
                    placeholder="*"
                    className="w-full rounded-lg border border-input bg-background px-2.5 py-1.5 font-mono"
                  />
                </div>
              </div>
            )}
          </div>

          {/* Step 2: Relay Allowlist */}
          <div className="space-y-2.5">
            <label className="block text-xs font-semibold">2. 允许访客使用哪些中继？（硬锁定，禁止未勾选中继票据下发）</label>
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
              <button
                type="button"
                onClick={() => setRelayScope('lan')}
                className={`rounded-xl border p-3 text-left transition-all ${
                  relayScope === 'lan' ? 'border-primary bg-primary/8 ring-1 ring-primary/30' : 'border-border hover:bg-muted/50'
                }`}
              >
                <div className="flex items-center gap-1.5 font-medium">
                  <Lock className="h-3.5 w-3.5 text-teal-600 dark:text-teal-400" />
                  仅内网跳板 ({lanRelays.length})
                </div>
                <p className="mt-1 text-[11px] text-muted-foreground">严禁走公网中继，绝不消耗公网流量</p>
              </button>
              <button
                type="button"
                onClick={() => setRelayScope('custom')}
                className={`rounded-xl border p-3 text-left transition-all ${
                  relayScope === 'custom' ? 'border-primary bg-primary/8 ring-1 ring-primary/30' : 'border-border hover:bg-muted/50'
                }`}
              >
                <div className="flex items-center gap-1.5 font-medium">
                  <ShieldCheck className="h-3.5 w-3.5 text-indigo-600 dark:text-indigo-400" />
                  自定义白名单
                </div>
                <p className="mt-1 text-[11px] text-muted-foreground">精确勾选允许使用的多个中继（自动互备）</p>
              </button>
              <button
                type="button"
                onClick={() => setRelayScope('all')}
                className={`rounded-xl border p-3 text-left transition-all ${
                  relayScope === 'all' ? 'border-primary bg-primary/8 ring-1 ring-primary/30' : 'border-border hover:bg-muted/50'
                }`}
              >
                <div className="flex items-center gap-1.5 font-medium">
                  <Globe className="h-3.5 w-3.5 text-muted-foreground" />
                  不限（全部中继）
                </div>
                <p className="mt-1 text-[11px] text-muted-foreground">校内优先跳板，校外允许回退公网中继</p>
              </button>
            </div>

            {relayScope === 'custom' && (
              <div className="flex flex-wrap gap-1.5 rounded-xl border border-border bg-muted/30 p-3">
                {enabledRelays.map((r) => {
                  const checked = customRelayIDs.includes(r.id);
                  return (
                    <button
                      key={r.id}
                      type="button"
                      onClick={() => toggleCustomRelay(r.id)}
                      className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-[11px] transition-all ${
                        checked
                          ? 'border-primary bg-primary text-primary-foreground'
                          : 'border-border bg-background hover:bg-muted'
                      }`}
                    >
                      <span>{r.name.replace(' (节点跳板)', '')}</span>
                      <span className="font-mono opacity-75">{r.region} · P{r.priority}</span>
                    </button>
                  );
                })}
              </div>
            )}

            <label className="flex items-center gap-2 text-muted-foreground cursor-pointer select-none">
              <input
                type="checkbox"
                checked={disableDirect}
                onChange={(e) => setDisableDirect(e.target.checked)}
              />
              <span>强制仅经所选中继转发（禁止直连探测，也不向访客暴露目标机的局域网真实 IP）</span>
            </label>
          </div>

          {/* Step 3: Group & Invite Settings */}
          <div className="space-y-2.5">
            <label className="block text-xs font-semibold">3. 访客分组与通行证设置</label>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
              <div className="flex gap-1.5">
                <select
                  value={groupMode}
                  onChange={(e) => setGroupMode(e.target.value as any)}
                  className="rounded-lg border border-input bg-background px-2 py-1.5"
                >
                  <option value="existing">使用已有组</option>
                  <option value="new">新建独立组</option>
                </select>
                {groupMode === 'existing' ? (
                  <select
                    value={groupID}
                    onChange={(e) => setGroupID(e.target.value)}
                    className="flex-1 rounded-lg border border-input bg-background px-2.5 py-1.5"
                  >
                    {groups.filter((g) => g.id !== 'grp-admins').map((g) => (
                      <option key={g.id} value={g.id}>{g.name} ({g.member_count} 人)</option>
                    ))}
                  </select>
                ) : (
                  <input
                    required
                    value={newGroupName}
                    onChange={(e) => setNewGroupName(e.target.value)}
                    placeholder="新分组名（如 a100-guests）"
                    className="flex-1 rounded-lg border border-input bg-background px-2.5 py-1.5"
                  />
                )}
              </div>

              <div className="grid grid-cols-2 gap-2">
                <div>
                  <input
                    type="number"
                    min={1}
                    max={100}
                    value={maxUses}
                    onChange={(e) => setMaxUses(Math.max(1, Number(e.target.value) || 1))}
                    className="w-full rounded-lg border border-input bg-background px-2.5 py-1.5"
                    title="最多允许入网设备数"
                  />
                  <span className="mt-0.5 block text-[10px] text-muted-foreground">允许设备数（如 3 台）</span>
                </div>
                <div>
                  <input
                    type="number"
                    min={0}
                    value={ttlHours}
                    onChange={(e) => setTtlHours(Math.max(0, Number(e.target.value) || 0))}
                    className="w-full rounded-lg border border-input bg-background px-2.5 py-1.5"
                    title="设备有效小时，0 表示永久"
                  />
                  <span className="mt-0.5 block text-[10px] text-muted-foreground">有效小时（0 = 永久）</span>
                </div>
              </div>

              <input
                value={namePrefix}
                onChange={(e) => setNamePrefix(e.target.value)}
                placeholder="设备名前缀（选填，如 guest-）"
                className="rounded-lg border border-input bg-background px-2.5 py-1.5"
              />
              <input
                value={note}
                onChange={(e) => setNote(e.target.value)}
                placeholder="备注（选填，如 协作者访问 GPU-01）"
                className="rounded-lg border border-input bg-background px-2.5 py-1.5"
              />
            </div>

            <div className="flex flex-wrap gap-x-5 gap-y-2 pt-1">
              <label className="flex items-center gap-1.5 text-muted-foreground cursor-pointer">
                <input type="checkbox" checked={autoApprove} onChange={(e) => setAutoApprove(e.target.checked)} />
                入网免审批自动生效
              </label>
              {hasLegacyAdminAllRule && (
                <label className="flex items-center gap-1.5 text-amber-700 dark:text-amber-400 cursor-pointer font-medium">
                  <input type="checkbox" checked={tightenAdmin} onChange={(e) => setTightenAdmin(e.target.checked)} />
                  同时收紧旧规则「管理员全放行」，彻底隐藏我的个人设备
                </label>
              )}
            </div>
          </div>

          {/* Live WYSIWYG Preview Banner */}
          <div className="rounded-xl border border-emerald-500/25 bg-emerald-500/6 p-3.5 space-y-1.5">
            <div className="flex items-center gap-1.5 font-semibold text-emerald-700 dark:text-emerald-400">
              <EyeOff className="h-3.5 w-3.5" />
              <span>访客上线后的实际视角预览</span>
            </div>
            <div className="text-[11px] text-foreground/90 space-y-1">
              <div>
                • <b>可见并可连的设备：</b>
                {targetNodesSelected.length > 0
                  ? targetNodesSelected.map((n) => `${n.name} (${n.overlay_ip})`).join('、')
                  : '尚未选择目标设备'}
                {targetNodesSelected.length > 0 && (
                  <span className="ml-1.5 text-muted-foreground">
                    （{showPortAdvanced && ports.trim() !== '*' ? `端口 ${ports}` : '全端口'}；
                    {tightenAdmin || !hasLegacyAdminAllRule
                      ? `其余 ${hiddenCount} 台个人设备及访客之间完全不可见`
                      : '⚠ 尚未收紧管理员规则，个人设备名可能露出'}）
                  </span>
                )}
              </div>
              <div>
                • <b>允许使用的中继：</b>
                {effectiveRelaysPreview.length > 0
                  ? effectiveRelaysPreview.map((r) => r.name.replace(' (节点跳板)', '')).join('、')
                  : '暂无在线可用中继'}
                {relayScope !== 'all' && (
                  <span className="ml-1.5 text-emerald-700 dark:text-emerald-400">
                    （已硬屏蔽其余 {Math.max(0, enabledRelays.length - effectiveRelaysPreview.length)} 个中继）
                  </span>
                )}
                {disableDirect && <span className="ml-1.5 text-indigo-600 dark:text-indigo-400">· 已禁用直连</span>}
              </div>
            </div>
          </div>

          <div className="flex items-center justify-end gap-2 pt-2 border-t border-border">
            <button type="button" onClick={onClose} className="rounded-lg border border-border px-4 py-2 hover:bg-muted">
              取消
            </button>
            <button
              type="submit"
              disabled={submitting || targetIDs.length === 0}
              className="rounded-lg bg-primary px-4 py-2 font-medium text-primary-foreground hover:opacity-90 disabled:opacity-40"
            >
              {submitting ? '正在生成…' : '一键生效并生成邀请码'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
