import React, { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  Check,
  Copy,
  Eye,
  EyeOff,
  Globe,
  Lock,
  Radio,
  ShieldCheck,
  SlidersHorizontal,
  Trash2,
  UserX,
  X,
} from 'lucide-react';
import { api, EffectiveAccessSummary, fmtBytes, fmtTime, NodeItem } from '../api';

interface Props {
  node: NodeItem | null;
  allNodes: NodeItem[];
  onClose: () => void;
  onRefresh: () => void;
  onShareNode: (nodeId: string) => void;
  onTightenAdmin: () => Promise<void>;
  notify: (msg: string) => void;
}

export function NodeDrawer({ node, allNodes, onClose, onRefresh, onShareNode, onTightenAdmin, notify }: Props) {
  const [preview, setPreview] = useState<EffectiveAccessSummary | null>(null);
  const [loading, setLoading] = useState(false);
  const [accessTab, setAccessTab] = useState<'outbound' | 'inbound'>('outbound');
  const [selectedOut, setSelectedOut] = useState<string[]>([]);
  const [selectedIn, setSelectedIn] = useState<string[]>([]);
  const [origOut, setOrigOut] = useState<string[]>([]);
  const [origIn, setOrigIn] = useState<string[]>([]);
  const [savingAccess, setSavingAccess] = useState(false);

  const otherNodes = useMemo(
    () => (node ? allNodes.filter((n) => n.id !== node.id && !n.disabled) : []),
    [allNodes, node?.id],
  );

  const loadPreview = async (id: string) => {
    setLoading(true);
    try {
      const res = await api<EffectiveAccessSummary>(`/api/v1/nodes/${id}/effective-access`);
      setPreview(res);
      const outIDs = res.visible_peers.filter((p) => p.outbound_ports !== '').map((p) => p.node_id).sort();
      const inIDs = res.visible_peers.filter((p) => p.inbound_ports !== '').map((p) => p.node_id).sort();
      setSelectedOut(outIDs);
      setOrigOut(outIDs);
      setSelectedIn(inIDs);
      setOrigIn(inIDs);
    } catch (_) {
      setPreview(null);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (node) {
      setAccessTab('outbound');
      loadPreview(node.id);
    } else {
      setPreview(null);
    }
  }, [node?.id, node?.approved, node?.disabled, node?.relay_enabled]);

  if (!node) return null;

  const sameSet = (a: string[], b: string[]) =>
    a.length === b.length && [...a].sort().every((v, i) => v === [...b].sort()[i]);
  const outDirty = !sameSet(selectedOut, origOut);
  const inDirty = !sameSet(selectedIn, origIn);
  const accessDirty = outDirty || inDirty;

  const toggleID = (list: string[], id: string) =>
    list.includes(id) ? list.filter((x) => x !== id) : [...list, id];

  const handleSaveNodeAccess = async () => {
    if (!node || !accessDirty) return;
    setSavingAccess(true);
    try {
      const body: Record<string, any> = { protocols: 'all', ports: '*' };
      if (outDirty) body.outbound_node_ids = selectedOut;
      if (inDirty) body.inbound_node_ids = selectedIn;
      const res = await api<{ preview?: EffectiveAccessSummary }>(`/api/v1/nodes/${node.id}/access`, {
        method: 'PUT',
        body: JSON.stringify(body),
      });
      if (res.preview) {
        setPreview(res.preview);
        const outIDs = res.preview.visible_peers.filter((p) => p.outbound_ports !== '').map((p) => p.node_id).sort();
        const inIDs = res.preview.visible_peers.filter((p) => p.inbound_ports !== '').map((p) => p.node_id).sort();
        setSelectedOut(outIDs);
        setOrigOut(outIDs);
        setSelectedIn(inIDs);
        setOrigIn(inIDs);
      } else {
        await loadPreview(node.id);
      }
      onRefresh();
      notify(`已更新 ${node.name} 的设备访问权限（1 秒内热生效）`);
    } catch (err: any) {
      notify('保存权限失败: ' + err.message);
    } finally {
      setSavingAccess(false);
    }
  };

  const copy = (text: string, label: string) => {
    navigator.clipboard?.writeText(text);
    notify(`已复制 ${label}`);
  };

  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-black/40 backdrop-blur-xs" onClick={onClose}>
      <div
        className="flex h-full w-full max-w-md flex-col border-l border-border bg-card shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Header */}
        <div className="flex items-start justify-between border-b border-border px-5 py-4">
          <div>
            <div className="flex items-center gap-2">
              <span className={`h-2.5 w-2.5 rounded-full ${node.online ? 'bg-emerald-500' : 'bg-zinc-400'}`} />
              <h2 className="text-base font-semibold">{node.name}</h2>
              <span className="rounded bg-muted px-1.5 py-0.5 font-mono text-[10px]">{node.role}</span>
              {!node.approved && <span className="rounded bg-amber-500/15 px-1.5 py-0.5 text-[10px] text-amber-600">待审批</span>}
              {node.disabled && <span className="rounded bg-red-500/15 px-1.5 py-0.5 text-[10px] text-red-600">已禁用</span>}
            </div>
            <div className="mt-1 flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
              <button onClick={() => copy(node.overlay_ip, node.overlay_ip)} className="inline-flex items-center gap-1 font-mono text-foreground hover:text-primary">
                {node.overlay_ip} <Copy className="h-3 w-3 opacity-60" />
              </button>
              {node.hostname && (
                <button onClick={() => copy(node.hostname, node.hostname)} className="font-mono text-primary hover:underline">
                  {node.hostname}
                </button>
              )}
            </div>
          </div>
          <button onClick={onClose} className="rounded-lg p-1.5 text-muted-foreground hover:bg-muted">
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Scrollable Body */}
        <div className="flex-1 overflow-y-auto p-5 space-y-5 text-xs">
          {/* Quick stats */}
          <div className="grid grid-cols-2 gap-2.5">
            <div className="rounded-xl border border-border bg-muted/30 p-3">
              <div className="text-[11px] text-muted-foreground">归属账号 / 分组</div>
              <div className="mt-1 font-medium">{node.display_name || node.username || '—'}</div>
              <div className="mt-0.5 text-[11px] text-muted-foreground">
                {node.group_names?.length ? node.group_names.join(', ') : '未分组'}
              </div>
            </div>
            <div className="rounded-xl border border-border bg-muted/30 p-3">
              <div className="text-[11px] text-muted-foreground">系统 / 版本 / 流量</div>
              <div className="mt-1 font-mono">{node.os || '—'} {node.arch} · v{(node.version || '—').replace(/^v/i, '')}</div>
              <div className="mt-0.5 font-mono text-[11px] text-muted-foreground">
                ↑ {fmtBytes(node.tx_bytes)} / ↓ {fmtBytes(node.rx_bytes)}
              </div>
            </div>
          </div>

          {/* Direct Endpoints & Jump Relay Toggle */}
          <div className="rounded-xl border border-border p-3.5 space-y-2.5">
            <div className="flex items-center justify-between">
              <div>
                <div className="font-semibold flex items-center gap-1.5">
                  <Radio className="h-3.5 w-3.5 text-teal-600 dark:text-teal-400" />
                  内嵌跳板中继（Jump Relay）
                </div>
                <div className="text-[11px] text-muted-foreground mt-0.5">
                  零信任 L4 盲转发，可供校园网/内网其他节点高速中转
                </div>
              </div>
              <button
                onClick={async () => {
                  await api(`/api/v1/nodes/${node.id}/jump-relay`, {
                    method: 'PUT',
                    body: JSON.stringify({ enabled: !node.relay_enabled }),
                  });
                  onRefresh();
                  notify(node.relay_enabled ? `已关闭 ${node.name} 跳板` : `已开启 ${node.name} 跳板`);
                }}
                className={`rounded-lg border px-2.5 py-1.5 font-medium ${
                  node.relay_active
                    ? 'border-emerald-500/40 bg-emerald-500/12 text-emerald-700 dark:text-emerald-400'
                    : node.relay_enabled
                      ? 'border-amber-500/40 bg-amber-500/12 text-amber-700 dark:text-amber-400'
                      : 'border-border hover:bg-muted'
                }`}
              >
                {node.relay_active ? '运行中（点此关闭）' : node.relay_enabled ? '已开启待上线' : '开启跳板'}
              </button>
            </div>
            {node.direct_endpoints?.length > 0 && (
              <div className="border-t border-border pt-2 font-mono text-[11px] text-muted-foreground break-all">
                直连地址：{node.direct_endpoints.join(' · ')}
              </div>
            )}
            <div className="text-[11px] text-muted-foreground">最后活跃：{node.last_seen ? fmtTime(node.last_seen) : '从未上线'}</div>
          </div>

          {/* Subnet Routes */}
          {(node.advertised_routes?.length > 0 || node.approved_routes?.length > 0) && (
            <div className="rounded-xl border border-border p-3.5 space-y-2">
              <div className="font-semibold">子网路由转发（Subnet Router）</div>
              <div className="flex flex-wrap gap-1.5">
                {Array.from(new Set([...(node.advertised_routes || []), ...(node.approved_routes || [])])).map((rt) => {
                  const ok = (node.approved_routes || []).includes(rt);
                  return (
                    <button
                      key={rt}
                      onClick={async () => {
                        const next = ok
                          ? (node.approved_routes || []).filter((x) => x !== rt)
                          : [...(node.approved_routes || []), rt];
                        await api(`/api/v1/nodes/${node.id}/routes`, { method: 'PUT', body: JSON.stringify({ approved_routes: next }) });
                        onRefresh();
                        notify(ok ? `已撤销子网 ${rt}` : `已批准转发子网 ${rt}`);
                      }}
                      className={`rounded-lg border px-2 py-1 font-mono text-[11px] ${
                        ok
                          ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400'
                          : 'border-amber-500/30 bg-amber-500/10 text-amber-700 dark:text-amber-400'
                      }`}
                    >
                      {ok ? '✓ 已批 ' : '点击批准 '}{rt}
                    </button>
                  );
                })}
              </div>
            </div>
          )}

          {/* Per-Device Access Control Editor */}
          <div className="rounded-xl border border-border p-4 space-y-3">
            <div className="flex items-center justify-between gap-2">
              <div className="font-semibold flex items-center gap-1.5">
                <SlidersHorizontal className="h-3.5 w-3.5 text-primary" />
                按设备编辑访问权限
              </div>
              <div className="inline-flex rounded-lg border border-border bg-muted/50 p-0.5 text-[11px]">
                <button
                  type="button"
                  onClick={() => setAccessTab('outbound')}
                  className={`rounded-md px-2 py-0.5 font-medium ${
                    accessTab === 'outbound' ? 'bg-card text-foreground shadow-2xs' : 'text-muted-foreground'
                  }`}
                >
                  它能访问 ({selectedOut.length})
                </button>
                <button
                  type="button"
                  onClick={() => setAccessTab('inbound')}
                  className={`rounded-md px-2 py-0.5 font-medium ${
                    accessTab === 'inbound' ? 'bg-card text-foreground shadow-2xs' : 'text-muted-foreground'
                  }`}
                >
                  谁能连它 ({selectedIn.length})
                </button>
              </div>
            </div>

            <p className="text-[11px] text-muted-foreground">
              {accessTab === 'outbound'
                ? `勾选允许 ${node.name} 主动访问的目标设备（仅覆盖此设备，不影响同分组其他设备）`
                : `勾选允许哪些设备主动连入 ${node.name}（有状态放行回包，支持反向连接容器/工作站）`}
            </p>

            <div className="max-h-48 overflow-y-auto space-y-1 pr-0.5">
              {otherNodes.length === 0 ? (
                <div className="rounded-lg bg-muted/40 px-3 py-2 text-[11px] text-muted-foreground">当前网络没有其他设备</div>
              ) : (
                otherNodes.map((peer) => {
                  const list = accessTab === 'outbound' ? selectedOut : selectedIn;
                  const checked = list.includes(peer.id);
                  return (
                    <button
                      key={peer.id}
                      type="button"
                      onClick={() => {
                        if (accessTab === 'outbound') setSelectedOut((cur) => toggleID(cur, peer.id));
                        else setSelectedIn((cur) => toggleID(cur, peer.id));
                      }}
                      className={`flex w-full items-center justify-between rounded-lg border px-2.5 py-1.5 text-left transition-colors ${
                        checked
                          ? 'border-primary/40 bg-primary/8 text-foreground'
                          : 'border-border/70 bg-muted/20 text-muted-foreground hover:bg-muted/45'
                      }`}
                    >
                      <div className="flex items-center gap-2 min-w-0">
                        <span
                          className={`flex h-4 w-4 shrink-0 items-center justify-center rounded border ${
                            checked ? 'border-primary bg-primary text-primary-foreground' : 'border-border bg-background'
                          }`}
                        >
                          {checked && <Check className="h-3 w-3" />}
                        </span>
                        <span className={`h-1.5 w-1.5 shrink-0 rounded-full ${peer.online ? 'bg-emerald-500' : 'bg-zinc-400'}`} />
                        <span className="font-medium truncate">{peer.name}</span>
                        <span className="font-mono text-[10px] opacity-70">{peer.overlay_ip}</span>
                      </div>
                      <span className="shrink-0 rounded bg-muted px-1.5 py-0.5 text-[10px]">{peer.role}</span>
                    </button>
                  );
                })
              )}
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
              <div className="flex items-center gap-1.5">
                <button
                  type="button"
                  onClick={() => {
                    const allIDs = otherNodes.map((p) => p.id);
                    if (accessTab === 'outbound') setSelectedOut(allIDs);
                    else setSelectedIn(allIDs);
                  }}
                  className="rounded-md border border-border px-2 py-1 text-[11px] hover:bg-muted"
                >
                  全选
                </button>
                <button
                  type="button"
                  onClick={() => {
                    if (accessTab === 'outbound') setSelectedOut([]);
                    else setSelectedIn([]);
                  }}
                  className="rounded-md border border-border px-2 py-1 text-[11px] hover:bg-muted"
                >
                  清空
                </button>
              </div>
              <button
                type="button"
                disabled={!accessDirty || savingAccess}
                onClick={handleSaveNodeAccess}
                className={`rounded-lg px-3 py-1.5 text-[11px] font-medium transition-opacity ${
                  accessDirty
                    ? 'bg-primary text-primary-foreground hover:opacity-90'
                    : 'border border-border bg-muted/40 text-muted-foreground cursor-not-allowed'
                }`}
              >
                {savingAccess ? '下发中…' : accessDirty ? '保存设备权限（1秒热生效）' : '权限已是最新'}
              </button>
            </div>
          </div>

          {/* WYSIWYG Effective Access Preview */}
          <div className="rounded-xl border border-border p-4 space-y-3">
            <div className="flex items-center justify-between">
              <div className="font-semibold flex items-center gap-1.5">
                <Eye className="h-3.5 w-3.5 text-primary" />
                它的视角（所见即所得）
              </div>
              {loading && <span className="text-[11px] text-muted-foreground">计算中…</span>}
            </div>

            {preview?.warnings && preview.warnings.length > 0 && (
              <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 p-2.5 text-[11px] text-amber-800 dark:text-amber-300 space-y-2">
                {preview.warnings.map((w, i) => (
                  <div key={i} className="flex items-start gap-1.5">
                    <AlertTriangle className="h-3.5 w-3.5 shrink-0 mt-0.5" />
                    <span>{w}</span>
                  </div>
                ))}
                <button
                  onClick={async () => {
                    await onTightenAdmin();
                    loadPreview(node.id);
                  }}
                  className="rounded-md bg-amber-600 px-2.5 py-1 text-[11px] font-medium text-white hover:opacity-90"
                >
                  一键收紧管理员规则（立即隐藏）
                </button>
              </div>
            )}

            {preview && (
              <>
                <div className="space-y-1.5">
                  <div className="flex items-center justify-between text-[11px] text-muted-foreground">
                    <span>客户端可见的对等设备（{preview.visible_peers.length}）</span>
                    <span className="inline-flex items-center gap-1 text-emerald-600 dark:text-emerald-400">
                      <EyeOff className="h-3 w-3" /> 已隐藏 {preview.hidden_node_count} 台
                    </span>
                  </div>
                  {preview.visible_peers.length === 0 ? (
                    <div className="rounded-lg bg-muted/40 px-3 py-2 text-[11px] text-muted-foreground">无任何可见设备</div>
                  ) : (
                    <div className="space-y-1">
                      {preview.visible_peers.map((p) => (
                        <div key={p.node_id} className="flex items-center justify-between rounded-lg bg-muted/40 px-2.5 py-1.5">
                          <div className="flex items-center gap-1.5 min-w-0">
                            <span className={`h-1.5 w-1.5 rounded-full ${p.online ? 'bg-emerald-500' : 'bg-zinc-400'}`} />
                            <span className="font-medium truncate">{p.name}</span>
                            <span className="font-mono text-[10px] text-muted-foreground">{p.overlay_ip}</span>
                          </div>
                          {p.visibility === 'inbound_only' ? (
                            <span className="rounded bg-amber-500/15 px-1.5 py-0.5 text-[10px] text-amber-700 dark:text-amber-400">
                              仅入站可见
                            </span>
                          ) : (
                            <span className="rounded bg-emerald-500/12 px-1.5 py-0.5 text-[10px] text-emerald-700 dark:text-emerald-400">
                              {p.outbound_ports === '*' ? '全端口' : `端口 ${p.outbound_ports}`}
                            </span>
                          )}
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                <div className="space-y-1.5 border-t border-border pt-3">
                  <div className="flex items-center justify-between text-[11px] text-muted-foreground">
                    <span className="inline-flex items-center gap-1">
                      {preview.relay_restricted ? <Lock className="h-3 w-3 text-teal-500" /> : <Globe className="h-3 w-3" />}
                      允许使用的中继（{preview.allowed_relays.length}）
                    </span>
                    {preview.disable_direct && (
                      <span className="rounded bg-indigo-500/12 px-1.5 py-0.5 text-[10px] text-indigo-600 dark:text-indigo-400">
                        强制仅中继
                      </span>
                    )}
                  </div>
                  <div className="flex flex-wrap gap-1">
                    {preview.allowed_relays.map((r) => (
                      <span key={r.id} className="rounded-md border border-emerald-500/25 bg-emerald-500/10 px-2 py-0.5 text-[11px] text-emerald-700 dark:text-emerald-400">
                        ✓ {r.name.replace(' (节点跳板)', '')} (P{r.priority})
                      </span>
                    ))}
                    {preview.blocked_relays.map((r) => (
                      <span key={r.id} className="rounded-md border border-border bg-muted/40 px-2 py-0.5 text-[11px] text-muted-foreground line-through">
                        {r.name.replace(' (节点跳板)', '')}
                      </span>
                    ))}
                  </div>
                </div>
              </>
            )}
          </div>
        </div>

        {/* Footer Actions */}
        <div className="flex flex-wrap items-center justify-between gap-2 border-t border-border px-5 py-3.5 text-xs">
          <button
            onClick={() => {
              onClose();
              onShareNode(node.id);
            }}
            className="inline-flex items-center gap-1.5 rounded-lg bg-primary px-3 py-1.5 font-medium text-primary-foreground hover:opacity-90"
          >
            <ShieldCheck className="h-3.5 w-3.5" /> 分享此设备给访客
          </button>
          <div className="flex items-center gap-1.5">
            {!node.approved && (
              <button
                onClick={async () => {
                  await api(`/api/v1/nodes/${node.id}/approve`, { method: 'POST', body: JSON.stringify({ approved: true }) });
                  onRefresh();
                  notify(`已批准 ${node.name} 入网`);
                }}
                className="rounded-lg bg-emerald-600 px-2.5 py-1.5 text-white hover:opacity-90"
              >
                批准
              </button>
            )}
            <button
              onClick={async () => {
                await api(`/api/v1/nodes/${node.id}`, {
                  method: 'PUT',
                  body: JSON.stringify({ name: node.name, role: node.role, overlay_ip: node.overlay_ip, disabled: !node.disabled, expires_at: node.expires_at }),
                });
                onRefresh();
                notify(node.disabled ? '已重新启用设备' : '已禁用并断开设备');
              }}
              className="rounded-lg border border-border px-2.5 py-1.5 hover:bg-muted"
            >
              {node.disabled ? '启用' : '禁用'}
            </button>
            {node.online && (
              <button
                title="立即踢下线"
                onClick={async () => {
                  await api(`/api/v1/nodes/${node.id}/kick`, { method: 'POST' });
                  onRefresh();
                  notify('已踢下线');
                }}
                className="rounded-lg border border-border p-1.5 text-amber-600 hover:bg-amber-500/10"
              >
                <UserX className="h-3.5 w-3.5" />
              </button>
            )}
            <button
              title="删除设备"
              onClick={async () => {
                if (!confirm(`确认删除设备 ${node.name} (${node.overlay_ip})？`)) return;
                await api(`/api/v1/nodes/${node.id}`, { method: 'DELETE' });
                onClose();
                onRefresh();
                notify('已删除设备');
              }}
              className="rounded-lg border border-border p-1.5 text-red-600 hover:bg-red-500/10"
            >
              <Trash2 className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
