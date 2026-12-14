import React, { useMemo, useState } from 'react';
import { ArrowLeftRight, Radio, Sparkles, Trash2 } from 'lucide-react';
import {
  api,
  fmtBytes,
  PeerRoutePolicy,
  TopologyLink,
  TopologySnapshot,
} from '../api';

interface Props {
  networkId: string;
  topology: TopologySnapshot | null;
  onRefresh: () => void;
  notify: (msg: string) => void;
}

const MODE_LABELS: Record<PeerRoutePolicy['mode'], string> = {
  relay: '强制指定中转',
  'relay-fallback': '直连优先 · 不通走指定中转',
  direct: '仅直连',
};

export function TopologyPanel({ networkId, topology, onRefresh, notify }: Props) {
  const [nodeA, setNodeA] = useState('');
  const [nodeB, setNodeB] = useState('');
  const [mode, setMode] = useState<PeerRoutePolicy['mode']>('relay');
  const [relayId, setRelayId] = useState('');
  const [comment, setComment] = useState('');
  const [saving, setSaving] = useState(false);

  const nodes = topology?.nodes || [];
  const relays = topology?.relays || [];
  const links = topology?.links || [];
  const policies = topology?.policies || [];
  const recs = topology?.recommendations || [];

  const linkMap = useMemo(() => {
    const m = new Map<string, TopologyLink>();
    for (const l of links) {
      m.set(`${l.from_node_id}|${l.to_node_id}`, l);
    }
    return m;
  }, [links]);

  const policyMap = useMemo(() => {
    const m = new Map<string, PeerRoutePolicy>();
    for (const p of policies) {
      m.set(`${p.node_a_id}|${p.node_b_id}`, p);
      m.set(`${p.node_b_id}|${p.node_a_id}`, p);
    }
    return m;
  }, [policies]);

  const relayNameMap = useMemo(() => {
    const m = new Map<string, string>();
    for (const r of relays) m.set(r.id, r.name);
    return m;
  }, [relays]);

  const selectableRelays = useMemo(
    () =>
      relays.filter(
        (r) => r.enabled && r.id !== `node-${nodeA}` && r.id !== `node-${nodeB}`,
      ),
    [relays, nodeA, nodeB],
  );

  const handleSavePolicy = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!nodeA || !nodeB || nodeA === nodeB) {
      notify('请选择两台不同的设备');
      return;
    }
    if ((mode === 'relay' || mode === 'relay-fallback') && !relayId) {
      notify('请选择一个中转节点');
      return;
    }
    setSaving(true);
    try {
      await api('/api/v1/route-policies', {
        method: 'POST',
        body: JSON.stringify({
          network_id: networkId,
          node_a_id: nodeA,
          node_b_id: nodeB,
          mode,
          relay_id: mode === 'direct' ? '' : relayId,
          comment,
        }),
      });
      setComment('');
      onRefresh();
      notify('两两中转策略已保存并双向热下发（1 秒内生效）');
    } catch (err: any) {
      notify(err.message);
    } finally {
      setSaving(false);
    }
  };

  const toggleJumpRelay = async (nodeId: string, nodeName: string, enable: boolean) => {
    try {
      await api(`/api/v1/nodes/${nodeId}/jump-relay`, {
        method: 'PUT',
        body: JSON.stringify({ enabled: enable }),
      });
      onRefresh();
      notify(
        enable
          ? `已为 ${nodeName} 开启跳板模式（节点将自动启动无状态 L4 转发并上报）`
          : `已关闭 ${nodeName} 跳板模式`,
      );
    } catch (err: any) {
      notify(err.message);
    }
  };

  return (
    <div className="space-y-4">
      {/* 1. Pairwise Route Policy Form & List */}
      <div className="grid gap-4 lg:grid-cols-5">
        <form
          onSubmit={handleSavePolicy}
          className="rounded-xl border border-border bg-card p-5 space-y-3 lg:col-span-2"
        >
          <div>
            <h2 className="text-sm font-semibold flex items-center gap-1.5">
              <ArrowLeftRight className="h-4 w-4 text-primary" />
              手动指定两两节点中转策略
            </h2>
            <p className="text-xs text-muted-foreground mt-0.5">
              控制面双向对称下发给 A 和 B，可指定独立中继或任意已开启「跳板模式」的普通客户端节点
            </p>
          </div>

          <div className="grid grid-cols-2 gap-2 text-xs">
            <div>
              <label className="block text-[11px] text-muted-foreground mb-1">节点 A</label>
              <select
                required
                value={nodeA}
                onChange={(e) => setNodeA(e.target.value)}
                className="w-full rounded-lg border border-input bg-background px-2.5 py-1.5"
              >
                <option value="">选择节点 A...</option>
                {nodes.map((n) => (
                  <option key={n.id} value={n.id}>
                    {n.online ? '● ' : '○ '}
                    {n.name} ({n.overlay_ip})
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="block text-[11px] text-muted-foreground mb-1">节点 B</label>
              <select
                required
                value={nodeB}
                onChange={(e) => setNodeB(e.target.value)}
                className="w-full rounded-lg border border-input bg-background px-2.5 py-1.5"
              >
                <option value="">选择节点 B...</option>
                {nodes
                  .filter((n) => n.id !== nodeA)
                  .map((n) => (
                    <option key={n.id} value={n.id}>
                      {n.online ? '● ' : '○ '}
                      {n.name} ({n.overlay_ip})
                    </option>
                  ))}
              </select>
            </div>
          </div>

          <div className="grid grid-cols-2 gap-2 text-xs">
            <div>
              <label className="block text-[11px] text-muted-foreground mb-1">选路策略</label>
              <select
                value={mode}
                onChange={(e) => setMode(e.target.value as PeerRoutePolicy['mode'])}
                className="w-full rounded-lg border border-input bg-background px-2.5 py-1.5"
              >
                <option value="relay">强制走指定中转</option>
                <option value="relay-fallback">直连优先 · 不通走指定中转</option>
                <option value="direct">仅直连（禁用公网中继）</option>
              </select>
            </div>
            <div>
              <label className="block text-[11px] text-muted-foreground mb-1">指定中转节点</label>
              <select
                disabled={mode === 'direct'}
                value={relayId}
                onChange={(e) => setRelayId(e.target.value)}
                className="w-full rounded-lg border border-input bg-background px-2.5 py-1.5 disabled:opacity-50"
              >
                <option value="">
                  {mode === 'direct' ? '仅直连无需中转' : '选择中继 / 跳板节点...'}
                </option>
                {selectableRelays.map((r) => (
                  <option key={r.id} value={r.id}>
                    {r.online ? '● ' : '○ '}
                    {r.name} (P{r.priority})
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div className="flex gap-2 text-xs">
            <input
              placeholder="备注（选填，如：校外访问 GPU 走阿里云）"
              value={comment}
              onChange={(e) => setComment(e.target.value)}
              className="flex-1 rounded-lg border border-input bg-background px-2.5 py-1.5"
            />
            <button
              type="submit"
              disabled={saving}
              className="rounded-lg bg-primary px-3.5 py-1.5 font-medium text-primary-foreground hover:opacity-90 disabled:opacity-50"
            >
              {saving ? '下发中…' : '保存并热下发'}
            </button>
          </div>
        </form>

        <div className="rounded-xl border border-border bg-card p-5 space-y-3 lg:col-span-3">
          <div className="flex items-center justify-between">
            <div>
              <h2 className="text-sm font-semibold">生效中的两两指定中转策略（{policies.length}）</h2>
              <p className="text-xs text-muted-foreground">未单独配置的节点对仍按默认四级自动选路运行</p>
            </div>
          </div>
          {policies.length === 0 ? (
            <div className="rounded-lg border border-dashed border-border py-8 text-center text-xs text-muted-foreground">
              暂无手动指定的两两中转策略；可点击下方拓扑矩阵任意单元格快速填入节点对
            </div>
          ) : (
            <div className="space-y-2">
              {policies.map((p) => (
                <div
                  key={p.id}
                  className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border bg-muted/20 px-3 py-2 text-xs"
                >
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-semibold">{p.node_a_name || p.node_a_id}</span>
                    <ArrowLeftRight className="h-3.5 w-3.5 text-muted-foreground" />
                    <span className="font-semibold">{p.node_b_name || p.node_b_id}</span>
                    <span className="rounded bg-indigo-500/12 px-1.5 py-0.5 text-[10px] font-medium text-indigo-700 dark:text-indigo-400">
                      {MODE_LABELS[p.mode] || p.mode}
                    </span>
                    {p.relay_name && (
                      <span className="rounded border border-border bg-card px-1.5 py-0.5 font-mono text-[11px]">
                        经由: {p.relay_name}
                      </span>
                    )}
                    {p.comment && <span className="text-muted-foreground">· {p.comment}</span>}
                  </div>
                  <button
                    onClick={async () => {
                      await api(`/api/v1/route-policies/${p.id}`, { method: 'DELETE' });
                      onRefresh();
                      notify('已移除该两两中转策略，恢复默认自动选路');
                    }}
                    className="rounded border border-border p-1 text-red-600 hover:bg-red-500/10"
                    title="删除策略"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </button>
                </div>
              ))}
            </div>
          )}

          {recs.length > 0 && (
            <div className="pt-2 border-t border-border space-y-1.5">
              <div className="flex items-center gap-1.5 text-xs font-medium text-amber-700 dark:text-amber-400">
                <Sparkles className="h-3.5 w-3.5" />
                直连不通节点对 · 最低延迟共同中转推荐
              </div>
              {recs.map((rec) => (
                <div
                  key={`${rec.node_a_id}-${rec.node_b_id}`}
                  className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-amber-500/25 bg-amber-500/8 px-3 py-1.5 text-xs"
                >
                  <span>
                    <b>{rec.node_a_name}</b> ↔ <b>{rec.node_b_name}</b> 建议走{' '}
                    <b className="font-mono">{rec.relay_name}</b>（预估总 RTT ≈ {rec.est_rtt_ms.toFixed(1)} ms）
                  </span>
                  <button
                    onClick={async () => {
                      try {
                        await api('/api/v1/route-policies', {
                          method: 'POST',
                          body: JSON.stringify({
                            network_id: networkId,
                            node_a_id: rec.node_a_id,
                            node_b_id: rec.node_b_id,
                            mode: 'relay-fallback',
                            relay_id: rec.relay_id,
                            comment: '拓扑测绘推荐',
                          }),
                        });
                        onRefresh();
                        notify(`已为 ${rec.node_a_name} ↔ ${rec.node_b_name} 应用推荐中转 ${rec.relay_name}`);
                      } catch (err: any) {
                        notify(err.message);
                      }
                    }}
                    className="rounded bg-primary px-2 py-1 text-[11px] font-medium text-primary-foreground"
                  >
                    一键应用
                  </button>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* 2. Live Pairwise Mesh Topology Matrix */}
      <div className="rounded-xl border border-border bg-card p-5 space-y-3">
        <div>
          <h2 className="text-sm font-semibold">全网两两实测连通矩阵（点击任意格可快速指定中转）</h2>
          <p className="text-xs text-muted-foreground">
            基于各节点实时直连探测与中继心跳汇总 · 绿色=局域网直连 · 蓝色/紫色=经由中继转发 · ★=已配置手动中转策略
          </p>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-xs border-collapse">
            <thead>
              <tr className="border-b border-border text-left text-muted-foreground">
                <th className="py-2 pr-3 font-medium">源 \ 目标</th>
                {nodes.map((col) => (
                  <th key={col.id} className="py-2 px-2 text-center font-medium whitespace-nowrap">
                    <div className="inline-flex items-center gap-1">
                      <span className={`h-1.5 w-1.5 rounded-full ${col.online ? 'bg-emerald-500' : 'bg-zinc-400'}`} />
                      <span>{col.name}</span>
                    </div>
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {nodes.map((row) => (
                <tr key={row.id} className="border-b border-border/60 last:border-0">
                  <td className="py-2 pr-3 font-medium whitespace-nowrap">
                    <div className="flex items-center gap-1.5">
                      <span className={`h-2 w-2 rounded-full ${row.online ? 'bg-emerald-500' : 'bg-zinc-400'}`} />
                      <span>{row.name}</span>
                      <span className="font-mono text-[10px] text-muted-foreground">{row.overlay_ip}</span>
                    </div>
                  </td>
                  {nodes.map((col) => {
                    if (row.id === col.id) {
                      return (
                        <td key={col.id} className="py-1.5 px-2 text-center text-muted-foreground/40">
                          —
                        </td>
                      );
                    }
                    const link = linkMap.get(`${row.id}|${col.id}`);
                    const pol = policyMap.get(`${row.id}|${col.id}`);
                    const isDirect = link?.path_type === 'direct';
                    const isRelayed = link && link.path_type && link.path_type !== 'offline' && link.path_type !== 'direct';
                    const relayShort = link?.relay_id ? (relayNameMap.get(link.relay_id) || link.relay_id) : '';
                    const cellCls = isDirect
                      ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400'
                      : isRelayed
                      ? 'border-indigo-500/30 bg-indigo-500/10 text-indigo-700 dark:text-indigo-400'
                      : 'border-border/60 bg-muted/20 text-muted-foreground';

                    return (
                      <td key={col.id} className="py-1.5 px-1.5 text-center">
                        <button
                          type="button"
                          onClick={() => {
                            setNodeA(row.id);
                            setNodeB(col.id);
                            if (pol) {
                              setMode(pol.mode);
                              setRelayId(pol.relay_id || '');
                            }
                            notify(`已选中 ${row.name} ↔ ${col.name}，可在上方指定中转`);
                          }}
                          title={`${row.name} → ${col.name}${relayShort ? ` (${relayShort})` : ''}${link?.endpoint ? ` · ${link.endpoint}` : ''}`}
                          className={`relative w-full min-w-[78px] rounded-md border px-1.5 py-1 text-[11px] font-mono hover:ring-1 hover:ring-primary ${cellCls}`}
                        >
                          {pol && (
                            <span className="absolute -top-1 -right-1 text-[9px] text-amber-500" title="已配置手动中转策略">
                              ★
                            </span>
                          )}
                          {isDirect ? (
                            <div>直连 {link!.rtt_ms > 0 ? `${link!.rtt_ms.toFixed(1)}ms` : ''}</div>
                          ) : isRelayed ? (
                            <div className="truncate max-w-[110px]">
                              {relayShort ? relayShort.replace(' (节点跳板)', '') : link!.path_type}
                              {link!.rtt_ms > 0 ? ` ${link!.rtt_ms.toFixed(0)}ms` : ''}
                            </div>
                          ) : (
                            <div>—</div>
                          )}
                        </button>
                      </td>
                    );
                  })}
                </tr>
              ))}
              {nodes.length === 0 && (
                <tr>
                  <td colSpan={2} className="py-8 text-center text-muted-foreground">
                    暂无节点数据
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* 3. One-Click Node Jump-Relay Management */}
      <div className="rounded-xl border border-border bg-card p-5 space-y-3">
        <div>
          <h2 className="text-sm font-semibold flex items-center gap-1.5">
            <Radio className="h-4 w-4 text-primary" />
            任意普通客户端节点一键跳板模式（内置无状态 L4 盲转发）
          </h2>
          <p className="text-xs text-muted-foreground mt-0.5">
            开启后该节点自动拉起零加解密开销的内置中继（独立每节点密钥，自动避开端口冲突），即可在上方作为两两节点之间的中转跳板
          </p>
        </div>
        <div className="grid gap-2.5 sm:grid-cols-2 lg:grid-cols-3">
          {nodes.map((n) => (
            <div
              key={n.id}
              className={`rounded-lg border p-3 text-xs flex flex-col justify-between gap-2 ${
                n.relay_active
                  ? 'border-emerald-500/35 bg-emerald-500/5'
                  : 'border-border bg-muted/15'
              }`}
            >
              <div className="flex items-start justify-between gap-2">
                <div>
                  <div className="font-semibold flex items-center gap-1.5">
                    <span className={`h-2 w-2 rounded-full ${n.online ? 'bg-emerald-500' : 'bg-zinc-400'}`} />
                    <span>{n.name}</span>
                    <span className="font-mono text-[10px] text-muted-foreground">{n.overlay_ip}</span>
                  </div>
                  <div className="mt-1 text-[11px] text-muted-foreground font-mono">
                    {n.relay_active ? (
                      <span className="text-emerald-700 dark:text-emerald-400">
                        ● 跳板运行中 · UDP:{n.relay_udp_port} / WSS:{n.relay_wss_port}
                        {n.jump_stats && n.jump_stats.active_peers ? ` · ${n.jump_stats.active_peers} 节点` : ''}
                        {n.jump_stats && n.jump_stats.relayed_bytes ? ` · ${fmtBytes(n.jump_stats.relayed_bytes)}` : ''}
                      </span>
                    ) : n.relay_enabled ? (
                      <span className="text-amber-600 dark:text-amber-400">
                        ○ 已授权跳板（等待节点上线启动）
                      </span>
                    ) : (
                      <span>未开启跳板</span>
                    )}
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => toggleJumpRelay(n.id, n.name, !n.relay_enabled)}
                  className={`shrink-0 rounded-md border px-2.5 py-1 text-[11px] font-medium ${
                    n.relay_enabled
                      ? 'border-emerald-500/40 bg-emerald-500/15 text-emerald-700 hover:bg-emerald-500/25 dark:text-emerald-400'
                      : 'border-border bg-card hover:bg-muted'
                  }`}
                >
                  {n.relay_enabled ? '关闭跳板' : '开启跳板'}
                </button>
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
