import React, { useEffect, useState } from 'react';
import { Search } from 'lucide-react';
import { NodeItem } from '../api';
import { TabKey } from './FloatingDock';

interface Props {
  open: boolean;
  onClose: () => void;
  onNavigate: (tab: TabKey) => void;
  nodes: NodeItem[];
}

export function CommandPalette({ open, onClose, onNavigate, nodes }: Props) {
  const [q, setQ] = useState('');

  useEffect(() => {
    if (!open) setQ('');
  }, [open]);

  if (!open) return null;

  const actions: { label: string; hint: string; run: () => void }[] = [
    { label: '前往 概览', hint: 'Overview', run: () => onNavigate('overview') },
    { label: '前往 设备列表', hint: 'Nodes', run: () => onNavigate('nodes') },
    { label: '前往 拓扑探测与两两指定中转', hint: 'Topology & Jump', run: () => onNavigate('topology') },
    { label: '前往 权限矩阵 (ACL)', hint: 'ACL', run: () => onNavigate('acl') },
    { label: '前往 成员与生成邀请码', hint: 'Invites', run: () => onNavigate('users') },
    { label: '前往 连接审计（谁连了谁）', hint: 'Flow Audit', run: () => onNavigate('flows') },
    { label: '前往 管理操作审计日志', hint: 'Audit Log', run: () => onNavigate('audit') },
    { label: '前往 中继节点管理', hint: 'Relays', run: () => onNavigate('relays') },
    { label: '前往 自定义网络与 CIDR', hint: 'CIDR', run: () => onNavigate('networks') },
    { label: '前往 系统设置', hint: 'Settings', run: () => onNavigate('settings') },
    ...nodes.map((n) => ({
      label: `复制设备 IP: ${n.name} (${n.overlay_ip})`,
      hint: n.online ? '在线' : '离线',
      run: () => navigator.clipboard?.writeText(n.overlay_ip),
    })),
  ].filter((a) => !q.trim() || a.label.toLowerCase().includes(q.toLowerCase()) || a.hint.toLowerCase().includes(q.toLowerCase()));

  return (
    <div className="fixed inset-0 z-50 flex items-start justify-center bg-black/40 pt-[14vh] p-4 backdrop-blur-xs" onClick={onClose}>
      <div className="w-full max-w-lg overflow-hidden rounded-xl border border-border bg-card shadow-2xl" onClick={(e) => e.stopPropagation()}>
        <div className="flex items-center gap-2 border-b border-border px-3.5 py-2.5">
          <Search className="h-4 w-4 text-muted-foreground" />
          <input
            autoFocus
            value={q}
            onChange={(e) => setQ(e.target.value)}
            placeholder="搜索页面、设备名或覆盖 IP..."
            className="w-full bg-transparent text-sm outline-none placeholder:text-muted-foreground"
          />
          <kbd className="rounded border border-border bg-muted px-1.5 py-0.5 text-[10px] font-mono text-muted-foreground">ESC</kbd>
        </div>
        <div className="max-h-72 overflow-y-auto p-1.5">
          {actions.length === 0 ? (
            <div className="py-8 text-center text-xs text-muted-foreground">无匹配结果</div>
          ) : (
            actions.map((a, idx) => (
              <button
                key={idx}
                onClick={() => {
                  a.run();
                  onClose();
                }}
                className="flex w-full items-center justify-between rounded-lg px-3 py-2 text-left text-sm hover:bg-muted"
              >
                <span>{a.label}</span>
                <span className="text-xs text-muted-foreground font-mono">{a.hint}</span>
              </button>
            ))
          )}
        </div>
      </div>
    </div>
  );
}
