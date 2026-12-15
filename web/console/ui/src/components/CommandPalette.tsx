import React, { useEffect, useState } from 'react';
import { Search } from 'lucide-react';
import { NodeItem } from '../api';
import { TabKey } from './FloatingDock';

interface Props {
  open: boolean;
  onClose: () => void;
  onNavigate: (tab: TabKey) => void;
  onOpenShare: () => void;
  onSelectNode: (node: NodeItem) => void;
  nodes: NodeItem[];
}

export function CommandPalette({ open, onClose, onNavigate, onOpenShare, onSelectNode, nodes }: Props) {
  const [q, setQ] = useState('');

  useEffect(() => {
    if (!open) setQ('');
  }, [open]);

  if (!open) return null;

  const actions: { label: string; hint: string; run: () => void }[] = [
    { label: '一键分享设备 / 邀请访客', hint: 'Share Access', run: () => onOpenShare() },
    { label: '前往 设备与拓扑', hint: 'Devices & Topology', run: () => onNavigate('devices') },
    { label: '前往 访问与分享（邀请 / 分组 / ACL）', hint: 'Access & ACL', run: () => onNavigate('access') },
    { label: '前往 中继网络与跳板', hint: 'Relays', run: () => onNavigate('relays') },
    { label: '前往 安全审计（连接流 / 操作日志）', hint: 'Audit', run: () => onNavigate('audit') },
    { label: '前往 系统设置（账号 / CIDR / OIDC）', hint: 'Settings', run: () => onNavigate('settings') },
    ...nodes.map((n) => ({
      label: `查看设备详情: ${n.name} (${n.overlay_ip})`,
      hint: n.online ? '在线' : '离线',
      run: () => {
        onNavigate('devices');
        onSelectNode(n);
      },
    })),
    ...nodes.map((n) => ({
      label: `复制设备 IP: ${n.name} (${n.overlay_ip})`,
      hint: 'Copy IP',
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
            placeholder="搜索功能、分享设备、节点名或 IP..."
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
