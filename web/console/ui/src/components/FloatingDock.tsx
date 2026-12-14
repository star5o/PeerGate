import React from 'react';
import {
  Activity,
  FileClock,
  Globe,
  Laptop,
  LogOut,
  Moon,
  Network as NetworkIcon,
  Radar,
  Route,
  Settings,
  ShieldCheck,
  Sun,
  Users,
} from 'lucide-react';

export type TabKey = 'overview' | 'nodes' | 'topology' | 'acl' | 'users' | 'flows' | 'audit' | 'relays' | 'networks' | 'settings';

interface Props {
  active: TabKey;
  onSelect: (tab: TabKey) => void;
  dark: boolean;
  onToggleTheme: () => void;
  onLogout: () => void;
  activeFlowsCount: number;
  blockedFlowsCount: number;
  pendingNodesCount?: number;
}

const ITEMS: { key: TabKey; label: string; icon: React.ComponentType<{ className?: string }> }[] = [
  { key: 'overview', label: '概览', icon: Activity },
  { key: 'nodes', label: '设备', icon: Laptop },
  { key: 'topology', label: '拓扑与中转', icon: Route },
  { key: 'acl', label: '权限 ACL', icon: ShieldCheck },
  { key: 'users', label: '成员与邀请', icon: Users },
  { key: 'flows', label: '连接审计', icon: Radar },
  { key: 'audit', label: '操作审计', icon: FileClock },
  { key: 'relays', label: '中继', icon: Globe },
  { key: 'networks', label: '网络 CIDR', icon: NetworkIcon },
  { key: 'settings', label: '设置', icon: Settings },
];

export function FloatingDock({
  active,
  onSelect,
  dark,
  onToggleTheme,
  onLogout,
  activeFlowsCount,
  blockedFlowsCount,
  pendingNodesCount = 0,
}: Props) {
  return (
    <div className="fixed bottom-4 left-1/2 z-40 -translate-x-1/2 px-3 max-w-[96vw]">
      <nav
        aria-label="主导航"
        className="flex items-center gap-1 rounded-2xl border border-border bg-card/90 px-2 py-1.5 shadow-lg backdrop-blur-md"
      >
        {ITEMS.map((item) => {
          const Icon = item.icon;
          const isActive = active === item.key;
          return (
            <button
              key={item.key}
              onClick={() => onSelect(item.key)}
              title={item.label}
              className={`group relative flex items-center gap-1.5 rounded-xl px-2.5 py-2 text-xs font-medium transition-all ${
                isActive
                  ? 'bg-primary text-primary-foreground shadow-xs'
                  : 'text-muted-foreground hover:bg-muted hover:text-foreground'
              }`}
            >
              <Icon className="h-4 w-4 shrink-0" />
              <span className="hidden md:inline whitespace-nowrap">{item.label}</span>
              {item.key === 'nodes' && pendingNodesCount > 0 && (
                <span className="ml-0.5 rounded-full bg-amber-500/15 px-1.5 py-0.5 text-[10px] leading-none font-mono text-amber-600 dark:text-amber-400">
                  {pendingNodesCount}
                </span>
              )}
              {item.key === 'flows' && (activeFlowsCount > 0 || blockedFlowsCount > 0) && (
                <span
                  className={`ml-0.5 rounded-full px-1.5 py-0.5 text-[10px] leading-none font-mono ${
                    blockedFlowsCount > 0
                      ? 'bg-red-500/15 text-red-600 dark:text-red-400'
                      : 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-400'
                  }`}
                >
                  {activeFlowsCount}
                </span>
              )}
            </button>
          );
        })}

        <div className="mx-1 h-5 w-px bg-border" />

        <button
          onClick={onToggleTheme}
          title={dark ? '切换到浅色模式' : '切换到深色模式'}
          className="flex h-8 w-8 items-center justify-center rounded-xl text-muted-foreground hover:bg-muted hover:text-foreground"
        >
          {dark ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
        </button>
        <button
          onClick={onLogout}
          title="退出登录"
          className="flex h-8 w-8 items-center justify-center rounded-xl text-muted-foreground hover:bg-red-500/10 hover:text-red-600"
        >
          <LogOut className="h-4 w-4" />
        </button>
      </nav>
    </div>
  );
}
