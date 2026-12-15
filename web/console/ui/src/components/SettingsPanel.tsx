import React, { useEffect, useState } from 'react';
import { AlertTriangle, Check, Trash2 } from 'lucide-react';
import { api, CIDRInfo, CIDRPreset, GroupItem, Network, OIDCSettings, UserItem } from '../api';

interface Props {
  isOwner: boolean;
  publicURL: string;
  users: UserItem[];
  groups: GroupItem[];
  networks: Network[];
  cidrPresets: CIDRPreset[];
  retDays: number;
  hostDomain: string;
  requireApproval: boolean;
  oidcCfg: OIDCSettings;
  onSelectNetwork: (id: string) => void;
  onRefresh: () => void;
  notify: (msg: string) => void;
}

export function SettingsPanel({
  isOwner,
  publicURL,
  users,
  groups,
  networks,
  cidrPresets,
  retDays: initialRetDays,
  hostDomain: initialHostDomain,
  requireApproval: initialRequireApproval,
  oidcCfg: initialOidc,
  onSelectNetwork,
  onRefresh,
  notify,
}: Props) {
  const [subTab, setSubTab] = useState<'security' | 'users' | 'networks'>('security');
  const [newUser, setNewUser] = useState({
    username: '',
    display_name: '',
    email: '',
    password: '',
    role: 'member',
    group_id: 'grp-visitors',
    note: '',
  });
  const [newNet, setNewNet] = useState({
    name: '',
    cidr: '10.66.0.0/24',
    default_action: 'deny' as 'deny' | 'allow',
    description: '',
  });
  const [cidrCheck, setCidrCheck] = useState<{ valid: boolean; info?: CIDRInfo; error?: string } | null>(null);
  const [editNet, setEditNet] = useState<{
    id: string;
    name: string;
    cidr: string;
    default_action: 'deny' | 'allow';
    description: string;
    remap_nodes: boolean;
  } | null>(null);

  const [newPwd, setNewPwd] = useState('');
  const [retDays, setRetDays] = useState(initialRetDays);
  const [hostDomain, setHostDomain] = useState(initialHostDomain);
  const [requireApproval, setRequireApproval] = useState(initialRequireApproval);
  const [oidcCfg, setOidcCfg] = useState<OIDCSettings>(initialOidc);

  useEffect(() => { setRetDays(initialRetDays); }, [initialRetDays]);
  useEffect(() => { setHostDomain(initialHostDomain); }, [initialHostDomain]);
  useEffect(() => { setRequireApproval(initialRequireApproval); }, [initialRequireApproval]);
  useEffect(() => { setOidcCfg((prev) => ({ ...initialOidc, client_secret: prev.client_secret || '' })); }, [initialOidc]);

  useEffect(() => {
    if (subTab !== 'networks' || !newNet.cidr.trim()) {
      setCidrCheck(null);
      return;
    }
    api('/api/v1/cidr/validate', { method: 'POST', body: JSON.stringify({ cidr: newNet.cidr }) })
      .then(setCidrCheck)
      .catch(() => {});
  }, [subTab, newNet.cidr]);

  return (
    <div className="space-y-4">
      <div className="inline-flex rounded-xl border border-border bg-muted/50 p-1 text-xs">
        {(
          [
            ['security', '控制面与安全 / SSO'],
            ['users', `成员账号 (${users.length})`],
            ['networks', `网络与 CIDR (${networks.length})`],
          ] as const
        ).map(([k, label]) => (
          <button
            key={k}
            onClick={() => setSubTab(k)}
            className={`rounded-lg px-3.5 py-1.5 font-medium transition-all ${
              subTab === k ? 'bg-card text-foreground shadow-2xs' : 'text-muted-foreground hover:text-foreground'
            }`}
          >
            {label}
          </button>
        ))}
      </div>

      {subTab === 'security' && (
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
                  onRefresh();
                  notify('控制面设置已保存');
                } catch (err: any) {
                  notify(err.message);
                }
              }}
              className="space-y-3 text-xs"
            >
              <div>
                <label className="block text-muted-foreground mb-1">修改当前账号密码（留空则不改）</label>
                <input
                  type="password"
                  value={newPwd}
                  onChange={(e) => setNewPwd(e.target.value)}
                  placeholder="至少 6 位"
                  className="w-full rounded-lg border border-input bg-background px-3 py-2"
                />
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-muted-foreground mb-1">零冲突 hosts 域名后缀</label>
                  <input
                    value={hostDomain}
                    onChange={(e) => setHostDomain(e.target.value)}
                    placeholder="pg（生成 node.pg）"
                    className="w-full rounded-lg border border-input bg-background px-3 py-2 font-mono"
                  />
                </div>
                <div>
                  <label className="block text-muted-foreground mb-1">审计日志保留天数</label>
                  <input
                    type="number"
                    min={1}
                    max={365}
                    value={retDays}
                    onChange={(e) => setRetDays(Number(e.target.value) || 30)}
                    className="w-full rounded-lg border border-input bg-background px-3 py-2 font-mono"
                  />
                </div>
              </div>
              <label className="flex items-center gap-2 rounded-lg border border-border bg-muted/30 px-3 py-2.5">
                <input
                  type="checkbox"
                  checked={requireApproval}
                  onChange={(e) => setRequireApproval(e.target.checked)}
                />
                <span>开启「新设备入网需管理员审批」（批准后 1 秒恢复互通）</span>
              </label>
              <button type="submit" className="rounded-lg bg-primary px-4 py-2 font-medium text-primary-foreground">
                保存基础设置
              </button>
            </form>
          </div>

          <div className="rounded-xl border border-border bg-card p-5 space-y-4">
            <div>
              <h2 className="text-sm font-semibold">OIDC / GitHub 单点登录（SSO）</h2>
              <p className="text-xs text-muted-foreground">
                回调地址：<code className="font-mono">{publicURL}/api/v1/auth/oidc/callback</code>
              </p>
            </div>
            <form
              onSubmit={async (e) => {
                e.preventDefault();
                try {
                  await api('/api/v1/settings', { method: 'PUT', body: JSON.stringify({ oidc: oidcCfg }) });
                  setOidcCfg((c) => ({ ...c, client_secret: '' }));
                  onRefresh();
                  notify('OIDC / GitHub 配置已保存');
                } catch (err: any) {
                  notify(err.message);
                }
              }}
              className="space-y-2.5 text-xs"
            >
              <label className="flex items-center gap-2">
                <input
                  type="checkbox"
                  checked={oidcCfg.enabled}
                  onChange={(e) => setOidcCfg({ ...oidcCfg, enabled: e.target.checked })}
                />
                <span>启用 OIDC / GitHub 登录</span>
              </label>
              <div className="grid grid-cols-2 gap-2.5">
                <select
                  value={oidcCfg.provider}
                  onChange={(e) =>
                    setOidcCfg({
                      ...oidcCfg,
                      provider: e.target.value as any,
                      display_name: e.target.value === 'github' ? 'GitHub' : 'OIDC SSO',
                    })
                  }
                  className="rounded-lg border border-input bg-background px-2.5 py-2"
                >
                  <option value="github">GitHub OAuth App</option>
                  <option value="oidc">通用 OIDC Provider</option>
                </select>
                <input
                  placeholder="按钮显示名称"
                  value={oidcCfg.display_name}
                  onChange={(e) => setOidcCfg({ ...oidcCfg, display_name: e.target.value })}
                  className="rounded-lg border border-input bg-background px-2.5 py-2"
                />
              </div>
              {oidcCfg.provider === 'oidc' && (
                <input
                  placeholder="Issuer URL (如 https://accounts.google.com)"
                  value={oidcCfg.issuer_url}
                  onChange={(e) => setOidcCfg({ ...oidcCfg, issuer_url: e.target.value })}
                  className="w-full rounded-lg border border-input bg-background px-2.5 py-2 font-mono"
                />
              )}
              <div className="grid grid-cols-2 gap-2.5">
                <input
                  placeholder="Client ID"
                  value={oidcCfg.client_id}
                  onChange={(e) => setOidcCfg({ ...oidcCfg, client_id: e.target.value })}
                  className="rounded-lg border border-input bg-background px-2.5 py-2 font-mono"
                />
                <input
                  type="password"
                  placeholder={oidcCfg.has_client_secret ? '已配置（留空不改）' : 'Client Secret'}
                  value={oidcCfg.client_secret || ''}
                  onChange={(e) => setOidcCfg({ ...oidcCfg, client_secret: e.target.value })}
                  className="rounded-lg border border-input bg-background px-2.5 py-2 font-mono"
                />
              </div>
              <div className="grid grid-cols-2 gap-2.5">
                <input
                  placeholder="允许的邮箱域名（逗号分隔，留空不限）"
                  value={oidcCfg.allowed_domains}
                  onChange={(e) => setOidcCfg({ ...oidcCfg, allowed_domains: e.target.value })}
                  className="rounded-lg border border-input bg-background px-2.5 py-2"
                />
                <select
                  value={oidcCfg.default_group_id}
                  onChange={(e) => setOidcCfg({ ...oidcCfg, default_group_id: e.target.value })}
                  className="rounded-lg border border-input bg-background px-2.5 py-2"
                >
                  {groups.map((g) => (
                    <option key={g.id} value={g.id}>默认分组: {g.name}</option>
                  ))}
                </select>
              </div>
              <label className="flex items-center gap-2 text-muted-foreground">
                <input
                  type="checkbox"
                  checked={oidcCfg.auto_create_member}
                  onChange={(e) => setOidcCfg({ ...oidcCfg, auto_create_member: e.target.checked })}
                />
                <span>首次 SSO 登录时自动创建 member 账号</span>
              </label>
              <button
                type="submit"
                disabled={!isOwner}
                className="rounded-lg bg-primary px-4 py-2 font-medium text-primary-foreground disabled:opacity-40"
              >
                {isOwner ? '保存 SSO 配置' : '仅 Owner 可修改 SSO'}
              </button>
            </form>
          </div>
        </div>
      )}

      {subTab === 'users' && (
        <div className="rounded-xl border border-border bg-card p-5 space-y-4">
          <div>
            <h2 className="text-sm font-semibold">成员账号管理（自助门户登录）</h2>
            <p className="text-xs text-muted-foreground">
              设置密码后的成员可直接登录本控制台查看自己被授权的设备并自助绑定新设备；纯访客无需建账号，直接用邀请码入网即可
            </p>
          </div>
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
                setNewUser({
                  username: '',
                  display_name: '',
                  email: '',
                  password: '',
                  role: 'member',
                  group_id: 'grp-visitors',
                  note: '',
                });
                onRefresh();
                notify('成员账号已创建，可直接登录自助门户');
              } catch (err: any) {
                notify(err.message);
              }
            }}
            className="grid grid-cols-2 md:grid-cols-6 gap-2 text-xs pb-4 border-b border-border"
          >
            <input
              required
              placeholder="用户名 (如 alice)"
              value={newUser.username}
              onChange={(e) => setNewUser({ ...newUser, username: e.target.value })}
              className="rounded-lg border border-input bg-background px-2.5 py-1.5"
            />
            <input
              placeholder="显示名称"
              value={newUser.display_name}
              onChange={(e) => setNewUser({ ...newUser, display_name: e.target.value })}
              className="rounded-lg border border-input bg-background px-2.5 py-1.5"
            />
            <input
              type="password"
              placeholder="初始密码（>=6位）"
              value={newUser.password}
              onChange={(e) => setNewUser({ ...newUser, password: e.target.value })}
              className="rounded-lg border border-input bg-background px-2.5 py-1.5"
            />
            <select
              value={newUser.role}
              onChange={(e) => setNewUser({ ...newUser, role: e.target.value })}
              className="rounded-lg border border-input bg-background px-2.5 py-1.5"
            >
              <option value="member">member（自助成员）</option>
              {isOwner && <option value="admin">admin（管理员）</option>}
              {isOwner && <option value="owner">owner（所有者）</option>}
            </select>
            <select
              value={newUser.group_id}
              onChange={(e) => setNewUser({ ...newUser, group_id: e.target.value })}
              className="rounded-lg border border-input bg-background px-2.5 py-1.5"
            >
              <option value="">不自动进组</option>
              {groups.map((g) => (
                <option key={g.id} value={g.id}>分组: {g.name}</option>
              ))}
            </select>
            <button type="submit" className="rounded-lg bg-primary px-3 py-1.5 font-medium text-primary-foreground">
              创建账号
            </button>
          </form>

          <div className="space-y-1.5">
            {users.map((u) => (
              <div
                key={u.id}
                className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border px-3.5 py-2.5 text-xs"
              >
                <div>
                  <span className="font-medium">{u.display_name || u.username}</span>
                  <span className="ml-1.5 font-mono text-muted-foreground">@{u.username}</span>
                  <span className="ml-2 rounded bg-muted px-1.5 py-0.5 font-mono text-[10px]">{u.role}</span>
                  {u.oidc_provider && (
                    <span className="ml-1 rounded bg-indigo-500/10 px-1.5 py-0.5 text-[10px] text-indigo-600">
                      {u.oidc_provider}
                    </span>
                  )}
                  {u.group_names?.length > 0 && (
                    <span className="ml-2 text-muted-foreground">[{u.group_names.join(', ')}]</span>
                  )}
                </div>
                <div className="flex items-center gap-3">
                  <button
                    onClick={async () => {
                      const pw = prompt(`为 ${u.username} 设置新登录密码（至少 6 位）：`);
                      if (!pw) return;
                      try {
                        await api(`/api/v1/users/${u.id}/password`, {
                          method: 'PUT',
                          body: JSON.stringify({ password: pw }),
                        });
                        onRefresh();
                        notify(`已重置 ${u.username} 密码`);
                      } catch (err: any) {
                        notify(err.message);
                      }
                    }}
                    className="text-primary hover:underline"
                  >
                    设密码
                  </button>
                  {u.id !== 'usr-admin' && (
                    <button
                      onClick={async () => {
                        if (!confirm(`确认删除账号 ${u.username}？`)) return;
                        await api(`/api/v1/users/${u.id}`, { method: 'DELETE' });
                        onRefresh();
                      }}
                      className="text-red-600 hover:underline"
                    >
                      删除
                    </button>
                  )}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {subTab === 'networks' && (
        <div className="grid gap-4 lg:grid-cols-2">
          <div className="rounded-xl border border-border bg-card p-5 space-y-4">
            <div>
              <h2 className="text-sm font-semibold">创建自定义私有网段（RFC 1918 / CGNAT）</h2>
              <p className="text-xs text-muted-foreground">
                支持任意合法私网段（10.0.0.0/8、172.16.0.0/12、192.168.0.0/16、100.64.0.0/10，前缀 /16–/29）
              </p>
            </div>
            <div className="flex flex-wrap gap-1.5">
              {cidrPresets.map((p) => (
                <button
                  key={p.cidr}
                  type="button"
                  onClick={() => setNewNet({ ...newNet, cidr: p.cidr })}
                  className={`rounded-lg border px-2.5 py-1 text-xs font-mono ${
                    newNet.cidr === p.cidr
                      ? 'border-primary bg-primary text-primary-foreground'
                      : 'border-border bg-muted/40 hover:bg-muted'
                  }`}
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
                  onSelectNetwork(n.id);
                  onRefresh();
                  notify(`已创建网络 ${n.name} (${n.cidr})`);
                } catch (err: any) {
                  notify(err.message);
                }
              }}
              className="space-y-3"
            >
              <div className="grid grid-cols-2 gap-2.5">
                <input
                  required
                  placeholder="网络名称（如 研发测试网）"
                  value={newNet.name}
                  onChange={(e) => setNewNet({ ...newNet, name: e.target.value })}
                  className="rounded-lg border border-input bg-background px-2.5 py-1.5 text-xs"
                />
                <input
                  required
                  placeholder="自定义 CIDR，如 10.8.0.0/24"
                  value={newNet.cidr}
                  onChange={(e) => setNewNet({ ...newNet, cidr: e.target.value })}
                  className="rounded-lg border border-input bg-background px-2.5 py-1.5 text-xs font-mono"
                />
              </div>
              {cidrCheck && (
                <div
                  className={`rounded-lg border p-2.5 text-xs ${
                    cidrCheck.valid
                      ? 'border-emerald-500/30 bg-emerald-500/8'
                      : 'border-red-500/30 bg-red-500/8 text-red-600'
                  }`}
                >
                  {cidrCheck.valid && cidrCheck.info ? (
                    <div className="space-y-1">
                      <div className="flex items-center gap-1.5 font-medium text-emerald-700 dark:text-emerald-400">
                        <Check className="h-3.5 w-3.5" />
                        有效私网段 ({cidrCheck.info.range_class}) · {cidrCheck.info.first_host} – {cidrCheck.info.last_host}（{cidrCheck.info.usable_hosts} 主机）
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
                <select
                  value={newNet.default_action}
                  onChange={(e) => setNewNet({ ...newNet, default_action: e.target.value as any })}
                  className="rounded-lg border border-input bg-background px-2.5 py-1.5 text-xs"
                >
                  <option value="deny">默认策略: 零信任拒绝 (推荐)</option>
                  <option value="allow">默认策略: 全网互通</option>
                </select>
                <input
                  placeholder="说明（选填）"
                  value={newNet.description}
                  onChange={(e) => setNewNet({ ...newNet, description: e.target.value })}
                  className="rounded-lg border border-input bg-background px-2.5 py-1.5 text-xs"
                />
              </div>
              <button
                type="submit"
                disabled={cidrCheck !== null && !cidrCheck.valid}
                className="rounded-lg bg-primary px-4 py-1.5 text-xs font-medium text-primary-foreground disabled:opacity-40"
              >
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
                      onClick={() =>
                        setEditNet({
                          id: n.id,
                          name: n.name,
                          cidr: n.cidr,
                          default_action: n.default_action,
                          description: n.description,
                          remap_nodes: true,
                        })
                      }
                      className="rounded border border-border px-2 py-1 hover:bg-muted"
                    >
                      修改 CIDR
                    </button>
                    {n.id !== 'net-default' && (
                      <button
                        onClick={async () => {
                          await api(`/api/v1/networks/${n.id}`, { method: 'DELETE' });
                          onRefresh();
                        }}
                        className="rounded border border-border p-1 text-red-600"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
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
                    onRefresh();
                    notify('网络网段已更新并实时推送至全部节点');
                  } catch (err: any) {
                    notify(err.message);
                  }
                }}
                className="rounded-lg border border-primary/40 bg-muted/30 p-3.5 space-y-2.5 text-xs"
              >
                <div className="font-semibold">编辑网络：{editNet.name}</div>
                <div className="grid grid-cols-2 gap-2">
                  <input
                    value={editNet.name}
                    onChange={(e) => setEditNet({ ...editNet, name: e.target.value })}
                    className="rounded border border-input bg-background px-2 py-1"
                  />
                  <input
                    value={editNet.cidr}
                    onChange={(e) => setEditNet({ ...editNet, cidr: e.target.value })}
                    className="rounded border border-input bg-background px-2 py-1 font-mono"
                  />
                </div>
                <label className="flex items-center gap-2 text-muted-foreground">
                  <input
                    type="checkbox"
                    checked={editNet.remap_nodes}
                    onChange={(e) => setEditNet({ ...editNet, remap_nodes: e.target.checked })}
                  />
                  变更网段时自动按新 CIDR 重新分配已有节点的覆盖 IP 并实时下发
                </label>
                <div className="flex gap-2">
                  <button type="submit" className="rounded bg-primary px-3 py-1 text-primary-foreground">
                    保存并推送
                  </button>
                  <button
                    type="button"
                    onClick={() => setEditNet(null)}
                    className="rounded border border-border px-3 py-1"
                  >
                    取消
                  </button>
                </div>
              </form>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
