export interface Network {
  id: string;
  name: string;
  cidr: string;
  default_action: 'deny' | 'allow';
  description: string;
  warning?: string;
  node_count: number;
  online_count: number;
}

export interface CIDRPreset {
  cidr: string;
  label: string;
  description: string;
  recommended?: boolean;
}

export interface CIDRInfo {
  cidr: string;
  network: string;
  prefix_len: number;
  first_host: string;
  last_host: string;
  usable_hosts: number;
  range_class: string;
  warning?: string;
}

export interface NodeItem {
  id: string;
  network_id: string;
  user_id: string;
  username: string;
  display_name: string;
  group_names: string[];
  name: string;
  hostname: string;
  role: string;
  overlay_ip: string;
  pub_key: string;
  direct_endpoints: string[];
  advertised_routes: string[];
  approved_routes: string[];
  os: string;
  arch: string;
  version: string;
  mode: string;
  online: boolean;
  approved: boolean;
  primary_path: string;
  avg_rtt_ms: number;
  tx_bytes: number;
  rx_bytes: number;
  relay_enabled?: boolean;
  relay_active?: boolean;
  relay_udp_port?: number;
  relay_wss_port?: number;
  relay_priority?: number;
  relay_cert_sha256?: string;
  last_seen: number;
  expires_at: number;
  disabled: boolean;
}

export interface UserItem {
  id: string;
  username: string;
  display_name: string;
  email?: string;
  role: string;
  note: string;
  has_password?: boolean;
  oidc_provider?: string;
  disabled: boolean;
  group_ids: string[];
  group_names: string[];
  last_login_at?: number;
}

export interface GroupItem {
  id: string;
  name: string;
  description: string;
  allowed_relays: string[];
  disable_direct: boolean;
  member_count: number;
}

export interface EffectivePeerAccess {
  node_id: string;
  name: string;
  hostname: string;
  overlay_ip: string;
  role: string;
  online: boolean;
  outbound_ports: string;
  inbound_ports: string;
  visibility: 'bidirectional' | 'outbound_only' | 'inbound_only';
}

export interface EffectiveRelayAccess {
  id: string;
  name: string;
  region: string;
  priority: number;
  allowed: boolean;
}

export interface EffectiveAccessSummary {
  subject_type: 'node' | 'group';
  subject_id: string;
  subject_name: string;
  visible_peers: EffectivePeerAccess[];
  hidden_node_count: number;
  allowed_relays: EffectiveRelayAccess[];
  blocked_relays: EffectiveRelayAccess[];
  relay_restricted: boolean;
  disable_direct: boolean;
  warnings?: string[];
}

export interface InviteItem {
  id: string;
  code: string;
  network_id: string;
  user_id: string;
  username: string;
  group_id: string;
  group_name: string;
  name_prefix: string;
  role: string;
  max_uses: number;
  used_count: number;
  node_ttl_hours: number;
  auto_approve?: boolean;
  expires_at: number;
  note: string;
}

export interface ACLRule {
  id: string;
  network_id: string;
  name: string;
  priority: number;
  enabled: boolean;
  action: 'allow' | 'deny';
  src_type: 'all' | 'group' | 'user' | 'node';
  src_id: string;
  dst_type: 'all' | 'group' | 'user' | 'node' | 'cidr';
  dst_id: string;
  protocols: string;
  ports: string;
  note: string;
  expires_at: number;
}

export interface AuditLogItem {
  id: string;
  actor_user_id: string;
  actor_name: string;
  actor_role: string;
  action: string;
  target_type: string;
  target_id: string;
  detail: string;
  remote_ip: string;
  created_at: number;
}

export interface OIDCSettings {
  enabled: boolean;
  provider: 'github' | 'oidc';
  display_name: string;
  issuer_url: string;
  client_id: string;
  client_secret?: string;
  has_client_secret?: boolean;
  allowed_domains: string;
  auto_create_member: boolean;
  default_group_id: string;
}

export interface RelayItem {
  id: string;
  name: string;
  region: 'lan' | 'edge' | 'fallback' | 'campus' | 'bj' | 'hk';
  priority: number;
  udp_addr: string;
  wss_url: string;
  cert_sha256: string;
  node_id?: string;
  enabled: boolean;
  version?: string;
  online?: boolean;
  active_peers?: number;
  relayed_bytes?: number;
  avg_rtt_ms?: number;
  source?: string;
}

export interface PeerRoutePolicy {
  id: string;
  network_id: string;
  node_a_id: string;
  node_a_name?: string;
  node_b_id: string;
  node_b_name?: string;
  mode: 'direct' | 'relay' | 'relay-fallback';
  relay_id?: string;
  relay_name?: string;
  comment?: string;
  created_at?: number;
}

export interface JumpRelayStatus {
  enabled: boolean;
  active: boolean;
  udp_port?: number;
  wss_port?: number;
  cert_sha256?: string;
  active_peers?: number;
  relayed_bytes?: number;
  error?: string;
}

export interface TopologyNode {
  id: string;
  name: string;
  overlay_ip: string;
  online: boolean;
  os: string;
  role: string;
  version?: string;
  relay_enabled: boolean;
  relay_active: boolean;
  relay_udp_port?: number;
  relay_wss_port?: number;
  relay_priority?: number;
  relay_cert_sha256?: string;
  jump_stats?: JumpRelayStatus;
  relay_rtts?: Record<string, number>;
}

export interface TopologyLink {
  from_node_id: string;
  to_node_id: string;
  path_type: string;
  relay_id?: string;
  endpoint?: string;
  rtt_ms: number;
  direct_reachable: boolean;
  direct_rtt_ms?: number;
}

export interface TopologyRecommendation {
  node_a_id: string;
  node_a_name: string;
  node_b_id: string;
  node_b_name: string;
  relay_id: string;
  relay_name: string;
  est_rtt_ms: number;
}

export interface TopologySnapshot {
  nodes: TopologyNode[];
  relays: RelayItem[];
  links: TopologyLink[];
  policies: PeerRoutePolicy[];
  recommendations: TopologyRecommendation[];
}

export interface UpdateInfo {
  current_version: string;
  latest_version: string;
  update_available: boolean;
  release_url: string;
  release_notes?: string;
}

export function isVersionOutdated(ver?: string, latest?: string): boolean {
  if (!ver || !latest) return false;
  const parse = (s: string) =>
    s.trim().replace(/^v/i, '').split('-')[0].split('.').map((x) => parseInt(x, 10) || 0);
  const a = parse(ver);
  const b = parse(latest);
  for (let i = 0; i < 3; i++) {
    const va = a[i] || 0;
    const vb = b[i] || 0;
    if (va !== vb) return va < vb;
  }
  return false;
}

export interface FlowEvent {
  flow_key: string;
  src_node_id: string;
  src_name: string;
  src_ip: string;
  dst_node_id: string;
  dst_name: string;
  dst_ip: string;
  protocol: string;
  dst_port: number;
  action: 'allowed' | 'blocked';
  rule_name: string;
  path_type: string;
  bytes_tx: number;
  bytes_rx: number;
  packets: number;
  started_at: number;
  last_seen: number;
  active: boolean;
}

export async function api<T = any>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, {
    credentials: 'include',
    headers: { 'Content-Type': 'application/json', ...(init?.headers || {}) },
    ...init,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.error || `HTTP ${res.status}`);
  }
  return data as T;
}

export function fmtBytes(b: number): string {
  if (!b) return '0 B';
  const u = ['B', 'KB', 'MB', 'GB', 'TB'];
  let i = 0;
  let v = b;
  while (v >= 1024 && i < u.length - 1) {
    v /= 1024;
    i++;
  }
  return `${i === 0 ? v : v.toFixed(1)} ${u[i]}`;
}

export function fmtTime(ts: number): string {
  if (!ts) return '—';
  return new Date(ts * 1000).toLocaleString('zh-CN', { hour12: false });
}
