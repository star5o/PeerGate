package protocol

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/curve25519"
)

// Version is the canonical PeerGate release version (overridden at build time via -ldflags -X).
var Version = "0.3.6"

// Wire framing constants.
// Magic "PG" (0x50, 0x47) is guaranteed disjoint from WireGuard packet type bytes (1..4).
const (
	FrameMagic0 byte = 'P'
	FrameMagic1 byte = 'G'

	FrameHeaderSize = 4
	PubKeySize      = 32
	RelayDataHeader = FrameHeaderSize + PubKeySize // 36 bytes
	ProbePacketSize = FrameHeaderSize + 8 + PubKeySize + 8 // 52 bytes

	TypeProbePing      byte = 0x01
	TypeProbePong      byte = 0x02
	TypeRelayAuth      byte = 0x10
	TypeRelayAuthOK    byte = 0x11
	TypeRelayData      byte = 0x12
	TypeRelayKeepalive byte = 0x13
	TypeRelayReauth    byte = 0x14
)

// Default ports strictly within 30000-32767.
const (
	DefaultServerPort    = 31080
	DefaultLocalAPIPort  = 31090
	DefaultDirectUDPPort = 31820
	DefaultLANRelayPort  = 31821
	DefaultRelayUDPPort  = 31820
	DefaultRelayWSSPort  = 31443
)

// Path modes & labels.
const (
	ModeAuto       = "auto"
	ModeDirectOnly = "direct"
	ModeRelay      = "relay"
	ModeFallback   = "fallback"

	// Per-pair route policy override modes.
	RouteModeAuto          = "auto"
	RouteModeDirect        = "direct"
	RouteModeRelay         = "relay"
	RouteModeRelayFallback = "relay-fallback"

	PathDirect      = "direct"
	PathLANRelay    = "lan-relay"
	PathRelayUDP    = "relay-udp"
	PathRelayWSS    = "relay-wss"
	PathFallbackWSS = "fallback-wss"
	PathNone        = "offline"
)

// NormalizeMode maps canonical routing modes (and legacy short aliases) to canonical values.
func NormalizeMode(mode string) (string, bool) {
	switch mode {
	case ModeAuto:
		return ModeAuto, true
	case ModeDirectOnly:
		return ModeDirectOnly, true
	case ModeRelay, "bj":
		return ModeRelay, true
	case ModeFallback, "hk":
		return ModeFallback, true
	default:
		return "", false
	}
}

// NormalizeRegion maps relay tier names to canonical values: lan | edge | fallback.
func NormalizeRegion(region string) string {
	switch region {
	case "lan", "campus":
		return "lan"
	case "fallback", "hk":
		return "fallback"
	default:
		return "edge"
	}
}

// KeyPair stores a WireGuard Curve25519 key pair in standard base64 form.
type KeyPair struct {
	PrivateKey string
	PublicKey  string
}

// String redacts the private key so accidental logging never leaks secrets.
func (k KeyPair) String() string {
	return fmt.Sprintf("KeyPair{pub=%s, priv=[REDACTED]}", k.PublicKey)
}

// GenerateKeyPair creates a fresh WireGuard Curve25519 key pair.
func GenerateKeyPair() (KeyPair, error) {
	var priv [32]byte
	if _, err := rand.Read(priv[:]); err != nil {
		return KeyPair{}, err
	}
	// Clamp per RFC 7748 / WireGuard spec.
	priv[0] &= 248
	priv[31] &= 127
	priv[31] |= 64

	var pub [32]byte
	curve25519.ScalarBaseMult(&pub, &priv)
	return KeyPair{
		PrivateKey: base64.StdEncoding.EncodeToString(priv[:]),
		PublicKey:  base64.StdEncoding.EncodeToString(pub[:]),
	}, nil
}

// PublicKeyFromPrivate derives the base64 public key from a base64 private key.
func PublicKeyFromPrivate(privB64 string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(privB64))
	if err != nil || len(raw) != 32 {
		return "", errors.New("invalid WireGuard private key")
	}
	var priv, pub [32]byte
	copy(priv[:], raw)
	curve25519.ScalarBaseMult(&pub, &priv)
	return base64.StdEncoding.EncodeToString(pub[:]), nil
}

// DecodePubKey decodes a base64 WireGuard public key into 32 raw bytes.
func DecodePubKey(pubB64 string) ([32]byte, error) {
	var out [32]byte
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(pubB64))
	if err != nil || len(raw) != 32 {
		return out, errors.New("invalid WireGuard public key")
	}
	copy(out[:], raw)
	return out, nil
}

// EncodePubKey encodes a 32-byte public key to standard base64.
func EncodePubKey(pub [32]byte) string {
	return base64.StdEncoding.EncodeToString(pub[:])
}

// KeyBase64ToHex converts a base64 WG key into lowercase hex (for wireguard-go UAPI).
func KeyBase64ToHex(b64 string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil || len(raw) != 32 {
		return "", errors.New("invalid key length")
	}
	return hex.EncodeToString(raw), nil
}

// IsPeerGateFrame reports whether pkt begins with the PeerGate 2-byte magic.
func IsPeerGateFrame(pkt []byte) bool {
	return len(pkt) >= FrameHeaderSize && pkt[0] == FrameMagic0 && pkt[1] == FrameMagic1
}

// BuildProbePacket constructs a 52-byte Ping or Pong direct UDP probe.
func BuildProbePacket(pktType byte, nonce uint64, senderPub [32]byte, tsNano int64) []byte {
	buf := make([]byte, ProbePacketSize)
	buf[0] = FrameMagic0
	buf[1] = FrameMagic1
	buf[2] = pktType
	buf[3] = 0
	binary.BigEndian.PutUint64(buf[4:12], nonce)
	copy(buf[12:44], senderPub[:])
	binary.BigEndian.PutUint64(buf[44:52], uint64(tsNano))
	return buf
}

// ParseProbePacket parses a 52-byte direct UDP probe packet.
func ParseProbePacket(pkt []byte) (pktType byte, nonce uint64, pub [32]byte, tsNano int64, ok bool) {
	if len(pkt) != ProbePacketSize || pkt[0] != FrameMagic0 || pkt[1] != FrameMagic1 {
		return 0, 0, pub, 0, false
	}
	if pkt[2] != TypeProbePing && pkt[2] != TypeProbePong {
		return 0, 0, pub, 0, false
	}
	nonce = binary.BigEndian.Uint64(pkt[4:12])
	copy(pub[:], pkt[12:44])
	tsNano = int64(binary.BigEndian.Uint64(pkt[44:52]))
	return pkt[2], nonce, pub, tsNano, true
}

// BuildRelayDataFrame wraps a WireGuard payload with the 36-byte relay routing header.
func BuildRelayDataFrame(dstPub [32]byte, wgPayload []byte) []byte {
	buf := make([]byte, RelayDataHeader+len(wgPayload))
	buf[0] = FrameMagic0
	buf[1] = FrameMagic1
	buf[2] = TypeRelayData
	buf[3] = 0
	copy(buf[4:36], dstPub[:])
	copy(buf[36:], wgPayload)
	return buf
}

// BuildRelayKeepalive builds a 12-byte relay keepalive / RTT probe packet.
func BuildRelayKeepalive(tsNano int64) []byte {
	buf := make([]byte, 12)
	buf[0] = FrameMagic0
	buf[1] = FrameMagic1
	buf[2] = TypeRelayKeepalive
	buf[3] = 0
	binary.BigEndian.PutUint64(buf[4:12], uint64(tsNano))
	return buf
}

// RelayTicket is an HMAC-SHA256 signed stateless authorization token issued by the control plane.
type RelayTicket struct {
	NodeID    string `json:"node_id"`
	PubKey    string `json:"pub_key"`
	NetworkID string `json:"network_id"`
	ExpiresAt int64  `json:"expires_at"`
	Signature string `json:"signature"`
}

func (t RelayTicket) signingPayload() string {
	return fmt.Sprintf("%s|%s|%s|%d", t.NodeID, t.PubKey, t.NetworkID, t.ExpiresAt)
}

// Sign signs the relay ticket using the shared relay secret.
func (t *RelayTicket) Sign(secret string) {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(t.signingPayload()))
	t.Signature = base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// Verify checks ticket HMAC signature and expiration.
func (t RelayTicket) Verify(secret string, now time.Time) error {
	if secret == "" {
		return errors.New("relay secret not configured")
	}
	if t.PubKey == "" || t.NodeID == "" {
		return errors.New("incomplete relay ticket")
	}
	if now.Unix() > t.ExpiresAt {
		return errors.New("relay ticket expired")
	}
	if _, err := DecodePubKey(t.PubKey); err != nil {
		return fmt.Errorf("ticket pubkey invalid: %w", err)
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(t.signingPayload()))
	expected := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(expected), []byte(t.Signature)) {
		return errors.New("invalid relay ticket signature")
	}
	return nil
}

// PortRange represents an inclusive TCP/UDP port range.
type PortRange struct {
	Start uint16 `json:"start"`
	End   uint16 `json:"end"`
}

// ParsePortRanges parses "*", "22", "22,80,443,8000-8090" into PortRange slices.
func ParsePortRanges(spec string) ([]PortRange, error) {
	s := strings.TrimSpace(spec)
	if s == "" || s == "*" || strings.EqualFold(s, "all") {
		return []PortRange{{Start: 0, End: 65535}}, nil
	}
	parts := strings.Split(s, ",")
	out := make([]PortRange, 0, len(parts))
	for _, part := range parts {
		p := strings.TrimSpace(part)
		if p == "" {
			continue
		}
		if strings.Contains(p, "-") {
			bounds := strings.SplitN(p, "-", 2)
			a, err1 := strconv.Atoi(strings.TrimSpace(bounds[0]))
			b, err2 := strconv.Atoi(strings.TrimSpace(bounds[1]))
			if err1 != nil || err2 != nil || a < 1 || b > 65535 || a > b {
				return nil, fmt.Errorf("invalid port range %q", p)
			}
			out = append(out, PortRange{Start: uint16(a), End: uint16(b)})
		} else {
			v, err := strconv.Atoi(p)
			if err != nil || v < 1 || v > 65535 {
				return nil, fmt.Errorf("invalid port %q", p)
			}
			out = append(out, PortRange{Start: uint16(v), End: uint16(v)})
		}
	}
	if len(out) == 0 {
		return nil, errors.New("empty port specification")
	}
	return out, nil
}

// PeerInfo describes another node this node is permitted to talk with.
type PeerInfo struct {
	NodeID          string   `json:"node_id"`
	Name            string   `json:"name"`
	Hostname        string   `json:"hostname,omitempty"` // managed local hostname, e.g. gpu-01.pg
	UserID          string   `json:"user_id"`
	Username        string   `json:"username"`
	Groups          []string `json:"groups"`
	OverlayIP       string   `json:"overlay_ip"`
	PubKey          string   `json:"pub_key"`
	DirectEndpoints []string `json:"direct_endpoints"`
	ApprovedRoutes  []string `json:"approved_routes,omitempty"` // LAN subnets reachable via this peer
	Online          bool     `json:"online"`
	OS              string   `json:"os"`
	Role            string   `json:"role"`
	AllowedPorts    string   `json:"allowed_ports,omitempty"`    // human summary of what local node can access on this peer
	RouteMode       string   `json:"route_mode,omitempty"`       // optional pairwise policy: direct | relay | relay-fallback
	RouteRelayID    string   `json:"route_relay_id,omitempty"`
	ReachableRelays []string `json:"reachable_relays,omitempty"` // sorted relay IDs this peer is currently authenticated on
}

// RelayInfo describes a stateless PeerGate L4 relay (standalone or node-hosted jump relay).
type RelayInfo struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Region     string `json:"region"`   // lan | edge | fallback
	Priority   int    `json:"priority"` // lower = preferred (lan=10, jump=20, edge=50, fallback=90)
	UDPAddr    string `json:"udp_addr,omitempty"`
	WSSURL     string `json:"wss_url,omitempty"`
	CertSHA256 string `json:"cert_sha256,omitempty"`
	NodeID     string `json:"node_id,omitempty"` // non-empty when hosted by a client node in jump-relay mode
	Enabled    bool   `json:"enabled"`
}

// JumpRelayConfig instructs a client node to host an embedded stateless L4 relay hub.
type JumpRelayConfig struct {
	Enabled  bool   `json:"enabled"`
	UDPPort  int    `json:"udp_port,omitempty"`
	WSSPort  int    `json:"wss_port,omitempty"`
	Secret   string `json:"secret,omitempty"` // per-node HMAC secret (never the global relay secret)
	Priority int    `json:"priority,omitempty"`
}

// JumpRelayStatus reports live status of a client node's embedded stateless jump-relay.
type JumpRelayStatus struct {
	Enabled      bool   `json:"enabled"`
	Active       bool   `json:"active"`
	UDPPort      int    `json:"udp_port,omitempty"`
	WSSPort      int    `json:"wss_port,omitempty"`
	CertSHA256   string `json:"cert_sha256,omitempty"`
	ActivePeers  int    `json:"active_peers,omitempty"`
	RelayedBytes uint64 `json:"relayed_bytes,omitempty"`
	Error        string `json:"error,omitempty"`
}

// PeerRoutePolicy defines a symmetric pairwise routing override between two nodes (NodeA <-> NodeB).
type PeerRoutePolicy struct {
	ID        string `json:"id"`
	NetworkID string `json:"network_id"`
	NodeAID   string `json:"node_a_id"`
	NodeAName string `json:"node_a_name,omitempty"`
	NodeBID   string `json:"node_b_id"`
	NodeBName string `json:"node_b_name,omitempty"`
	Mode      string `json:"mode"`               // direct | relay | relay-fallback
	RelayID   string `json:"relay_id,omitempty"` // standalone relay ID or "node-<id>" jump relay
	RelayName string `json:"relay_name,omitempty"`
	Comment   string `json:"comment,omitempty"`
	CreatedAt int64  `json:"created_at,omitempty"`
}

// CompiledRule is a concrete inbound ACL rule evaluated inside the target node's AuditingTUN.
type CompiledRule struct {
	RuleID     string      `json:"rule_id"`
	RuleName   string      `json:"rule_name"`
	Priority   int         `json:"priority"`
	Action     string      `json:"action"` // allow | deny
	SrcNodeID  string      `json:"src_node_id"`
	SrcName    string      `json:"src_name"`
	SrcIP      string      `json:"src_ip"`
	DstCIDR    string      `json:"dst_cidr,omitempty"` // empty = local node overlay IP; CIDR = approved subnet target
	Protocols  []string    `json:"protocols"`          // tcp, udp, icmp, all
	PortRanges []PortRange `json:"port_ranges"`
}

// NodeConfigBundle is pushed from the control plane to each node and cached locally.
type NodeConfigBundle struct {
	ConfigVersion    int64          `json:"config_version"`
	GeneratedAt      int64          `json:"generated_at"`
	NetworkID        string         `json:"network_id"`
	NetworkName      string         `json:"network_name"`
	NetworkCIDR      string         `json:"network_cidr"`
	HostDomain       string         `json:"host_domain,omitempty"` // default "pg"
	NodeID           string         `json:"node_id"`
	NodeName         string         `json:"node_name"`
	OverlayIP        string         `json:"overlay_ip"`
	Role             string         `json:"role"`
	Approved         bool           `json:"approved"`
	DefaultAction    string         `json:"default_action"` // deny (recommended) | allow
	AdvertisedRoutes []string       `json:"advertised_routes,omitempty"`
	ApprovedRoutes   []string       `json:"approved_routes,omitempty"`
	Peers            []PeerInfo     `json:"peers"`
	InboundRules     []CompiledRule `json:"inbound_rules"`
	Relays           []RelayInfo            `json:"relays"`
	RelayTicket      RelayTicket            `json:"relay_ticket"`
	RelayTickets     map[string]RelayTicket `json:"relay_tickets,omitempty"`
	JumpRelay        *JumpRelayConfig       `json:"jump_relay,omitempty"`
}

// PeerPathState is live runtime telemetry for a peer reported by a node.
type PeerPathState struct {
	PeerNodeID      string  `json:"peer_node_id"`
	PeerPubKey      string  `json:"peer_pub_key"`
	PeerIP          string  `json:"peer_ip"`
	PathType        string  `json:"path_type"` // direct | lan-relay | relay-udp | relay-wss | fallback-wss | offline
	RelayID         string  `json:"relay_id,omitempty"`
	Endpoint        string  `json:"endpoint"`
	RTTMs           float64 `json:"rtt_ms"`
	DirectReachable bool    `json:"direct_reachable,omitempty"`
	DirectRTTMs     float64 `json:"direct_rtt_ms,omitempty"`
	DataPlaneAlive  bool    `json:"data_plane_alive,omitempty"`
	TxBytes         uint64  `json:"tx_bytes"`
	RxBytes         uint64  `json:"rx_bytes"`
	LastHandshake   int64   `json:"last_handshake"`
}

// FlowEvent records an allowed or blocked L3/L4 connection observed on a node.
type FlowEvent struct {
	FlowKey   string `json:"flow_key"`
	SrcNodeID string `json:"src_node_id"`
	SrcName   string `json:"src_name"`
	SrcIP     string `json:"src_ip"`
	DstNodeID string `json:"dst_node_id"`
	DstName   string `json:"dst_name"`
	DstIP     string `json:"dst_ip"`
	Protocol  string `json:"protocol"` // tcp | udp | icmp
	DstPort   uint16 `json:"dst_port"`
	Action    string `json:"action"` // allowed | blocked
	RuleName  string `json:"rule_name"`
	PathType  string `json:"path_type"`
	BytesTx   uint64 `json:"bytes_tx"`
	BytesRx   uint64 `json:"bytes_rx"`
	Packets   uint64 `json:"packets"`
	StartedAt int64  `json:"started_at"`
	LastSeen  int64  `json:"last_seen"`
	Active    bool   `json:"active"`
}

// NodeHeartbeat is sent periodically from node to control plane over /ws/node.
type NodeHeartbeat struct {
	OS               string          `json:"os"`
	Arch             string          `json:"arch"`
	Version          string          `json:"version"`
	Mode             string          `json:"mode"`
	DirectEndpoints  []string        `json:"direct_endpoints"`
	AdvertisedRoutes []string        `json:"advertised_routes,omitempty"`
	PeerStates       []PeerPathState `json:"peer_states"`
	PrimaryPath      string             `json:"primary_path"`
	AvgRTTMs         float64            `json:"avg_rtt_ms"`
	TxBytes          uint64             `json:"tx_bytes"`
	RxBytes          uint64             `json:"rx_bytes"`
	RelayVersions    map[string]string  `json:"relay_versions,omitempty"`
	RelayRTTMs       map[string]float64 `json:"relay_rtt_ms,omitempty"`
	JumpRelay        *JumpRelayStatus   `json:"jump_relay,omitempty"`
	JumpRelayWanted  *bool              `json:"jump_relay_wanted,omitempty"`
}

// WSMessage is the JSON envelope for /ws/node bidirectional control messages.
type WSMessage struct {
	Type    string `json:"type"` // auth | config_push | heartbeat | flow_report | kick | ping | pong
	Payload any    `json:"payload,omitempty"`
}
