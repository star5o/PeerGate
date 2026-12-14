package e2e_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/star5o/peergate/internal/relay"
	"github.com/star5o/peergate/internal/server"
	"github.com/star5o/peergate/internal/store"
	"github.com/star5o/peergate/pkg/engine"
	"github.com/star5o/peergate/pkg/protocol"
	"golang.zx2c4.com/wireguard/tun"
)

// memTUN is an in-memory tun.Device allowing full real wireguard-go Noise_IKpsk2 handshakes,
// AuditingTUN ACL filtering, and multi-transport routing E2E tests without root privileges.
type memTUN struct {
	name   string
	mtu    int
	txCh   chan []byte // test writes outbound IPv4 packets here -> wireguard-go reads them
	rxCh   chan []byte // wireguard-go writes decrypted allowed IPv4 packets here -> test inspects them
	events chan tun.Event
	once   sync.Once
	closed chan struct{}
}

func newMemTUN(name string) *memTUN {
	ev := make(chan tun.Event, 2)
	ev <- tun.EventUp
	return &memTUN{
		name:   name,
		mtu:    1280,
		txCh:   make(chan []byte, 256),
		rxCh:   make(chan []byte, 256),
		events: ev,
		closed: make(chan struct{}),
	}
}

func (m *memTUN) File() *os.File          { return nil }
func (m *memTUN) MTU() (int, error)       { return m.mtu, nil }
func (m *memTUN) Name() (string, error)   { return m.name, nil }
func (m *memTUN) Events() <-chan tun.Event { return m.events }
func (m *memTUN) BatchSize() int          { return 1 }

func (m *memTUN) Close() error {
	m.once.Do(func() {
		close(m.closed)
		close(m.events)
	})
	return nil
}

func (m *memTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	select {
	case <-m.closed:
		return 0, os.ErrClosed
	case pkt := <-m.txCh:
		n := copy(bufs[0][offset:], pkt)
		sizes[0] = n
		return 1, nil
	}
}

func (m *memTUN) Write(bufs [][]byte, offset int) (int, error) {
	for _, b := range bufs {
		if offset >= len(b) {
			continue
		}
		cp := append([]byte(nil), b[offset:]...)
		select {
		case m.rxCh <- cp:
		default:
		}
	}
	return len(bufs), nil
}

func (m *memTUN) injectOutbound(pkt []byte) {
	m.txCh <- append([]byte(nil), pkt...)
}

func (m *memTUN) waitInbound(timeout time.Duration) ([]byte, bool) {
	select {
	case pkt := <-m.rxCh:
		return pkt, true
	case <-time.After(timeout):
		return nil, false
	}
}

func buildTestIPv4TCP(srcIP, dstIP string, srcPort, dstPort uint16, payload []byte) []byte {
	total := 40 + len(payload)
	pkt := make([]byte, total)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(total))
	pkt[8] = 64
	pkt[9] = 6 // TCP
	s := netip.MustParseAddr(srcIP).As4()
	d := netip.MustParseAddr(dstIP).As4()
	copy(pkt[12:16], s[:])
	copy(pkt[16:20], d[:])
	binary.BigEndian.PutUint16(pkt[20:22], srcPort)
	binary.BigEndian.PutUint16(pkt[22:24], dstPort)
	pkt[32] = 0x50
	pkt[33] = 0x02 // SYN
	copy(pkt[40:], payload)
	return pkt
}

func waitUntil(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(40 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for: %s", desc)
}

func sendAndExpectDelivery(t *testing.T, srcTUN, dstTUN *memTUN, srcIP, dstIP string, srcPort, dstPort uint16, tag string) {
	t.Helper()
	pkt := buildTestIPv4TCP(srcIP, dstIP, srcPort, dstPort, []byte(tag))
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		srcTUN.injectOutbound(pkt)
		if got, ok := dstTUN.waitInbound(350 * time.Millisecond); ok {
			if bytes.Contains(got, []byte(tag)) {
				return
			}
		}
	}
	t.Fatalf("packet %s (%s:%d -> %s:%d) was not delivered within timeout", tag, srcIP, srcPort, dstIP, dstPort)
}

func TestFullPeerGateEndToEnd(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 1. Spin up Hong Kong Control Plane + Built-in HK WSS Relay with CUSTOM private CIDR 172.27.0.0/24!
	st, err := store.Open(":memory:", "172.27.0.0/24", "")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()
	if _, _, err := st.EnsureAdminPassword("testpass123"); err != nil {
		t.Fatalf("admin pass: %v", err)
	}

	ctrlSrv := server.New(st, "", nil)
	httpTS := httptest.NewServer(ctrlSrv.Handler())
	defer httpTS.Close()

	// Point built-in HK relay WSS URL to this test server.
	hkWSURL := strings.Replace(httpTS.URL, "http://", "ws://", 1) + "/ws/relay"
	_, err = st.UpsertRelay(protocol.RelayInfo{
		ID:       "relay-hk-builtin",
		Name:     "HK Builtin WSS",
		Region:   "hk",
		Priority: 90,
		WSSURL:   hkWSURL,
		Enabled:  true,
	})
	if err != nil {
		t.Fatalf("upsert HK relay: %v", err)
	}

	// 2. Spin up Beijing Stateless Relay (UDP + Self-Signed TLS-WSS with SHA-256 Cert Pinning!).
	bjHub := relay.NewHub(st.RelaySecret())
	bjUDPAddr, err := bjHub.ServeUDP(ctx, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("start BJ UDP relay: %v", err)
	}
	tlsCert, bjCertFP, err := relay.LoadOrCreateSelfSignedCert("", "", []string{"127.0.0.1"})
	if err != nil {
		t.Fatalf("gen BJ TLS cert: %v", err)
	}
	bjMux := http.NewServeMux()
	bjMux.HandleFunc("/ws/relay", bjHub.ServeWS)
	bjWSS := httptest.NewUnstartedServer(bjMux)
	bjWSS.TLS = &tls.Config{Certificates: []tls.Certificate{tlsCert}}
	bjWSS.StartTLS()
	defer bjWSS.Close()

	bjWSSURL := strings.Replace(bjWSS.URL, "https://", "wss://", 1) + "/ws/relay"
	_, err = st.UpsertRelay(protocol.RelayInfo{
		ID:         "relay-bj",
		Name:       "Beijing Relay",
		Region:     "bj",
		Priority:   50,
		UDPAddr:    bjUDPAddr,
		WSSURL:     bjWSSURL,
		CertSHA256: bjCertFP, // Strict TLS cert pinning!
		Enabled:    true,
	})
	if err != nil {
		t.Fatalf("upsert BJ relay: %v", err)
	}

	// 3. Create group "a100-students" and invites for a100, workstation, and shidi.
	grpStudents, err := st.CreateGroup("a100-students", "Only access a100:22")
	if err != nil {
		t.Fatalf("create group: %v", err)
	}
	invServer, err := st.CreateInvite(store.Invite{NetworkID: "net-default", GroupID: "grp-servers", Role: "server", MaxUses: 5})
	if err != nil {
		t.Fatalf("invite server: %v", err)
	}
	invStudent, err := st.CreateInvite(store.Invite{NetworkID: "net-default", GroupID: grpStudents.ID, Role: "visitor", MaxUses: 5})
	if err != nil {
		t.Fatalf("invite student: %v", err)
	}

	// 4. Enroll 3 real PeerGate nodes (a100, workstation, shidi) using invite codes!
	a100TUN := newMemTUN("pg-a100")
	a100Eng := engine.New(engine.Options{
		StatePath:       ":memory:",
		CustomTUN:       a100TUN,
		SkipIfaceConfig: true,
		ProbeInterval:   300 * time.Millisecond,
		HeartbeatPeriod: 300 * time.Millisecond,
	})
	a100Cfg, err := a100Eng.Join(ctx, httpTS.URL, invServer.Code, "a100", "172.27.0.13")
	if err != nil {
		t.Fatalf("a100 join: %v", err)
	}
	if a100Cfg.NetworkCIDR != "172.27.0.0/24" || a100Cfg.OverlayIP != "172.27.0.13" {
		t.Fatalf("unexpected custom CIDR assignment for a100: %+v", a100Cfg)
	}

	wsTUN := newMemTUN("pg-workstation")
	wsEng := engine.New(engine.Options{
		StatePath:       ":memory:",
		CustomTUN:       wsTUN,
		SkipIfaceConfig: true,
		ProbeInterval:   300 * time.Millisecond,
		HeartbeatPeriod: 300 * time.Millisecond,
	})
	if _, err := wsEng.Join(ctx, httpTS.URL, invServer.Code, "workstation", "172.27.0.15"); err != nil {
		t.Fatalf("workstation join: %v", err)
	}

	shidiTUN := newMemTUN("pg-shidi")
	shidiEng := engine.New(engine.Options{
		StatePath:       ":memory:",
		CustomTUN:       shidiTUN,
		SkipIfaceConfig: true,
		ProbeInterval:   300 * time.Millisecond,
		HeartbeatPeriod: 300 * time.Millisecond,
	})
	shidiCfg, err := shidiEng.Join(ctx, httpTS.URL, invStudent.Code, "shidi-laptop", "")
	if err != nil {
		t.Fatalf("shidi join: %v", err)
	}

	// 5. Add ACL rule: a100-students -> a100 : tcp/22 ONLY!
	aclRule, err := st.CreateACLRule(store.ACLRule{
		NetworkID: "net-default",
		Name:      "students-to-a100-ssh",
		Priority:  50,
		Enabled:   true,
		Action:    "allow",
		SrcType:   "group",
		SrcID:     grpStudents.ID,
		DstType:   "node",
		DstID:     a100Cfg.NodeID,
		Protocols: "tcp",
		Ports:     "22",
	})
	if err != nil {
		t.Fatalf("create ACL: %v", err)
	}

	// Start a100 and shidi engines.
	if err := a100Eng.Start(ctx); err != nil {
		t.Fatalf("a100 start: %v", err)
	}
	defer a100Eng.Stop()
	if err := shidiEng.Start(ctx); err != nil {
		t.Fatalf("shidi start: %v", err)
	}
	defer shidiEng.Stop()

	// Wait for control WS sync & least-privilege peer visibility.
	waitUntil(t, 5*time.Second, "shidi receives only a100 peer", func() bool {
		st := shidiEng.Status()
		return st.ControlOnline && len(st.Peers) == 1 && st.Peers[0].Name == "a100"
	})
	// Verify least-privilege isolation: shidi MUST NOT see workstation!
	for _, p := range shidiEng.Status().Peers {
		if p.Name == "workstation" {
			t.Fatal("least-privilege violation: shidi received unauthorized peer workstation")
		}
	}

	// 6. Test REAL WireGuard encrypted packet over Direct / Relay path to allowed port 22!
	sendAndExpectDelivery(t, shidiTUN, a100TUN, shidiCfg.OverlayIP, "172.27.0.13", 41001, 22, "SSH_HELLO_ALLOWED")

	// 7. Test unauthorized port 8080 -> MUST be dropped by a100's AuditingTUN and audited as blocked!
	blockedPkt := buildTestIPv4TCP(shidiCfg.OverlayIP, "172.27.0.13", 41002, 8080, []byte("FORBIDDEN_8080"))
	shidiTUN.injectOutbound(blockedPkt)
	if got, ok := a100TUN.waitInbound(600 * time.Millisecond); ok && bytes.Contains(got, []byte("FORBIDDEN_8080")) {
		t.Fatal("ACL violation: forbidden port 8080 packet entered a100 TUN!")
	}

	// 8. Verify Hong Kong Control Plane received BOTH allowed & blocked Flow Audit events!
	waitUntil(t, 5*time.Second, "control plane SQLite records allowed + blocked flows", func() bool {
		flows, _ := st.ListFlowEvents(store.FlowFilter{NetworkID: "net-default", Limit: 50})
		var gotAllow, gotBlock bool
		for _, f := range flows {
			if f.DstPort == 22 && f.Action == "allowed" && f.SrcIP == shidiCfg.OverlayIP {
				gotAllow = true
			}
			if f.DstPort == 8080 && f.Action == "blocked" && f.SrcIP == shidiCfg.OverlayIP {
				gotBlock = true
			}
		}
		return gotAllow && gotBlock
	})

	// 9. Test Beijing TLS-WSS Relay (with SHA-256 cert pinning) + Cross-Transport UDP<->WSS Bridging!
	// Spin up an off-campus/UDP-blocked student device (DisableDirect=true, DisableUDP=true).
	wssTUN := newMemTUN("pg-shidi-wss")
	wssEng := engine.New(engine.Options{
		StatePath:       ":memory:",
		CustomTUN:       wssTUN,
		SkipIfaceConfig: true,
		DisableDirect:   true, // simulate off-campus
		DisableUDP:      true, // simulate UDP-blocked campus/hotel firewall!
		ProbeInterval:   300 * time.Millisecond,
		HeartbeatPeriod: 300 * time.Millisecond,
	})
	wssCfg, err := wssEng.Join(ctx, httpTS.URL, invStudent.Code, "shidi-hotel-wss", "")
	if err != nil {
		t.Fatalf("wss node join: %v", err)
	}
	if err := wssEng.Start(ctx); err != nil {
		t.Fatalf("wss node start: %v", err)
	}
	defer wssEng.Stop()

	waitUntil(t, 5*time.Second, "wss node synced with control plane", func() bool {
		return wssEng.Status().ControlOnline && len(wssEng.Status().Peers) == 1
	})
	sendAndExpectDelivery(t, wssTUN, a100TUN, wssCfg.OverlayIP, "172.27.0.13", 42001, 22, "EDGE_WSS_PINNED_OK")
	if p := wssEng.Status().PrimaryPath; p != protocol.PathRelayWSS {
		t.Fatalf("expected UDP-blocked node to use %s, got %s", protocol.PathRelayWSS, p)
	}

	// 10. Test Built-in Fallback WSS Relay via manual mode pin ("fallback")!
	if err := wssEng.SetMode(protocol.ModeFallback); err != nil {
		t.Fatalf("set fallback mode: %v", err)
	}
	sendAndExpectDelivery(t, wssTUN, a100TUN, wssCfg.OverlayIP, "172.27.0.13", 42002, 22, "FALLBACK_WSS_OK")
	if p := wssEng.Status().PrimaryPath; p != protocol.PathFallbackWSS {
		t.Fatalf("expected fallback mode node to use %s, got %s", protocol.PathFallbackWSS, p)
	}

	// 11. Test Live ACL Hot-Revocation (<1s): disable rule on control plane -> active flow killed!
	aclRule.Enabled = false
	if _, err := st.UpdateACLRule(*aclRule); err != nil {
		t.Fatalf("disable ACL rule: %v", err)
	}
	ctrlSrv.BroadcastNetwork("net-default")
	time.Sleep(400 * time.Millisecond)

	revokedPkt := buildTestIPv4TCP(shidiCfg.OverlayIP, "172.27.0.13", 41001, 22, []byte("AFTER_REVOKE"))
	shidiTUN.injectOutbound(revokedPkt)
	if got, ok := a100TUN.waitInbound(600 * time.Millisecond); ok && bytes.Contains(got, []byte("AFTER_REVOKE")) {
		t.Fatal("hot-revocation failed: packet arrived after ACL was disabled!")
	}

	// 12. Test Live Custom CIDR Migration (172.27.0.0/24 -> 10.99.0.0/24 with remap_nodes=true) via REST API!
	loginBody, _ := json.Marshal(map[string]string{"password": "testpass123"})
	resp, err := http.Post(httpTS.URL+"/api/v1/auth/login", "application/json", bytes.NewReader(loginBody))
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("admin login failed: err=%v status=%v", err, resp)
	}
	var lr struct{ Token string `json:"token"` }
	_ = json.NewDecoder(resp.Body).Decode(&lr)
	resp.Body.Close()

	migBody, _ := json.Marshal(map[string]any{
		"name":           "迁移测试网",
		"cidr":           "10.99.0.0/24",
		"default_action": "deny",
		"remap_nodes":    true,
	})
	req, _ := http.NewRequest(http.MethodPut, httpTS.URL+"/api/v1/networks/net-default", bytes.NewReader(migBody))
	req.Header.Set("Authorization", "Bearer "+lr.Token)
	req.Header.Set("Content-Type", "application/json")
	migResp, err := http.DefaultClient.Do(req)
	if err != nil || migResp.StatusCode != 200 {
		t.Fatalf("CIDR migration failed: err=%v status=%v", err, migResp)
	}
	migResp.Body.Close()

	waitUntil(t, 5*time.Second, "a100 receives remapped 10.99.0.x IP over WS push", func() bool {
		s := a100Eng.Status()
		return s.NetworkCIDR == "10.99.0.0/24" && strings.HasPrefix(s.OverlayIP, "10.99.0.")
	})

	// 13. Test Control Plane Offline Resilience: kill HTTP server, verify nodes stay running with cached config!
	// First re-enable ACL so traffic can flow while control plane is down.
	aclRule.Enabled = true
	_, _ = st.UpdateACLRule(*aclRule)
	ctrlSrv.BroadcastNetwork("net-default")
	waitUntil(t, 4*time.Second, "shidi receives remapped 10.99.0.x IP", func() bool {
		return shidiEng.Status().NetworkCIDR == "10.99.0.0/24" && len(shidiEng.Status().Peers) == 1
	})
	newA100IP := a100Eng.Status().OverlayIP
	newShidiIP := shidiEng.Status().OverlayIP

	// Shut down control plane!
	ctrlSrv.CloseAll()
	httpTS.Close()
	waitUntil(t, 4*time.Second, "nodes observe control plane offline", func() bool {
		return !shidiEng.Status().ControlOnline
	})
	// Data plane via edge relay / direct MUST KEEP WORKING!
	if err := shidiEng.SetMode(protocol.ModeRelay); err != nil {
		t.Fatalf("set relay mode: %v", err)
	}
	sendAndExpectDelivery(t, shidiTUN, a100TUN, newShidiIP, newA100IP, 43001, 22, "OFFLINE_RESILIENCE_OK")
	fmt.Println("E2E passed: custom CIDR + migration + direct/relay-UDP/relay-WSS(pinned)/fallback-WSS + ACL hot-revoke + flow audit + offline resilience!")
}

// Keep unused import check clean if needed.
var _ = errors.New
