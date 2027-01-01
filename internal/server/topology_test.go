package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/star5o/peergate/internal/store"
	"github.com/star5o/peergate/pkg/protocol"
)

func TestPairwiseRoutePoliciesAndJumpRelayZeroTrust(t *testing.T) {
	st, err := store.Open(":memory:", "10.88.0.0/24", "https://pg.test")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	// Allow all peers in default network for this test.
	_, err = st.CreateACLRule(store.ACLRule{
		NetworkID: "net-default",
		Name:      "allow-all",
		Priority:  10,
		Enabled:   true,
		Action:    "allow",
		SrcType:   "all",
		DstType:   "all",
		Protocols: "all",
		Ports:     "*",
	})
	if err != nil {
		t.Fatalf("create acl: %v", err)
	}

	kpA, _ := protocol.GenerateKeyPair()
	kpB, _ := protocol.GenerateKeyPair()
	kpC, _ := protocol.GenerateKeyPair()

	nodeA, _, err := st.CreateNode("net-default", "usr-admin", "alpha", "admin", kpA.PublicKey, "", "darwin", "arm64", "0.2.8", 0)
	if err != nil {
		t.Fatalf("create A: %v", err)
	}
	nodeB, _, err := st.CreateNode("net-default", "usr-admin", "beta", "server", kpB.PublicKey, "", "linux", "amd64", "0.2.8", 0)
	if err != nil {
		t.Fatalf("create B: %v", err)
	}
	nodeC, _, err := st.CreateNode("net-default", "usr-admin", "jumpbox", "server", kpC.PublicKey, "", "linux", "amd64", "0.2.8", 0)
	if err != nil {
		t.Fatalf("create C: %v", err)
	}

	// 1. Enable jump-relay on Node C and verify zero-trust per-node secret isolation.
	nodeC, err = st.SetNodeJumpRelay(nodeC.ID, true, 31821, 31444, 20)
	if err != nil {
		t.Fatalf("enable jump relay: %v", err)
	}
	if nodeC.RelaySecret == "" || nodeC.RelaySecret == st.RelaySecret() {
		t.Fatalf("expected distinct per-node jump relay secret, got %q", nodeC.RelaySecret)
	}

	bundleC, err := st.CompileNodeBundle(nodeC.ID)
	if err != nil {
		t.Fatalf("compile C: %v", err)
	}
	if bundleC.JumpRelay == nil || !bundleC.JumpRelay.Enabled || bundleC.JumpRelay.Secret != nodeC.RelaySecret {
		t.Fatalf("expected JumpRelay config pushed to C, got %+v", bundleC.JumpRelay)
	}

	// Simulate Node C online heartbeat reporting active embedded jump-relay.
	changed, err := st.UpdateNodeHeartbeat(nodeC.ID, protocol.NodeHeartbeat{
		OS:              "linux",
		Arch:            "amd64",
		Version:         "0.2.8",
		DirectEndpoints: []string{"192.168.50.10:31820"},
		JumpRelay: &protocol.JumpRelayStatus{
			Enabled:    true,
			Active:     true,
			UDPPort:    31821,
			WSSPort:    31444,
			CertSHA256: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		},
	})
	if err != nil || !changed {
		t.Fatalf("heartbeat C failed: changed=%v err=%v", changed, err)
	}

	// 2. Pin pairwise route A <-> B through Node C's jump relay!
	jumpRelayID := "node-" + nodeC.ID
	pol, err := st.UpsertPeerRoutePolicy(protocol.PeerRoutePolicy{
		NetworkID: "net-default",
		NodeAID:   nodeB.ID, // intentionally reversed order to verify symmetric canonicalization
		NodeBID:   nodeA.ID,
		Mode:      protocol.RouteModeRelay,
		RelayID:   jumpRelayID,
		Comment:   "route A<->B via jumpbox",
	})
	if err != nil {
		t.Fatalf("upsert route policy: %v", err)
	}
	if pol.RelayID != jumpRelayID {
		t.Fatalf("unexpected policy relay_id %q", pol.RelayID)
	}

	// Verify BOTH A and B bundles receive symmetric RouteMode/RouteRelayID AND the synthesized jump relay + ticket.
	for _, tc := range []struct {
		selfID, peerID string
	}{
		{nodeA.ID, nodeB.ID},
		{nodeB.ID, nodeA.ID},
	} {
		b, err := st.CompileNodeBundle(tc.selfID)
		if err != nil {
			t.Fatalf("compile %s: %v", tc.selfID, err)
		}
		var foundPeer bool
		for _, p := range b.Peers {
			if p.NodeID == tc.peerID {
				foundPeer = true
				if p.RouteMode != protocol.RouteModeRelay || p.RouteRelayID != jumpRelayID {
					t.Fatalf("node %s peer %s expected relay/%s, got %s/%s", tc.selfID, tc.peerID, jumpRelayID, p.RouteMode, p.RouteRelayID)
				}
			} else if p.RouteMode != "" {
				t.Fatalf("unrelated peer %s should not have route override, got %s", p.NodeID, p.RouteMode)
			}
		}
		if !foundPeer {
			t.Fatalf("peer %s missing in bundle for %s", tc.peerID, tc.selfID)
		}

		// Verify jump relay present & signed specifically with Node C's per-node secret (NOT global secret).
		tk, ok := b.RelayTickets[jumpRelayID]
		if !ok {
			t.Fatalf("expected per-relay ticket for %s in bundle %s", jumpRelayID, tc.selfID)
		}
		if err := tk.Verify(nodeC.RelaySecret, time.Now()); err != nil {
			t.Fatalf("jump ticket failed verify with jump secret: %v", err)
		}
		if err := tk.Verify(st.RelaySecret(), time.Now()); err == nil {
			t.Fatalf("jump ticket MUST NOT validate against global relay secret")
		}
	}

	// Verify Node C does NOT see itself as a jump relay.
	bundleC2, _ := st.CompileNodeBundle(nodeC.ID)
	for _, r := range bundleC2.Relays {
		if r.ID == jumpRelayID {
			t.Fatalf("jump node C must not receive itself in its relay list")
		}
	}

	// 3. Verify Topology API computes lowest-RTT recommendation for non-direct online pair.
	srv := New(st, "https://pg.test", nil)
	_, _ = st.UpdateNodeHeartbeat(nodeC.ID, protocol.NodeHeartbeat{
		OS:              "linux",
		Arch:            "amd64",
		Version:         "0.2.8",
		DirectEndpoints: []string{"192.168.50.10:31820"},
		JumpRelay: &protocol.JumpRelayStatus{
			Enabled:    true,
			Active:     true,
			UDPPort:    31821,
			WSSPort:    31444,
			CertSHA256: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		},
	})
	_, _ = st.UpdateNodeHeartbeat(nodeA.ID, protocol.NodeHeartbeat{
		DirectEndpoints: []string{"10.1.1.2:31820"},
		PeerStates: []protocol.PeerPathState{
			{PeerNodeID: nodeB.ID, PathType: protocol.PathLANRelay, RelayID: jumpRelayID, RTTMs: 8.5, DirectReachable: false},
		},
	})
	_, _ = st.UpdateNodeHeartbeat(nodeB.ID, protocol.NodeHeartbeat{
		DirectEndpoints: []string{"10.2.2.2:31820"},
		PeerStates: []protocol.PeerPathState{
			{PeerNodeID: nodeA.ID, PathType: protocol.PathLANRelay, RelayID: jumpRelayID, RTTMs: 8.8, DirectReachable: false},
		},
	})
	if !srv.recordNodeTopology(nodeA.ID, protocol.NodeHeartbeat{
		RelayRTTMs: map[string]float64{jumpRelayID: 3.2, "relay-builtin-wss": 50.0},
	}) {
		t.Fatalf("expected first relay set observation to report changed=true")
	}
	if srv.recordNodeTopology(nodeA.ID, protocol.NodeHeartbeat{
		RelayRTTMs: map[string]float64{jumpRelayID: 3.4, "relay-builtin-wss": 51.5},
	}) {
		t.Fatalf("RTT-only jitter must not report relay set changed")
	}
	if !srv.recordNodeTopology(nodeB.ID, protocol.NodeHeartbeat{
		RelayRTTMs: map[string]float64{jumpRelayID: 4.1, "relay-builtin-wss": 52.0},
	}) {
		t.Fatalf("expected nodeB first relay set to report changed=true")
	}

	// Verify Server.compileNodeBundle injects each peer's ReachableRelays for common-relay intersection routing.
	enrichedA, err := srv.compileNodeBundle(nodeA.ID)
	if err != nil {
		t.Fatalf("compileNodeBundle A: %v", err)
	}
	var peerBRelays []string
	for _, p := range enrichedA.Peers {
		if p.NodeID == nodeB.ID {
			peerBRelays = p.ReachableRelays
		}
	}
	if len(peerBRelays) != 2 || peerBRelays[0] != jumpRelayID || peerBRelays[1] != "relay-builtin-wss" {
		t.Fatalf("expected nodeB ReachableRelays [%s, relay-builtin-wss], got %v", jumpRelayID, peerBRelays)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/topology?network_id=net-default", nil)
	rr := httptest.NewRecorder()
	srv.handleTopology(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("topology HTTP %d: %s", rr.Code, rr.Body.String())
	}
	var snap struct {
		Nodes           []TopologyNode           `json:"nodes"`
		Relays          []RelayView              `json:"relays"`
		Links           []TopologyLink           `json:"links"`
		Policies        []protocol.PeerRoutePolicy `json:"policies"`
		Recommendations []TopologyRecommendation `json:"recommendations"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &snap); err != nil {
		t.Fatalf("decode topology: %v", err)
	}
	if len(snap.Policies) != 1 {
		t.Fatalf("expected 1 policy, got %d", len(snap.Policies))
	}
	var foundRec bool
	for _, rec := range snap.Recommendations {
		if rec.RelayID == jumpRelayID && rec.EstRTTMs > 7.0 && rec.EstRTTMs < 8.0 {
			foundRec = true
		}
	}
	if !foundRec {
		t.Fatalf("expected lowest-RTT recommendation via %s (~7.3ms), got %+v", jumpRelayID, snap.Recommendations)
	}

	// Verify /api/v1/console/snapshot aggregates all sections and never blocks on unreachable external relays.
	_, _ = st.UpsertRelay(protocol.RelayInfo{
		ID:       "relay-unreachable-test",
		Name:     "Unreachable Edge",
		Region:   "edge",
		Priority: 50,
		WSSURL:   "wss://198.51.100.1:31443/ws/relay",
		Enabled:  true,
	})
	t0 := time.Now()
	sReq := httptest.NewRequest(http.MethodGet, "/api/v1/console/snapshot?network_id=net-default&include_topology=1&include_audit=1&include_static=1", nil)
	sRR := httptest.NewRecorder()
	srv.handleConsoleSnapshot(sRR, sReq)
	elapsed := time.Since(t0)
	if sRR.Code != http.StatusOK {
		t.Fatalf("console snapshot HTTP %d: %s", sRR.Code, sRR.Body.String())
	}
	if elapsed > 200*time.Millisecond {
		t.Fatalf("console snapshot blocked for %v (expected non-blocking <200ms)", elapsed)
	}
	var cSnap map[string]any
	if err := json.Unmarshal(sRR.Body.Bytes(), &cSnap); err != nil {
		t.Fatalf("decode console snapshot: %v", err)
	}
	for _, key := range []string{"overview", "nodes", "rules", "users", "groups", "invites", "relays", "topology", "audit_logs", "cidr_presets", "settings"} {
		if _, ok := cSnap[key]; !ok {
			t.Fatalf("console snapshot missing key %q", key)
		}
	}

	// Verify jump-relay stays synthesized even when the jumpbox temporarily loses control-plane WS,
	// preventing split-brain LAN relay drops during public control-plane outages.
	if err := st.SetNodeOnline(nodeC.ID, false); err != nil {
		t.Fatalf("set nodeC offline: %v", err)
	}
	bOfflineJump, err := st.CompileNodeBundle(nodeA.ID)
	if err != nil {
		t.Fatalf("compile bundle with offline jumpbox: %v", err)
	}
	var stillHasJump bool
	for _, r := range bOfflineJump.Relays {
		if r.ID == jumpRelayID {
			stillHasJump = true
		}
	}
	if !stillHasJump {
		t.Fatalf("expected active jump relay %s to remain distributed during control-plane outage, got %+v", jumpRelayID, bOfflineJump.Relays)
	}

	// Verify data-plane liveness reported by an online peer keeps a control-offline peer shown as online.
	_ = st.SetNodeOnline(nodeB.ID, false)
	srv.recordNodeTopology(nodeA.ID, protocol.NodeHeartbeat{
		PeerStates: []protocol.PeerPathState{
			{PeerNodeID: nodeB.ID, DataPlaneAlive: true, PathType: protocol.PathLANRelay},
		},
	})
	listed, err := st.ListNodes("net-default")
	if err != nil {
		t.Fatalf("list nodes: %v", err)
	}
	srv.enrichNodesOnline(listed)
	var bShownOnline bool
	for _, n := range listed {
		if n.ID == nodeB.ID {
			bShownOnline = n.Online
		}
	}
	if !bShownOnline {
		t.Fatalf("expected nodeB to be shown online when peer reports DataPlaneAlive=true")
	}

	// Verify P0-03: after nodeB's topology observation goes stale (>90s), injectPeerReachableRelays
	// omits it, AND re-reporting the identical relay list MUST return true so control plane broadcasts!
	srv.mu.Lock()
	obs := srv.nodeTopoObs[nodeB.ID]
	obs.ReachableRelays = []string{"relay-edge"}
	obs.UpdatedAt = time.Now().Add(-95 * time.Second)
	srv.nodeTopoObs[nodeB.ID] = obs
	srv.mu.Unlock()

	bStale, err := srv.compileNodeBundle(nodeA.ID)
	if err != nil {
		t.Fatalf("compile bundle with stale obs: %v", err)
	}
	for _, p := range bStale.Peers {
		if p.NodeID == nodeB.ID && len(p.ReachableRelays) != 0 {
			t.Fatalf("expected stale ReachableRelays omitted, got %v", p.ReachableRelays)
		}
	}
	if !srv.recordNodeTopology(nodeB.ID, protocol.NodeHeartbeat{
		RelayRTTMs: map[string]float64{"relay-edge": 25.0},
	}) {
		t.Fatal("expected recordNodeTopology to return true when recovering from stale (>90s) observation with identical relay set")
	}
}

func TestProbeRelayHealthClosesConnections(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"version":"0.3.7","active_peers":2,"relayed_bytes":1024}`))
	}))
	defer srv.Close()

	wssURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/ws/relay"
	for i := 0; i < 20; i++ {
		rt := probeRelayHealth(context.Background(), protocol.RelayInfo{
			ID:      "r-probe",
			WSSURL:  wssURL,
			Enabled: true,
		})
		if !rt.Online || rt.Version != "0.3.7" || rt.ActivePeers != 2 {
			t.Fatalf("unexpected probe result: %+v", rt)
		}
	}
}
