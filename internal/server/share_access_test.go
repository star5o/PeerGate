package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/star5o/peergate/internal/store"
	"github.com/star5o/peergate/pkg/protocol"
)

func TestGroupRelayAllowlistAndVisitorInvisibility(t *testing.T) {
	st, err := store.Open(":memory:", "10.88.0.0/24", "https://pg.test")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	// Add a public edge relay (e.g. cloud relay) in addition to built-in fallback.
	_, err = st.UpsertRelay(protocol.RelayInfo{
		ID:       "relay-edge-1",
		Name:     "Cloud Edge Relay",
		Region:   "edge",
		Priority: 50,
		UDPAddr:  "203.0.113.10:31820",
		WSSURL:   "wss://203.0.113.10:31443/ws/relay",
		Enabled:  true,
	})
	if err != nil {
		t.Fatalf("upsert relay: %v", err)
	}

	kpMac, _ := protocol.GenerateKeyPair()
	kpA100, _ := protocol.GenerateKeyPair()
	kpJump1, _ := protocol.GenerateKeyPair()
	kpJump2, _ := protocol.GenerateKeyPair()
	kpVis1, _ := protocol.GenerateKeyPair()
	kpVis2, _ := protocol.GenerateKeyPair()

	nodeMac, _, err := st.CreateNode("net-default", "usr-admin", "mac", "admin", kpMac.PublicKey, "", "darwin", "arm64", "0.3.0", 0)
	if err != nil {
		t.Fatalf("create mac: %v", err)
	}
	nodeA100, _, err := st.CreateNode("net-default", "usr-admin", "a100", "admin", kpA100.PublicKey, "", "linux", "amd64", "0.3.0", 0)
	if err != nil {
		t.Fatalf("create a100: %v", err)
	}
	nodeJump1, _, err := st.CreateNode("net-default", "usr-admin", "jump1", "admin", kpJump1.PublicKey, "", "linux", "amd64", "0.3.0", 0)
	if err != nil {
		t.Fatalf("create jump1: %v", err)
	}
	nodeJump2, _, err := st.CreateNode("net-default", "usr-admin", "jump2", "admin", kpJump2.PublicKey, "", "linux", "arm64", "0.3.0", 0)
	if err != nil {
		t.Fatalf("create jump2: %v", err)
	}

	srv := New(st, "https://pg.test", nil)
	tok := srv.signSessionToken("usr-admin", "owner")

	// Enable embedded jump-relay on jump1 & jump2 and simulate active heartbeats after server boot.
	for idx, jn := range []*store.Node{nodeJump1, nodeJump2} {
		if _, err := st.SetNodeJumpRelay(jn.ID, true, 31822, 31445, 20); err != nil {
			t.Fatalf("set jump %d: %v", idx, err)
		}
		_, err = st.UpdateNodeHeartbeat(jn.ID, protocol.NodeHeartbeat{
			DirectEndpoints: []string{"192.168.100." + string(rune('1'+idx)) + ":31820"},
			JumpRelay: &protocol.JumpRelayStatus{
				Enabled:    true,
				Active:     true,
				UDPPort:    31822,
				WSSPort:    31445,
				CertSHA256: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
			},
		})
		if err != nil {
			t.Fatalf("heartbeat jump %d: %v", idx, err)
		}
	}
	_, _ = st.UpdateNodeHeartbeat(nodeA100.ID, protocol.NodeHeartbeat{
		DirectEndpoints: []string{"192.168.100.99:31820"},
	})

	// Use one-click ShareAccess API as admin to share a100 ONLY via jump1 & jump2 (no direct, no public relays).

	shareReq := map[string]any{
		"network_id":      "net-default",
		"group_name":      "a100-guests",
		"target_node_ids": []string{nodeA100.ID},
		"allowed_relays":  []string{"node-" + nodeJump1.ID, "node-" + nodeJump2.ID},
		"disable_direct":  true,
		"max_uses":        3,
		"auto_approve":    true,
	}
	body, _ := json.Marshal(shareReq)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/share-access", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("share-access expected 201, got %d: %s", rec.Code, rec.Body.String())
	}
	var shareResp struct {
		Invite  store.Invite                 `json:"invite"`
		Group   store.Group                  `json:"group"`
		Preview store.EffectiveAccessSummary `json:"preview"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &shareResp); err != nil {
		t.Fatalf("decode share resp: %v", err)
	}
	if shareResp.Invite.Code == "" || shareResp.Group.ID == "" {
		t.Fatalf("expected invite code and group, got %+v", shareResp)
	}
	if len(shareResp.Preview.VisiblePeers) != 1 || shareResp.Preview.VisiblePeers[0].NodeID != nodeA100.ID {
		t.Fatalf("preview should show ONLY a100, got %+v", shareResp.Preview.VisiblePeers)
	}
	if shareResp.Preview.HiddenNodeCount != 3 {
		t.Fatalf("expected 3 hidden admin nodes (mac, jump1, jump2), got %d", shareResp.Preview.HiddenNodeCount)
	}
	if len(shareResp.Preview.AllowedRelays) != 2 || len(shareResp.Preview.BlockedRelays) != 2 {
		t.Fatalf("expected 2 allowed jump relays and 2 blocked public relays, got allowed=%d blocked=%d",
			len(shareResp.Preview.AllowedRelays), len(shareResp.Preview.BlockedRelays))
	}

	// Enroll two visitors using the generated invite code.
	vis1, _, err := st.JoinWithInvite(shareResp.Invite.Code, "visitor-1", kpVis1.PublicKey, "windows", "amd64", "0.3.0", "")
	if err != nil {
		t.Fatalf("join vis1: %v", err)
	}
	vis2, _, err := st.JoinWithInvite(shareResp.Invite.Code, "visitor-2", kpVis2.PublicKey, "darwin", "arm64", "0.3.0", "")
	if err != nil {
		t.Fatalf("join vis2: %v", err)
	}

	// Compile bundle for visitor-1:
	// 1) MUST see ONLY a100 (NOT mac, NOT jump1, NOT jump2, NOT visitor-2!).
	// 2) MUST have ONLY jump1 & jump2 relays, NO public edge/fallback relays, NO global RelayTicket!
	// 3) MUST have RouteMode="relay", RouteRelayID="", and DirectEndpoints=nil for a100.
	bVis1, err := st.CompileNodeBundle(vis1.ID)
	if err != nil {
		t.Fatalf("compile vis1: %v", err)
	}
	if len(bVis1.Peers) != 1 || bVis1.Peers[0].NodeID != nodeA100.ID {
		t.Fatalf("visitor-1 must see ONLY a100, got %+v", bVis1.Peers)
	}
	if bVis1.Peers[0].RouteMode != protocol.RouteModeRelay || bVis1.Peers[0].RouteRelayID != "" || len(bVis1.Peers[0].DirectEndpoints) != 0 {
		t.Fatalf("visitor-1 -> a100 must enforce relay-only without direct endpoints, got mode=%q relay=%q eps=%v",
			bVis1.Peers[0].RouteMode, bVis1.Peers[0].RouteRelayID, bVis1.Peers[0].DirectEndpoints)
	}
	if len(bVis1.Relays) != 2 {
		t.Fatalf("visitor-1 expected strictly 2 jump relays, got %+v", bVis1.Relays)
	}
	for _, r := range bVis1.Relays {
		if r.ID == "relay-edge-1" || r.ID == "relay-builtin-wss" {
			t.Fatalf("public relay %s leaked into restricted visitor bundle!", r.ID)
		}
	}
	if bVis1.RelayTicket.Signature != "" {
		t.Fatalf("restricted jump-only visitor MUST NOT receive global public relay ticket")
	}
	if len(bVis1.RelayTickets) != 2 {
		t.Fatalf("visitor-1 expected 2 jump relay tickets, got %d", len(bVis1.RelayTickets))
	}

	// Verify admin mac STILL gets all 4 relays + global ticket + direct endpoints to a100, and does NOT see visitors.
	bMac, err := st.CompileNodeBundle(nodeMac.ID)
	if err != nil {
		t.Fatalf("compile mac: %v", err)
	}
	if len(bMac.Relays) != 4 || bMac.RelayTicket.Signature == "" {
		t.Fatalf("admin mac expected all 4 relays + global ticket, got relays=%d sigEmpty=%v", len(bMac.Relays), bMac.RelayTicket.Signature == "")
	}
	for _, p := range bMac.Peers {
		if p.NodeID == vis1.ID || p.NodeID == vis2.ID {
			t.Fatalf("admin mac should not expose itself to visitors by default, found %s", p.Name)
		}
	}

	// Verify a100 sees visitor-1 with RouteMode="relay" and DirectEndpoints=nil (symmetric relay-only enforcement).
	bA100, err := st.CompileNodeBundle(nodeA100.ID)
	if err != nil {
		t.Fatalf("compile a100: %v", err)
	}
	foundVis1 := false
	for _, p := range bA100.Peers {
		if p.NodeID == vis1.ID {
			foundVis1 = true
			if p.RouteMode != protocol.RouteModeRelay || len(p.DirectEndpoints) != 0 {
				t.Fatalf("a100 -> vis1 expected symmetric relay-only, got mode=%q eps=%v", p.RouteMode, p.DirectEndpoints)
			}
		}
	}
	if !foundVis1 {
		t.Fatalf("a100 expected to see vis1 as permitted inbound peer")
	}

	// Verify TightenAdminDefaultACL converts legacy admins->all rule properly.
	_, err = st.CreateACLRule(store.ACLRule{
		NetworkID: "net-default",
		Name:      "legacy-admin-all",
		Priority:  5,
		Enabled:   true,
		Action:    "allow",
		SrcType:   "group",
		SrcID:     "grp-admins",
		DstType:   "all",
		Protocols: "all",
		Ports:     "*",
	})
	if err != nil {
		t.Fatalf("create legacy rule: %v", err)
	}
	// With legacy rule present, EffectiveAccessForNode(vis1) must emit an inbound-only warning!
	effBefore, err := st.EffectiveAccessForNode(vis1.ID)
	if err != nil {
		t.Fatalf("effBefore: %v", err)
	}
	if len(effBefore.Warnings) == 0 {
		t.Fatalf("expected visibility warning when legacy admins->all rule is active")
	}

	// Call tighten API -> warning disappears and only a100 remains visible.
	reqTighten := httptest.NewRequest(http.MethodPost, "/api/v1/acl/tighten-admin-default", bytes.NewReader([]byte(`{"network_id":"net-default"}`)))
	reqTighten.Header.Set("Authorization", "Bearer "+tok)
	recTighten := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recTighten, reqTighten)
	if recTighten.Code != http.StatusOK {
		t.Fatalf("tighten expected 200, got %d: %s", recTighten.Code, recTighten.Body.String())
	}
	effAfter, err := st.EffectiveAccessForNode(vis1.ID)
	if err != nil {
		t.Fatalf("effAfter: %v", err)
	}
	if len(effAfter.VisiblePeers) != 1 || len(effAfter.Warnings) != 0 {
		t.Fatalf("after tightening expected strictly 1 visible peer and 0 warnings, got peers=%d warnings=%v",
			len(effAfter.VisiblePeers), effAfter.Warnings)
	}
}
