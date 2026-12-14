package e2e_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/star5o/peergate/internal/server"
	"github.com/star5o/peergate/internal/store"
	"github.com/star5o/peergate/pkg/engine"
	"github.com/star5o/peergate/pkg/protocol"
)

func TestPeerGateV02AuthApprovalSubnetRouterAndAudit(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()

	st, err := store.Open(":memory:", "10.8.0.0/24", "http://127.0.0.1")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()
	if _, _, err := st.EnsureAdminPassword("ownerpass123"); err != nil {
		t.Fatalf("admin pass: %v", err)
	}

	ctrlSrv := server.New(st, "http://127.0.0.1", nil)
	httpTS := httptest.NewServer(ctrlSrv.Handler())
	defer func() {
		ctrlSrv.CloseAll()
		httpTS.Close()
	}()
	// Point built-in fallback WSS relay at httptest's live port.
	_, _ = st.UpsertRelay(protocol.RelayInfo{
		ID:       "relay-builtin-wss",
		Name:     "Built-in Fallback WSS",
		Region:   "fallback",
		Priority: 90,
		WSSURL:   strings.Replace(httpTS.URL, "http://", "ws://", 1) + "/ws/relay",
		Enabled:  true,
	})

	apiDo := func(method, path, token string, body any) (*http.Response, map[string]any) {
		var rdr *bytes.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rdr = bytes.NewReader(b)
		} else {
			rdr = bytes.NewReader(nil)
		}
		req, _ := http.NewRequest(method, httpTS.URL+path, rdr)
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s failed: %v", method, path, err)
		}
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		resp.Body.Close()
		return resp, out
	}

	// 1. Login as Owner (admin) + verify brute-force rate limiting on bad password!
	for i := 0; i < 5; i++ {
		r, _ := apiDo("POST", "/api/v1/auth/login", "", map[string]string{"username": "attacker", "password": "wrong"})
		if r.StatusCode != http.StatusUnauthorized {
			t.Fatalf("attempt %d expected 401, got %d", i+1, r.StatusCode)
		}
	}
	rlResp, _ := apiDo("POST", "/api/v1/auth/login", "", map[string]string{"username": "attacker", "password": "wrong"})
	if rlResp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 rate-limited after 5 bad logins, got %d", rlResp.StatusCode)
	}

	// Owner logs in from a distinct X-Forwarded-For IP (simulating real client behind reverse proxy).
	ownerLoginReq := func(user, pass, xff string) (int, map[string]any) {
		b, _ := json.Marshal(map[string]string{"username": user, "password": pass})
		req, _ := http.NewRequest("POST", httpTS.URL+"/api/v1/auth/login", bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Forwarded-For", xff)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("login failed: %v", err)
		}
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		resp.Body.Close()
		return resp.StatusCode, out
	}
	code, ownerRes := ownerLoginReq("admin", "ownerpass123", "10.0.0.1")
	if code != 200 {
		t.Fatalf("owner login failed: %d %+v", code, ownerRes)
	}
	ownerTok := ownerRes["token"].(string)

	// 2. Owner enables Device Approval & creates a Member account "alice" in grp-visitors.
	r, _ := apiDo("PUT", "/api/v1/settings", ownerTok, map[string]any{
		"require_device_approval": true,
		"host_domain":             "pg",
	})
	if r.StatusCode != 200 {
		t.Fatalf("enable device approval failed: %d", r.StatusCode)
	}

	r, aliceUser := apiDo("POST", "/api/v1/users", ownerTok, map[string]any{
		"username":     "alice",
		"display_name": "Alice Member",
		"password":     "alicepass123",
		"role":         "member",
		"group_ids":    []string{"grp-visitors"},
	})
	if r.StatusCode != 201 {
		t.Fatalf("create alice failed: %d %+v", r.StatusCode, aliceUser)
	}

	// 3. Alice logs in and uses Member Self-Service Portal (MUST be blocked from admin APIs!).
	code, aliceLogin := ownerLoginReq("alice", "alicepass123", "10.0.0.2")
	if code != 200 {
		t.Fatalf("alice login failed: %d %+v", code, aliceLogin)
	}
	aliceTok := aliceLogin["token"].(string)

	adminCheck, _ := apiDo("GET", "/api/v1/settings", aliceTok, nil)
	if adminCheck.StatusCode != http.StatusForbidden {
		t.Fatalf("RBAC violation: member accessed /api/v1/settings with status %d", adminCheck.StatusCode)
	}
	portalResp, portalData := apiDo("GET", "/api/v1/me/portal", aliceTok, nil)
	if portalResp.StatusCode != 200 || portalData["user"] == nil {
		t.Fatalf("member portal failed: %d %+v", portalResp.StatusCode, portalData)
	}

	// Alice generates a self-service single-use personal invite!
	invResp, aliceInv := apiDo("POST", "/api/v1/me/invites", aliceTok, map[string]any{"name_prefix": "alice"})
	if invResp.StatusCode != 201 {
		t.Fatalf("member self-service invite failed: %d %+v", invResp.StatusCode, aliceInv)
	}
	aliceCode := aliceInv["code"].(string)

	// 4. Owner enrolls a Subnet Router node (auto-approved admin/server invite) advertising 192.168.50.0/24!
	routerInv, err := st.CreateInvite(store.Invite{
		NetworkID:   "net-default",
		GroupID:     "grp-servers",
		Role:        "server",
		MaxUses:     2,
		AutoApprove: true,
	})
	if err != nil {
		t.Fatalf("router invite: %v", err)
	}
	routerTUN := newMemTUN("pg-router")
	routerEng := engine.New(engine.Options{
		StatePath:       ":memory:",
		CustomTUN:       routerTUN,
		SkipIfaceConfig: true,
		AdvertiseRoutes: []string{"192.168.50.0/24"},
		ProbeInterval:   250 * time.Millisecond,
		HeartbeatPeriod: 250 * time.Millisecond,
	})
	routerCfg, err := routerEng.Join(ctx, httpTS.URL, routerInv.Code, "lan-gw", "10.8.0.15")
	if err != nil {
		t.Fatalf("router join: %v", err)
	}
	if !routerCfg.Approved {
		t.Fatal("expected auto-approved router invite to yield approved=true")
	}

	// 5. Alice enrolls her laptop -> MUST start UNAPPROVED (0 peers, isolated!)
	aliceTUN := newMemTUN("pg-alice")
	aliceEng := engine.New(engine.Options{
		StatePath:       ":memory:",
		CustomTUN:       aliceTUN,
		SkipIfaceConfig: true,
		ProbeInterval:   250 * time.Millisecond,
		HeartbeatPeriod: 250 * time.Millisecond,
	})
	aliceCfg, err := aliceEng.Join(ctx, httpTS.URL, aliceCode, "laptop", "10.8.0.25")
	if err != nil {
		t.Fatalf("alice join: %v", err)
	}
	if aliceCfg.Approved || len(aliceCfg.Peers) != 0 {
		t.Fatalf("expected unapproved member device to have approved=false and 0 peers, got approved=%v peers=%d", aliceCfg.Approved, len(aliceCfg.Peers))
	}

	// Add CIDR ACL rule: grp-visitors -> 192.168.50.0/24 TCP port 80 ONLY!
	r, _ = apiDo("POST", "/api/v1/acl", ownerTok, map[string]any{
		"network_id": "net-default",
		"name":       "visitors-to-lan-http",
		"priority":   50,
		"enabled":    true,
		"action":     "allow",
		"src_type":   "group",
		"src_id":     "grp-visitors",
		"dst_type":   "cidr",
		"dst_id":     "192.168.50.0/24",
		"protocols":  "tcp",
		"ports":      "80",
	})
	if r.StatusCode != 201 {
		t.Fatalf("create CIDR ACL failed: %d", r.StatusCode)
	}

	// Start both engines.
	if err := routerEng.Start(ctx); err != nil {
		t.Fatalf("router start: %v", err)
	}
	defer routerEng.Stop()
	if err := aliceEng.Start(ctx); err != nil {
		t.Fatalf("alice start: %v", err)
	}
	defer aliceEng.Stop()

	// Verify router advertised 192.168.50.0/24 via heartbeat.
	waitUntil(t, 5*time.Second, "router advertises 192.168.50.0/24", func() bool {
		n, err := st.GetNode(routerCfg.NodeID)
		return err == nil && len(n.AdvertisedRoutes) == 1 && n.AdvertisedRoutes[0] == "192.168.50.0/24"
	})

	// 6. Owner approves Alice's device AND approves Router's 192.168.50.0/24 subnet route!
	r, _ = apiDo("POST", "/api/v1/nodes/"+aliceCfg.NodeID+"/approve", ownerTok, map[string]any{"approved": true})
	if r.StatusCode != 200 {
		t.Fatalf("approve alice node failed: %d", r.StatusCode)
	}
	r, _ = apiDo("PUT", "/api/v1/nodes/"+routerCfg.NodeID+"/routes", ownerTok, map[string]any{
		"approved_routes": []string{"192.168.50.0/24"},
	})
	if r.StatusCode != 200 {
		t.Fatalf("approve router routes failed: %d", r.StatusCode)
	}

	// Wait for Alice to receive lan-gw peer with Hostname "lan-gw.pg" and ApprovedRoutes ["192.168.50.0/24"]!
	waitUntil(t, 5*time.Second, "alice receives approved router peer & subnet route", func() bool {
		s := aliceEng.Status()
		return s.Approved && len(s.Peers) == 1 &&
			s.Peers[0].Hostname == "lan-gw.pg" &&
			len(s.Peers[0].ApprovedRoutes) == 1 &&
			s.Peers[0].ApprovedRoutes[0] == "192.168.50.0/24"
	})

	// 7. Send REAL WireGuard encrypted packet from Alice (10.8.0.25) -> LAN host 192.168.50.88:80 via Subnet Router!
	sendAndExpectDelivery(t, aliceTUN, routerTUN, "10.8.0.25", "192.168.50.88", 51001, 80, "SUBNET_HTTP_ALLOWED")

	// 8. Forbidden port 22 to 192.168.50.88:22 MUST be blocked by Router's AuditingTUN!
	blockedSubPkt := buildTestIPv4TCP("10.8.0.25", "192.168.50.88", 51002, 22, []byte("SUBNET_SSH_DENIED"))
	aliceTUN.injectOutbound(blockedSubPkt)
	if got, ok := routerTUN.waitInbound(500 * time.Millisecond); ok && bytes.Contains(got, []byte("SUBNET_SSH_DENIED")) {
		t.Fatal("Subnet Router ACL violation: forbidden port 22 entered router TUN!")
	}

	// 9. Verify Member Portal shows Alice's permitted target (lan-gw.pg + 192.168.50.0/24).
	_, portalAfter := apiDo("GET", "/api/v1/me/portal", aliceTok, nil)
	rawPortal, _ := json.Marshal(portalAfter)
	if !strings.Contains(string(rawPortal), "lan-gw.pg") || !strings.Contains(string(rawPortal), "192.168.50.0/24") {
		t.Fatalf("expected member portal to include lan-gw.pg & approved subnet, got: %s", string(rawPortal))
	}

	// 10. Verify Admin Operation Audit Logs captured rate-limit, approval, route approval, and ACL creation!
	audResp, audBody := apiDo("GET", "/api/v1/audit?limit=100", ownerTok, nil)
	if audResp.StatusCode != 200 {
		t.Fatalf("audit endpoint failed: %d", audResp.StatusCode)
	}
	rawAud, _ := json.Marshal(audBody)
	for _, act := range []string{"auth.login_rate_limited", "user.create", "node.approve", "node.approve_routes", "acl.create"} {
		if !strings.Contains(string(rawAud), act) {
			t.Fatalf("expected audit log to record %q, got: %s", act, string(rawAud))
		}
	}
}
