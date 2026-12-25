package store

import (
	"path/filepath"
	"testing"
)

func TestSetNodeAccessPerDeviceOverrides(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "test.db"), "10.88.0.0/24", "https://pg.test")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	// Tighten admin default so admins only see admins/servers cleanly.
	if _, err := st.TightenAdminDefaultACL("net-default"); err != nil {
		t.Fatalf("tighten: %v", err)
	}

	// Create 3 nodes: admin laptop, server A, server B, plus 2 visitors in grp-visitors.
	invAdmin, _ := st.CreateInvite(Invite{NetworkID: "net-default", GroupID: "grp-admins", Role: "admin", MaxUses: 5, AutoApprove: true})
	invVisitor, _ := st.CreateInvite(Invite{NetworkID: "net-default", GroupID: "grp-visitors", Role: "visitor", MaxUses: 5, AutoApprove: true})

	join := func(code, name, pub string) *Node {
		n, _, err := st.JoinWithInvite(code, name, pub, "linux", "amd64", "0.3.4", "")
		if err != nil {
			t.Fatalf("join %s: %v", name, err)
		}
		return n
	}

	mac := join(invAdmin.Code, "laptop", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
	srvA := join(invAdmin.Code, "srv-a", "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=")
	srvB := join(invAdmin.Code, "srv-b", "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=")
	vis1 := join(invVisitor.Code, "vis-1", "DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD=")
	vis2 := join(invVisitor.Code, "vis-2", "EEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE=")

	// Group rule: grp-visitors -> srv-a (allow, P100)
	if _, err := st.CreateACLRule(ACLRule{
		NetworkID: "net-default", Name: "visitors to srv-a", Priority: 100, Enabled: true,
		Action: "allow", SrcType: "group", SrcID: "grp-visitors", DstType: "node", DstID: srvA.ID,
		Protocols: "all", Ports: "*",
	}); err != nil {
		t.Fatalf("create group rule: %v", err)
	}

	// Now customize vis-1 per-device:
	//   Outbound: REMOVE srv-a (overrides group allow!), ADD srv-b
	//   Inbound:  ALLOW laptop to reach vis-1
	outTargets := []string{srvB.ID}
	inSources := []string{mac.ID}
	res, err := st.SetNodeAccess(vis1.ID, &outTargets, &inSources, "all", "*")
	if err != nil {
		t.Fatalf("SetNodeAccess: %v", err)
	}
	if res.AllowRulesAdded != 2 || res.DenyRulesAdded != 1 {
		t.Fatalf("expected 2 allow + 1 deny, got allow=%d deny=%d", res.AllowRulesAdded, res.DenyRulesAdded)
	}

	// Verify vis-1 effective access: can reach srv-b, CANNOT reach srv-a, laptop can reach vis-1.
	hasPeer := func(sum *EffectiveAccessSummary, id string) (out, in bool) {
		for _, p := range sum.VisiblePeers {
			if p.NodeID == id {
				return p.OutboundPorts != "", p.InboundPorts != ""
			}
		}
		return false, false
	}

	v1OutA, _ := hasPeer(res.Preview, srvA.ID)
	v1OutB, _ := hasPeer(res.Preview, srvB.ID)
	_, v1InMac := hasPeer(res.Preview, mac.ID)
	if v1OutA {
		t.Fatalf("vis-1 should NOT be able to access srv-a after per-device override")
	}
	if !v1OutB {
		t.Fatalf("vis-1 SHOULD be able to access srv-b")
	}
	if !v1InMac {
		t.Fatalf("laptop SHOULD be able to access vis-1 inbound")
	}

	// Verify vis-2 (same group!) is completely unaffected: still accesses srv-a, cannot access srv-b.
	sumV2, err := st.EffectiveAccessForNode(vis2.ID)
	if err != nil {
		t.Fatalf("EffectiveAccessForNode(vis2): %v", err)
	}
	v2OutA, _ := hasPeer(sumV2, srvA.ID)
	v2OutB, _ := hasPeer(sumV2, srvB.ID)
	if !v2OutA || v2OutB {
		t.Fatalf("vis-2 group access was unexpectedly altered: outA=%v outB=%v", v2OutA, v2OutB)
	}

	// Verify compiled WireGuard bundle for srv-a has a priority-5 deny for vis-1 before priority-100 allow.
	bundleA, err := st.CompileNodeBundle(srvA.ID)
	if err != nil {
		t.Fatalf("CompileNodeBundle(srvA): %v", err)
	}
	foundDenyFirst := false
	for _, r := range bundleA.InboundRules {
		if r.SrcNodeID == vis1.ID {
			if r.Action == "deny" {
				foundDenyFirst = true
			}
			break
		}
	}
	if !foundDenyFirst {
		t.Fatalf("expected srv-a compiled inbound rules to have deny first for vis-1: %#v", bundleA.InboundRules)
	}
}
