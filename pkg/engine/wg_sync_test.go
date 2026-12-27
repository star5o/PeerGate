package engine

import (
	"strings"
	"testing"

	"github.com/star5o/peergate/pkg/protocol"
)

func TestBuildWGPeerDiffIPCIncremental(t *testing.T) {
	kpA, err := protocol.GenerateKeyPair()
	if err != nil {
		t.Fatalf("gen key A: %v", err)
	}
	kpB, err := protocol.GenerateKeyPair()
	if err != nil {
		t.Fatalf("gen key B: %v", err)
	}
	hexA, _ := protocol.KeyBase64ToHex(kpA.PublicKey)
	hexB, _ := protocol.KeyBase64ToHex(kpB.PublicKey)

	peers := []protocol.PeerInfo{
		{NodeID: "n1", PubKey: kpA.PublicKey, OverlayIP: "10.8.0.10", ApprovedRoutes: []string{"192.168.10.0/24"}},
		{NodeID: "n2", PubKey: kpB.PublicKey, OverlayIP: "10.8.0.11"},
	}

	// 1. Initial sync adds both peers without replace_peers=true.
	ipc, state := buildWGPeerDiffIPC(nil, peers)
	if strings.Contains(ipc, "replace_peers=true") {
		t.Fatalf("must never emit replace_peers=true, got:\n%s", ipc)
	}
	if !strings.Contains(ipc, "public_key="+hexA+"\nendpoint=pg:"+hexA) {
		t.Fatalf("missing initial peer A stanza:\n%s", ipc)
	}
	if !strings.Contains(ipc, "public_key="+hexB+"\nendpoint=pg:"+hexB) {
		t.Fatalf("missing initial peer B stanza:\n%s", ipc)
	}

	// 2. Routine config_push (reordered peers, same keys & routes, e.g. online/relay status flap) -> NO-OP!
	reordered := []protocol.PeerInfo{peers[1], peers[0]}
	ipc2, state2 := buildWGPeerDiffIPC(state, reordered)
	if ipc2 != "" {
		t.Fatalf("expected empty IPC for unchanged peers, got:\n%s", ipc2)
	}

	// 3. Updating approved routes on peer B updates allowed_ips in-place without remove or endpoint reset.
	updated := []protocol.PeerInfo{
		peers[0],
		{NodeID: "n2", PubKey: kpB.PublicKey, OverlayIP: "10.8.0.11", ApprovedRoutes: []string{"10.20.0.0/16"}},
	}
	ipc3, state3 := buildWGPeerDiffIPC(state2, updated)
	if strings.Contains(ipc3, hexA) {
		t.Fatalf("unchanged peer A must not be touched:\n%s", ipc3)
	}
	if strings.Contains(ipc3, "remove=true") || strings.Contains(ipc3, "endpoint=") {
		t.Fatalf("route-only update must not remove peer or reset endpoint:\n%s", ipc3)
	}
	if !strings.Contains(ipc3, "public_key="+hexB+"\nreplace_allowed_ips=true\nallowed_ip=10.20.0.0/16\nallowed_ip=10.8.0.11/32\n") {
		t.Fatalf("unexpected route update IPC:\n%s", ipc3)
	}

	// 4. Removing peer A emits remove=true ONLY for peer A and leaves peer B untouched.
	ipc4, state4 := buildWGPeerDiffIPC(state3, []protocol.PeerInfo{updated[1]})
	if strings.Contains(ipc4, hexB) {
		t.Fatalf("remaining peer B must not be touched:\n%s", ipc4)
	}
	if ipc4 != "public_key="+hexA+"\nremove=true\n" {
		t.Fatalf("unexpected removal IPC:\n%s", ipc4)
	}
	if len(state4) != 1 {
		t.Fatalf("expected 1 remaining peer in state, got %d", len(state4))
	}
}
