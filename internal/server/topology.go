package server

import (
	"math"
	"net/http"
	"sort"
	"time"

	"github.com/star5o/peergate/internal/store"
	"github.com/star5o/peergate/pkg/protocol"
)

type nodeTopoObs struct {
	RelayRTTMs      map[string]float64
	ReachableRelays []string
	JumpStats       *protocol.JumpRelayStatus
	UpdatedAt       time.Time
}

type TopologyNode struct {
	ID              string                    `json:"id"`
	Name            string                    `json:"name"`
	OverlayIP       string                    `json:"overlay_ip"`
	Online          bool                      `json:"online"`
	OS              string                    `json:"os"`
	Role            string                    `json:"role"`
	Version         string                    `json:"version,omitempty"`
	RelayEnabled    bool                      `json:"relay_enabled"`
	RelayActive     bool                      `json:"relay_active"`
	RelayUDPPort    int                       `json:"relay_udp_port,omitempty"`
	RelayWSSPort    int                       `json:"relay_wss_port,omitempty"`
	RelayPriority   int                       `json:"relay_priority,omitempty"`
	RelayCertSHA256 string                    `json:"relay_cert_sha256,omitempty"`
	JumpStats       *protocol.JumpRelayStatus `json:"jump_stats,omitempty"`
	RelayRTTMs      map[string]float64        `json:"relay_rtts,omitempty"`
}

type TopologyLink struct {
	FromNodeID      string  `json:"from_node_id"`
	ToNodeID        string  `json:"to_node_id"`
	PathType        string  `json:"path_type"`
	RelayID         string  `json:"relay_id,omitempty"`
	Endpoint        string  `json:"endpoint,omitempty"`
	RTTMs           float64 `json:"rtt_ms"`
	DirectReachable bool    `json:"direct_reachable"`
	DirectRTTMs     float64 `json:"direct_rtt_ms,omitempty"`
}

type TopologyRecommendation struct {
	NodeAID   string  `json:"node_a_id"`
	NodeAName string  `json:"node_a_name"`
	NodeBID   string  `json:"node_b_id"`
	NodeBName string  `json:"node_b_name"`
	RelayID   string  `json:"relay_id"`
	RelayName string  `json:"relay_name"`
	EstRTTMs  float64 `json:"est_rtt_ms"`
}

const topoObsTTL = 90 * time.Second

// recordNodeTopology stores live per-node relay RTTs and jump-relay telemetry.
// Returns true ONLY when the peer's set of reachable relay IDs changed (never on RTT jitter),
// OR when recovering from an expired/stale observation (>90s) so control plane immediately
// re-pushes ReachableRelays after laptop sleep/wake or transient disconnect.
func (s *Server) recordNodeTopology(nodeID string, hb protocol.NodeHeartbeat) bool {
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.nodeTopoObs == nil {
		s.nodeTopoObs = make(map[string]nodeTopoObs)
	}
	prev := s.nodeTopoObs[nodeID]
	prevFresh := !prev.UpdatedAt.IsZero() && now.Sub(prev.UpdatedAt) < topoObsTTL
	var prevRelays []string
	if prevFresh {
		prevRelays = prev.ReachableRelays
	}

	obs := nodeTopoObs{UpdatedAt: now}
	if len(hb.RelayRTTMs) > 0 {
		cp := make(map[string]float64, len(hb.RelayRTTMs))
		ids := make([]string, 0, len(hb.RelayRTTMs))
		for k, v := range hb.RelayRTTMs {
			cp[k] = v
			if v > 0 {
				ids = append(ids, k)
			}
		}
		sort.Strings(ids)
		obs.RelayRTTMs = cp
		obs.ReachableRelays = ids
	}
	if hb.JumpRelay != nil {
		cp := *hb.JumpRelay
		obs.JumpStats = &cp
	}
	s.nodeTopoObs[nodeID] = obs

	// Record data-plane liveness observed by this online node for its peers so nodes that
	// temporarily drop public control-plane WS while remaining reachable on LAN aren't shown offline.
	if len(hb.PeerStates) > 0 {
		if s.peerDataPlaneObs == nil {
			s.peerDataPlaneObs = make(map[string]time.Time)
		}
		for _, ps := range hb.PeerStates {
			if ps.PeerNodeID != "" && (ps.DataPlaneAlive || ps.DirectReachable) {
				s.peerDataPlaneObs[ps.PeerNodeID] = now
			}
		}
	}
	return !equalStringSlices(prevRelays, obs.ReachableRelays)
}

// clearNodeTopology clears cached reachable-relay telemetry when a node's control WS disconnects
// so peers do not retain stale relay lists and reconnecting always triggers a fresh broadcast.
func (s *Server) clearNodeTopology(nodeID string) {
	s.mu.Lock()
	delete(s.nodeTopoObs, nodeID)
	s.mu.Unlock()
}

// pruneStaleObservations periodically reaps expired in-memory telemetry maps to prevent unbounded growth.
func (s *Server) pruneStaleObservations() {
	now := time.Now()
	s.mu.Lock()
	for id, obs := range s.nodeTopoObs {
		if now.Sub(obs.UpdatedAt) > 10*time.Minute {
			delete(s.nodeTopoObs, id)
		}
	}
	for id, ts := range s.peerDataPlaneObs {
		if now.Sub(ts) > 10*time.Minute {
			delete(s.peerDataPlaneObs, id)
		}
	}
	for id, obs := range s.relayClientObs {
		if now.Sub(obs.LastSeen) > 10*time.Minute {
			delete(s.relayClientObs, id)
		}
	}
	for id, obs := range s.relayProbeObs {
		if now.Sub(obs.ProbedAt) > 10*time.Minute {
			delete(s.relayProbeObs, id)
		}
	}
	s.mu.Unlock()
}

// enrichNodesOnline promotes nodes that temporarily lost control-plane WS connectivity to
// online in console views when another online peer recently proved data-plane reachability.
func (s *Server) enrichNodesOnline(nodes []store.Node) {
	if len(nodes) == 0 {
		return
	}
	now := time.Now()
	nowUnix := now.Unix()
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.peerDataPlaneObs) == 0 {
		return
	}
	for i := range nodes {
		if nodes[i].Online || nodes[i].Disabled || !nodes[i].Approved {
			continue
		}
		if nodes[i].ExpiresAt > 0 && nowUnix > nodes[i].ExpiresAt {
			continue
		}
		if seen, ok := s.peerDataPlaneObs[nodes[i].ID]; ok && now.Sub(seen) < 90*time.Second {
			nodes[i].Online = true
		}
	}
}

func equalStringSlices(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func (s *Server) injectPeerReachableRelays(bundle *protocol.NodeConfigBundle) {
	if bundle == nil || len(bundle.Peers) == 0 {
		return
	}
	now := time.Now()
	s.mu.RLock()
	defer s.mu.RUnlock()
	for i := range bundle.Peers {
		if obs, ok := s.nodeTopoObs[bundle.Peers[i].NodeID]; ok && now.Sub(obs.UpdatedAt) < topoObsTTL && len(obs.ReachableRelays) > 0 {
			bundle.Peers[i].ReachableRelays = append([]string(nil), obs.ReachableRelays...)
		}
	}
}

func (s *Server) allRelaysEnriched(r *http.Request, networkID string) ([]RelayView, error) {
	standalone, err := s.store.ListRelays()
	if err != nil {
		return nil, err
	}
	enriched := s.enrichRelays(r.Context(), standalone)

	jumpRelays, jumpNodes := s.store.SynthesizedJumpRelays(networkID)
	s.mu.RLock()
	for _, jr := range jumpRelays {
		online := false
		rv := RelayView{
			RelayInfo: jr,
			Source:    "node-jump",
		}
		if jn, ok := jumpNodes[jr.ID]; ok {
			online = jn.Online
			rv.Version = jn.Version
			if obs, ok := s.nodeTopoObs[jn.ID]; ok && obs.JumpStats != nil {
				rv.ActivePeers = obs.JumpStats.ActivePeers
				rv.RelayedBytes = obs.JumpStats.RelayedBytes
			}
			if !online {
				if seen, ok := s.peerDataPlaneObs[jn.ID]; ok && time.Since(seen) < 90*time.Second {
					online = true
				}
			}
		}
		if cObs, ok := s.relayClientObs[jr.ID]; ok && time.Since(cObs.LastSeen) < 90*time.Second {
			rv.AvgRTTMs = cObs.AvgRTTMs
			online = true
		}
		rv.Online = online
		enriched = append(enriched, rv)
	}
	s.mu.RUnlock()

	sort.Slice(enriched, func(i, j int) bool {
		if enriched[i].Priority != enriched[j].Priority {
			return enriched[i].Priority < enriched[j].Priority
		}
		return enriched[i].Name < enriched[j].Name
	})
	return enriched, nil
}

func (s *Server) handleTopology(w http.ResponseWriter, r *http.Request) {
	netID := r.URL.Query().Get("network_id")
	if netID == "" {
		netID = "net-default"
	}
	nodes, err := s.store.ListNodes(netID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.enrichNodesOnline(nodes)
	relays, err := s.allRelaysEnriched(r, netID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	data, err := s.buildTopologyData(netID, nodes, relays)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, data)
}

func (s *Server) buildTopologyData(netID string, nodes []store.Node, relays []RelayView) (map[string]any, error) {
	policies, err := s.store.ListPeerRoutePolicies(netID)
	if err != nil {
		return nil, err
	}

	now := time.Now()
	topoNodes := make([]TopologyNode, 0, len(nodes))
	links := make([]TopologyLink, 0)
	directPair := map[string]bool{}
	relayRTTByNode := map[string]map[string]float64{}

	s.mu.RLock()
	for _, n := range nodes {
		if n.Disabled {
			continue
		}
		tn := TopologyNode{
			ID:              n.ID,
			Name:            n.Name,
			OverlayIP:       n.OverlayIP,
			Online:          n.Online,
			OS:              n.OS,
			Role:            n.Role,
			Version:         n.Version,
			RelayEnabled:    n.RelayEnabled,
			RelayActive:     n.RelayActive,
			RelayUDPPort:    n.RelayUDPPort,
			RelayWSSPort:    n.RelayWSSPort,
			RelayPriority:   n.RelayPriority,
			RelayCertSHA256: n.RelayCertSHA256,
		}
		if obs, ok := s.nodeTopoObs[n.ID]; ok && now.Sub(obs.UpdatedAt) < 90*time.Second {
			tn.JumpStats = obs.JumpStats
			tn.RelayRTTMs = obs.RelayRTTMs
			relayRTTByNode[n.ID] = obs.RelayRTTMs
		}
		topoNodes = append(topoNodes, tn)

		if n.Online {
			for _, ps := range n.PeerStates {
				links = append(links, TopologyLink{
					FromNodeID:      n.ID,
					ToNodeID:        ps.PeerNodeID,
					PathType:        ps.PathType,
					RelayID:         ps.RelayID,
					Endpoint:        ps.Endpoint,
					RTTMs:           ps.RTTMs,
					DirectReachable: ps.DirectReachable || ps.PathType == protocol.PathDirect,
					DirectRTTMs:     ps.DirectRTTMs,
				})
				if ps.DirectReachable || ps.PathType == protocol.PathDirect {
					a, b := n.ID, ps.PeerNodeID
					if a > b {
						a, b = b, a
					}
					directPair[a+"|"+b] = true
				}
			}
		}
	}
	s.mu.RUnlock()

	// Build recommendations for online node pairs that cannot direct-connect right now:
	// pick the shared relay minimizing RTT(A -> R) + RTT(B -> R).
	relayNameByID := map[string]string{}
	for _, rv := range relays {
		if rv.Enabled {
			relayNameByID[rv.ID] = rv.Name
		}
	}
	recs := make([]TopologyRecommendation, 0)
	for i := 0; i < len(topoNodes); i++ {
		if !topoNodes[i].Online {
			continue
		}
		for j := i + 1; j < len(topoNodes); j++ {
			if !topoNodes[j].Online {
				continue
			}
			a, b := topoNodes[i], topoNodes[j]
			k1, k2 := a.ID, b.ID
			if k1 > k2 {
				k1, k2 = k2, k1
			}
			if directPair[k1+"|"+k2] {
				continue
			}
			rA := relayRTTByNode[a.ID]
			rB := relayRTTByNode[b.ID]
			if len(rA) == 0 || len(rB) == 0 {
				continue
			}
			bestID := ""
			bestSum := math.MaxFloat64
			for rid, rttA := range rA {
				if rid == "node-"+a.ID || rid == "node-"+b.ID {
					continue
				}
				rttB, ok := rB[rid]
				if !ok || rttA <= 0 || rttB <= 0 {
					continue
				}
				if _, valid := relayNameByID[rid]; !valid {
					continue
				}
				if sum := rttA + rttB; sum < bestSum {
					bestSum = sum
					bestID = rid
				}
			}
			if bestID != "" {
				recs = append(recs, TopologyRecommendation{
					NodeAID:   a.ID,
					NodeAName: a.Name,
					NodeBID:   b.ID,
					NodeBName: b.Name,
					RelayID:   bestID,
					RelayName: relayNameByID[bestID],
					EstRTTMs:  math.Round(bestSum*10) / 10,
				})
			}
		}
	}

	return map[string]any{
		"nodes":           topoNodes,
		"relays":          relays,
		"links":           links,
		"policies":        policies,
		"recommendations": recs,
	}, nil
}

func (s *Server) handleListRoutePolicies(w http.ResponseWriter, r *http.Request) {
	pols, err := s.store.ListPeerRoutePolicies(r.URL.Query().Get("network_id"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"policies": pols})
}

func (s *Server) handleUpsertRoutePolicy(w http.ResponseWriter, r *http.Request) {
	var req protocol.PeerRoutePolicy
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	pol, err := s.store.UpsertPeerRoutePolicy(req)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit(r, s.currentUser(r), "route_policy.upsert", "route_policy", pol.ID, pol.NodeAName+"<->"+pol.NodeBName+" ("+pol.Mode+" "+pol.RelayName+")")
	go s.BroadcastNetwork(pol.NetworkID)
	writeJSON(w, http.StatusOK, pol)
}

func (s *Server) handleDeleteRoutePolicy(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	netID, err := s.store.DeletePeerRoutePolicy(id)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit(r, s.currentUser(r), "route_policy.delete", "route_policy", id, "")
	go s.BroadcastNetwork(netID)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleSetNodeJumpRelay(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req struct {
		Enabled  bool `json:"enabled"`
		UDPPort  int  `json:"udp_port"`
		WSSPort  int  `json:"wss_port"`
		Priority int  `json:"priority"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	node, err := s.store.SetNodeJumpRelay(id, req.Enabled, req.UDPPort, req.WSSPort, req.Priority)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	action := "disabled"
	if req.Enabled {
		action = "enabled"
	}
	s.audit(r, s.currentUser(r), "node.jump_relay", "node", id, node.Name+" "+action)
	go s.BroadcastNetwork(node.NetworkID)
	writeJSON(w, http.StatusOK, node)
}
