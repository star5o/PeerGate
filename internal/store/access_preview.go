package store

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/star5o/peergate/pkg/hosts"
	"github.com/star5o/peergate/pkg/protocol"
)

type nodeRelayPolicy struct {
	restricted    bool
	allowTokens   map[string]struct{}
	disableDirect bool
}

func (p nodeRelayPolicy) allows(r protocol.RelayInfo) bool {
	if !p.restricted {
		return true
	}
	if _, ok := p.allowTokens[r.ID]; ok {
		return true
	}
	if r.NodeID != "" {
		if _, ok := p.allowTokens["node-"+r.NodeID]; ok {
			return true
		}
	}
	reg := protocol.NormalizeRegion(r.Region)
	if _, ok := p.allowTokens[reg]; ok {
		return true
	}
	return false
}

func resolveNodeRelayPolicy(node Node, groupsByID map[string]Group, userGroupIDs map[string][]string) nodeRelayPolicy {
	gids := make([]string, 0, len(userGroupIDs[node.UserID])+2)
	seen := map[string]struct{}{}
	addGID := func(id string) {
		if id == "" {
			return
		}
		if _, ok := seen[id]; ok {
			return
		}
		seen[id] = struct{}{}
		gids = append(gids, id)
	}
	for _, gid := range userGroupIDs[node.UserID] {
		addGID(gid)
	}
	if node.Role == "admin" || node.Role == "owner" {
		addGID("grp-admins")
	}
	if node.Role == "server" {
		addGID("grp-servers")
	}
	return resolveGroupsRelayPolicy(gids, node.Role == "admin" || node.Role == "owner", groupsByID)
}

func resolveGroupsRelayPolicy(gids []string, isAdmin bool, groupsByID map[string]Group) nodeRelayPolicy {
	if len(gids) == 0 {
		return nodeRelayPolicy{}
	}
	hasUnrestricted := false
	hasRestricted := false
	allowTokens := map[string]struct{}{}
	disableDirect := false

	for _, gid := range gids {
		g, ok := groupsByID[gid]
		if !ok {
			continue
		}
		if !isAdmin && g.DisableDirect {
			disableDirect = true
		}
		if len(g.AllowedRelays) == 0 {
			hasUnrestricted = true
			continue
		}
		hasRestricted = true
		for _, tok := range g.AllowedRelays {
			t := strings.TrimSpace(tok)
			if t == "" || strings.EqualFold(t, "none") {
				continue
			}
			allowTokens[t] = struct{}{}
		}
	}
	if hasUnrestricted || !hasRestricted {
		return nodeRelayPolicy{restricted: false, disableDirect: disableDirect}
	}
	return nodeRelayPolicy{
		restricted:    true,
		allowTokens:   allowTokens,
		disableDirect: disableDirect,
	}
}

// EffectivePeerAccess describes what a target node or group can see and access.
type EffectivePeerAccess struct {
	NodeID        string `json:"node_id"`
	Name          string `json:"name"`
	Hostname      string `json:"hostname"`
	OverlayIP     string `json:"overlay_ip"`
	Role          string `json:"role"`
	Online        bool   `json:"online"`
	OutboundPorts string `json:"outbound_ports"`
	InboundPorts  string `json:"inbound_ports"`
	Visibility    string `json:"visibility"` // "bidirectional" | "outbound_only" | "inbound_only"
}

// EffectiveRelayAccess describes whether a relay is allowed or blocked for a subject.
type EffectiveRelayAccess struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Region   string `json:"region"`
	Priority int    `json:"priority"`
	Allowed  bool   `json:"allowed"`
}

// EffectiveAccessSummary is a WYSIWYG preview of exactly what peers & relays a node or group receives.
type EffectiveAccessSummary struct {
	SubjectType     string                 `json:"subject_type"` // "node" | "group"
	SubjectID       string                 `json:"subject_id"`
	SubjectName     string                 `json:"subject_name"`
	VisiblePeers    []EffectivePeerAccess  `json:"visible_peers"`
	HiddenNodeCount int                    `json:"hidden_node_count"`
	AllowedRelays   []EffectiveRelayAccess `json:"allowed_relays"`
	BlockedRelays   []EffectiveRelayAccess `json:"blocked_relays"`
	RelayRestricted bool                   `json:"relay_restricted"`
	DisableDirect   bool                   `json:"disable_direct"`
	Warnings        []string               `json:"warnings,omitempty"`
}

// EffectiveAccessForNode computes the exact peers and relays a node receives in CompileNodeBundle.
func (s *Store) EffectiveAccessForNode(nodeID string) (*EffectiveAccessSummary, error) {
	target, err := s.GetNode(nodeID)
	if err != nil {
		return nil, err
	}
	return s.computeEffectiveAccess("node", target.ID, target.Name, *target, target.NetworkID, nil)
}

// EffectiveAccessForGroup simulates a typical visitor/member node belonging exclusively to groupID.
func (s *Store) EffectiveAccessForGroup(groupID, networkID string) (*EffectiveAccessSummary, error) {
	g, err := s.GetGroup(groupID)
	if err != nil {
		return nil, err
	}
	if networkID == "" {
		networkID = "net-default"
	}
	role := "visitor"
	if g.ID == "grp-admins" {
		role = "admin"
	} else if g.ID == "grp-servers" {
		role = "server"
	}
	probeNode := Node{
		ID:        "probe-" + g.ID,
		NetworkID: networkID,
		UserID:    "probe-user-" + g.ID,
		Name:      g.Name,
		Role:      role,
		Approved:  true,
	}
	return s.computeEffectiveAccess("group", g.ID, g.Name, probeNode, networkID, []string{g.ID})
}

func (s *Store) computeEffectiveAccess(subjectType, subjectID, subjectName string, subjectNode Node, networkID string, overrideGroupIDs []string) (*EffectiveAccessSummary, error) {
	netObj, err := s.GetNetwork(networkID)
	if err != nil {
		return nil, err
	}
	allNodes, err := s.ListNodes(networkID)
	if err != nil {
		return nil, err
	}
	rules, err := s.ListACLRules(networkID)
	if err != nil {
		return nil, err
	}
	relays, err := s.ListRelays()
	if err != nil {
		return nil, err
	}
	allGroups, _ := s.ListGroups()
	groupsByID := make(map[string]Group, len(allGroups))
	for _, g := range allGroups {
		groupsByID[g.ID] = g
	}
	userGroupIDs := s.loadUserGroupIDs()
	if len(overrideGroupIDs) > 0 {
		userGroupIDs[subjectNode.UserID] = overrideGroupIDs
	}

	now := time.Now().Unix()
	activeRules := make([]ACLRule, 0, len(rules))
	for _, r := range rules {
		if r.Enabled && (r.ExpiresAt == 0 || now <= r.ExpiresAt) {
			activeRules = append(activeRules, r)
		}
	}

	hostDomain := s.HostDomain()
	visible := make([]EffectivePeerAccess, 0)
	hiddenCount := 0
	inboundOnlyCount := 0

	for _, peer := range allNodes {
		if peer.ID == subjectNode.ID || peer.Disabled || !peer.Approved || (peer.ExpiresAt > 0 && now > peer.ExpiresAt) {
			continue
		}
		outPorts := allowedSummary(subjectNode, peer, activeRules, netObj.DefaultAction, userGroupIDs)
		inPorts := allowedSummary(peer, subjectNode, activeRules, netObj.DefaultAction, userGroupIDs)
		subOut, subOutPorts := allowedSubnetsForPeer(subjectNode, peer, activeRules, netObj.DefaultAction, userGroupIDs)
		subIn, _ := allowedSubnetsForPeer(peer, subjectNode, activeRules, netObj.DefaultAction, userGroupIDs)
		if outPorts == "" && subOutPorts != "" {
			outPorts = subOutPorts
		}
		if outPorts == "" && inPorts == "" && len(subOut) == 0 && len(subIn) == 0 {
			hiddenCount++
			continue
		}
		vis := "bidirectional"
		if outPorts != "" && inPorts == "" {
			vis = "outbound_only"
		} else if outPorts == "" && inPorts != "" {
			vis = "inbound_only"
			inboundOnlyCount++
		}
		visible = append(visible, EffectivePeerAccess{
			NodeID:        peer.ID,
			Name:          peer.Name,
			Hostname:      hosts.Hostname(peer.Name, hostDomain),
			OverlayIP:     peer.OverlayIP,
			Role:          peer.Role,
			Online:        peer.Online,
			OutboundPorts: outPorts,
			InboundPorts:  inPorts,
			Visibility:    vis,
		})
	}

	var relayPol nodeRelayPolicy
	if len(overrideGroupIDs) > 0 {
		relayPol = resolveGroupsRelayPolicy(overrideGroupIDs, subjectNode.Role == "admin" || subjectNode.Role == "owner", groupsByID)
	} else {
		relayPol = resolveNodeRelayPolicy(subjectNode, groupsByID, userGroupIDs)
	}

	allRelays := make([]protocol.RelayInfo, 0, len(relays))
	for _, r := range relays {
		if r.Enabled {
			allRelays = append(allRelays, r)
		}
	}
	jumpRelays, _ := s.SynthesizedJumpRelays(networkID)
	for _, jr := range jumpRelays {
		if jr.NodeID == subjectNode.ID {
			continue
		}
		allRelays = append(allRelays, jr)
	}
	sort.Slice(allRelays, func(i, j int) bool { return allRelays[i].Priority < allRelays[j].Priority })

	allowedRelays := make([]EffectiveRelayAccess, 0)
	blockedRelays := make([]EffectiveRelayAccess, 0)
	for _, r := range allRelays {
		item := EffectiveRelayAccess{
			ID:       r.ID,
			Name:     r.Name,
			Region:   r.Region,
			Priority: r.Priority,
			Allowed:  relayPol.allows(r),
		}
		if item.Allowed {
			allowedRelays = append(allowedRelays, item)
		} else {
			blockedRelays = append(blockedRelays, item)
		}
	}

	var warnings []string
	if inboundOnlyCount > 0 && subjectNode.Role != "admin" && subjectNode.Role != "owner" {
		warnings = append(warnings, fmt.Sprintf("因存在允许其他设备（如管理员全放行规则）主动访问本对象的 ACL，客户端节点列表中仍会露出 %d 台仅入站设备名与 IP；收紧管理员规则为「仅管理员互访」即可彻底隐藏", inboundOnlyCount))
	}
	if relayPol.restricted && len(allowedRelays) == 0 {
		warnings = append(warnings, "当前中继白名单下暂无在线可用中继，设备将无法通过中继通信")
	}

	return &EffectiveAccessSummary{
		SubjectType:     subjectType,
		SubjectID:       subjectID,
		SubjectName:     subjectName,
		VisiblePeers:    visible,
		HiddenNodeCount: hiddenCount,
		AllowedRelays:   allowedRelays,
		BlockedRelays:   blockedRelays,
		RelayRestricted: relayPol.restricted,
		DisableDirect:   relayPol.disableDirect,
		Warnings:        warnings,
	}, nil
}

// TightenAdminDefaultACL converts legacy "admins -> all" allow rules in networkID into
// "admins -> admins" + "admins -> servers" so visitors cannot see admin personal devices.
func (s *Store) TightenAdminDefaultACL(networkID string) (int, error) {
	if networkID == "" {
		networkID = "net-default"
	}
	res, err := s.db.Exec(`
		UPDATE acl_rules
		SET name='管理员设备互通', dst_type='group', dst_id='grp-admins', note='管理员个人设备间全端口互通（对访客默认隐身）'
		WHERE network_id=? AND enabled=1 AND action='allow' AND src_type='group' AND src_id='grp-admins' AND dst_type='all'`,
		networkID)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()

	var srvRuleCount int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM acl_rules WHERE network_id=? AND src_type='group' AND src_id='grp-admins' AND dst_type='group' AND dst_id='grp-servers'`, networkID).Scan(&srvRuleCount)
	if srvRuleCount == 0 {
		_, _ = s.db.Exec(`INSERT INTO acl_rules(id, network_id, name, priority, enabled, action, src_type, src_id, dst_type, dst_id, protocols, ports, note, expires_at, created_at)
			VALUES(?,?,?,?,1,'allow','group','grp-admins','group','grp-servers','all','*','管理员可访问全部服务器节点',0,?)`,
			"acl-"+shortID(), networkID, "管理员访问服务器", 12, time.Now().Unix())
	}
	s.BumpConfigVersion()
	return int(n), nil
}
