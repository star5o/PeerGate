package store

import (
	"fmt"
	"strings"
	"time"

	"github.com/star5o/peergate/pkg/protocol"
)

// NodeAccessUpdateResult summarizes the node-level ACL diff applied by SetNodeAccess.
type NodeAccessUpdateResult struct {
	AllowRulesAdded int                     `json:"allow_rules_added"`
	DenyRulesAdded  int                     `json:"deny_rules_added"`
	Preview         *EffectiveAccessSummary `json:"preview"`
}

// SetNodeAccess reconciles per-device (node -> node) allow/deny overrides for nodeID so that:
//   - If outboundTargetIDs is non-nil, nodeID's effective outbound reachability to other nodes in
//     its network matches *outboundTargetIDs without modifying any shared group/user/global rules.
//   - If inboundSourceIDs is non-nil, other nodes' effective inbound reachability to nodeID
//     matches *inboundSourceIDs without modifying any shared group/user/global rules.
//
// Group-inherited rules are respected: extra device-specific ALLOW rules (priority 50) are only
// added when not already granted by group rules, and high-priority device-specific DENY rules
// (priority 5) are only added when overriding a group-level allow for this specific device.
func (s *Store) SetNodeAccess(nodeID string, outboundTargetIDs *[]string, inboundSourceIDs *[]string, protocols, ports string) (*NodeAccessUpdateResult, error) {
	target, err := s.GetNode(nodeID)
	if err != nil {
		return nil, err
	}
	netObj, err := s.GetNetwork(target.NetworkID)
	if err != nil {
		return nil, err
	}
	allNodes, err := s.ListNodes(target.NetworkID)
	if err != nil {
		return nil, err
	}
	allRules, err := s.ListACLRules(target.NetworkID)
	if err != nil {
		return nil, err
	}
	userGroupIDs := s.loadUserGroupIDs()

	protocols = strings.TrimSpace(protocols)
	if protocols == "" {
		protocols = "all"
	}
	ports = strings.TrimSpace(ports)
	if ports == "" {
		ports = "*"
	}
	if _, err := protocol.ParsePortRanges(ports); err != nil {
		return nil, fmt.Errorf("invalid ports %q: %w", ports, err)
	}

	now := time.Now().Unix()

	// Determine which existing direct node->node rules will be replaced.
	isReplacedOutbound := func(r ACLRule) bool {
		return outboundTargetIDs != nil && r.SrcType == "node" && r.SrcID == target.ID && r.DstType == "node"
	}
	isReplacedInbound := func(r ACLRule) bool {
		return inboundSourceIDs != nil && r.SrcType == "node" && r.DstType == "node" && r.DstID == target.ID
	}

	baseRules := make([]ACLRule, 0, len(allRules))
	for _, r := range allRules {
		if !r.Enabled || (r.ExpiresAt > 0 && now > r.ExpiresAt) {
			continue
		}
		if isReplacedOutbound(r) || isReplacedInbound(r) {
			continue
		}
		baseRules = append(baseRules, r)
	}

	wantOut := map[string]bool{}
	if outboundTargetIDs != nil {
		for _, id := range *outboundTargetIDs {
			if t := strings.TrimSpace(id); t != "" && t != target.ID {
				wantOut[t] = true
			}
		}
	}
	wantIn := map[string]bool{}
	if inboundSourceIDs != nil {
		for _, id := range *inboundSourceIDs {
			if t := strings.TrimSpace(id); t != "" && t != target.ID {
				wantIn[t] = true
			}
		}
	}

	type pendingRule struct {
		name      string
		priority  int
		action    string
		srcID     string
		dstID     string
		protocols string
		ports     string
		note      string
	}
	var toInsert []pendingRule
	allowAdded := 0
	denyAdded := 0

	for _, peer := range allNodes {
		if peer.ID == target.ID {
			continue
		}

		if outboundTargetIDs != nil {
			inherited := allowedSummary(*target, peer, baseRules, netObj.DefaultAction, userGroupIDs)
			if wantOut[peer.ID] {
				if inherited == "" {
					toInsert = append(toInsert, pendingRule{
						name:      fmt.Sprintf("设备授权: %s → %s", target.Name, peer.Name),
						priority:  50,
						action:    "allow",
						srcID:     target.ID,
						dstID:     peer.ID,
						protocols: protocols,
						ports:     ports,
						note:      "按设备配置的专属访问权限",
					})
					allowAdded++
				}
			} else if inherited != "" {
				toInsert = append(toInsert, pendingRule{
					name:      fmt.Sprintf("设备禁止: %s ✕ %s", target.Name, peer.Name),
					priority:  5,
					action:    "deny",
					srcID:     target.ID,
					dstID:     peer.ID,
					protocols: "all",
					ports:     "*",
					note:      "按设备配置的专属屏蔽规则（覆盖分组默认放行）",
				})
				denyAdded++
			}
		}

		if inboundSourceIDs != nil {
			inheritedIn := allowedSummary(peer, *target, baseRules, netObj.DefaultAction, userGroupIDs)
			if wantIn[peer.ID] {
				if inheritedIn == "" {
					toInsert = append(toInsert, pendingRule{
						name:      fmt.Sprintf("设备授权: %s → %s", peer.Name, target.Name),
						priority:  50,
						action:    "allow",
						srcID:     peer.ID,
						dstID:     target.ID,
						protocols: protocols,
						ports:     ports,
						note:      "按设备配置的专属入站权限",
					})
					allowAdded++
				}
			} else if inheritedIn != "" {
				toInsert = append(toInsert, pendingRule{
					name:      fmt.Sprintf("设备禁止: %s ✕ %s", peer.Name, target.Name),
					priority:  5,
					action:    "deny",
					srcID:     peer.ID,
					dstID:     target.ID,
					protocols: "all",
					ports:     "*",
					note:      "按设备配置的专属入站屏蔽规则（覆盖分组默认放行）",
				})
				denyAdded++
			}
		}
	}

	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	if outboundTargetIDs != nil {
		if _, err := tx.Exec(
			`DELETE FROM acl_rules WHERE network_id=? AND src_type='node' AND src_id=? AND dst_type='node'`,
			target.NetworkID, target.ID,
		); err != nil {
			return nil, err
		}
	}
	if inboundSourceIDs != nil {
		if _, err := tx.Exec(
			`DELETE FROM acl_rules WHERE network_id=? AND src_type='node' AND dst_type='node' AND dst_id=?`,
			target.NetworkID, target.ID,
		); err != nil {
			return nil, err
		}
	}

	for _, pr := range toInsert {
		if _, err := tx.Exec(`INSERT INTO acl_rules(
			id, network_id, name, priority, enabled, action,
			src_type, src_id, dst_type, dst_id, protocols, ports, note, expires_at, created_at
		) VALUES(?,?,?,?,1,?,'node',?,'node',?,?,?,?,0,?)`,
			"acl-"+shortID(), target.NetworkID, pr.name, pr.priority, pr.action,
			pr.srcID, pr.dstID, pr.protocols, pr.ports, pr.note, now,
		); err != nil {
			return nil, err
		}
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}
	s.BumpConfigVersion()

	preview, _ := s.EffectiveAccessForNode(target.ID)
	return &NodeAccessUpdateResult{
		AllowRulesAdded: allowAdded,
		DenyRulesAdded:  denyAdded,
		Preview:         preview,
	}, nil
}
