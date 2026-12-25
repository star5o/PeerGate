package server

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/star5o/peergate/internal/store"
)

func (s *Server) handleUpdateGroup(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req struct {
		Name          string   `json:"name"`
		Description   string   `json:"description"`
		AllowedRelays []string `json:"allowed_relays"`
		DisableDirect bool     `json:"disable_direct"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	g, err := s.store.UpdateGroup(id, req.Name, req.Description, req.AllowedRelays, req.DisableDirect)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit(r, s.currentUser(r), "group.update", "group", g.ID,
		fmt.Sprintf("name=%s relays=%v disable_direct=%v", g.Name, g.AllowedRelays, g.DisableDirect))
	go s.BroadcastNetwork("")
	writeJSON(w, http.StatusOK, g)
}

func (s *Server) handleNodeEffectiveAccess(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	summary, err := s.store.EffectiveAccessForNode(id)
	if err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, summary)
}

func (s *Server) handleSetNodeAccess(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	node, err := s.store.GetNode(id)
	if err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	var req struct {
		OutboundNodeIDs *[]string `json:"outbound_node_ids"`
		InboundNodeIDs  *[]string `json:"inbound_node_ids"`
		Protocols       string    `json:"protocols"`
		Ports           string    `json:"ports"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.OutboundNodeIDs == nil && req.InboundNodeIDs == nil {
		writeError(w, http.StatusBadRequest, "请提供 outbound_node_ids 或 inbound_node_ids")
		return
	}
	res, err := s.store.SetNodeAccess(id, req.OutboundNodeIDs, req.InboundNodeIDs, req.Protocols, req.Ports)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	outCnt, inCnt := -1, -1
	if req.OutboundNodeIDs != nil {
		outCnt = len(*req.OutboundNodeIDs)
	}
	if req.InboundNodeIDs != nil {
		inCnt = len(*req.InboundNodeIDs)
	}
	s.audit(r, s.currentUser(r), "node.access.update", "node", node.ID,
		fmt.Sprintf("name=%s out=%d in=%d allow_added=%d deny_added=%d", node.Name, outCnt, inCnt, res.AllowRulesAdded, res.DenyRulesAdded))
	go s.BroadcastNetwork(node.NetworkID)
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleGroupEffectiveAccess(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	netID := r.URL.Query().Get("network_id")
	summary, err := s.store.EffectiveAccessForGroup(id, netID)
	if err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, summary)
}

func (s *Server) handleTightenAdminDefault(w http.ResponseWriter, r *http.Request) {
	var req struct {
		NetworkID string `json:"network_id"`
	}
	_ = decodeJSON(r, &req)
	if req.NetworkID == "" {
		req.NetworkID = "net-default"
	}
	updated, err := s.store.TightenAdminDefaultACL(req.NetworkID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.audit(r, s.currentUser(r), "acl.tighten_admin_default", "network", req.NetworkID, fmt.Sprintf("updated=%d", updated))
	go s.BroadcastNetwork(req.NetworkID)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "updated": updated})
}

// handleShareAccess implements the one-click "Share Devices / Invite Visitors" workflow:
// 1. Creates or updates a visitor group with optional relay allowlist & disable_direct policy.
// 2. Creates deduplicated allow ACL rules for selected target devices (default all protocols & ports).
// 3. Optionally tightens legacy admins->all rule so visitors cannot see admin personal devices.
// 4. Issues an invite code and returns the live effective-access preview.
func (s *Server) handleShareAccess(w http.ResponseWriter, r *http.Request) {
	var req struct {
		NetworkID          string   `json:"network_id"`
		GroupID            string   `json:"group_id"`
		GroupName          string   `json:"group_name"`
		GroupDescription   string   `json:"group_description"`
		TargetNodeIDs      []string `json:"target_node_ids"`
		Protocols          string   `json:"protocols"`
		Ports              string   `json:"ports"`
		AllowedRelays      []string `json:"allowed_relays"`
		DisableDirect      bool     `json:"disable_direct"`
		Role               string   `json:"role"`
		NamePrefix         string   `json:"name_prefix"`
		MaxUses            int      `json:"max_uses"`
		NodeTTLHours       int      `json:"node_ttl_hours"`
		AutoApprove        bool     `json:"auto_approve"`
		TightenAdminRule   bool     `json:"tighten_admin_rule"`
		Note               string   `json:"note"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.NetworkID == "" {
		req.NetworkID = "net-default"
	}
	if len(req.TargetNodeIDs) == 0 {
		writeError(w, http.StatusBadRequest, "请至少选择 1 台允许访问的目标设备")
		return
	}
	if strings.TrimSpace(req.Protocols) == "" {
		req.Protocols = "all"
	}
	if strings.TrimSpace(req.Ports) == "" {
		req.Ports = "*"
	}
	if req.Role == "" {
		req.Role = "visitor"
	}
	if req.MaxUses <= 0 {
		req.MaxUses = 1
	}

	var grp *store.Group
	var err error
	if strings.TrimSpace(req.GroupID) != "" {
		cur, gerr := s.store.GetGroup(strings.TrimSpace(req.GroupID))
		if gerr != nil {
			writeError(w, http.StatusBadRequest, "目标分组不存在")
			return
		}
		desc := cur.Description
		if strings.TrimSpace(req.GroupDescription) != "" {
			desc = strings.TrimSpace(req.GroupDescription)
		}
		grp, err = s.store.UpdateGroup(cur.ID, cur.Name, desc, req.AllowedRelays, req.DisableDirect)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	} else {
		gname := strings.TrimSpace(req.GroupName)
		if gname == "" {
			gname = "visitors"
		}
		// Reuse existing group by name if present, else create a new dedicated group.
		groups, _ := s.store.ListGroups()
		for _, g := range groups {
			if strings.EqualFold(g.Name, gname) {
				desc := g.Description
				if strings.TrimSpace(req.GroupDescription) != "" {
					desc = strings.TrimSpace(req.GroupDescription)
				}
				grp, err = s.store.UpdateGroup(g.ID, g.Name, desc, req.AllowedRelays, req.DisableDirect)
				break
			}
		}
		if grp == nil && err == nil {
			desc := strings.TrimSpace(req.GroupDescription)
			if desc == "" {
				desc = "通过一键分享创建的访客权限组"
			}
			grp, err = s.store.CreateGroupWithPolicy(gname, desc, req.AllowedRelays, req.DisableDirect)
		}
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}

	if req.TightenAdminRule {
		_, _ = s.store.TightenAdminDefaultACL(req.NetworkID)
	}

	existingRules, _ := s.store.ListACLRules(req.NetworkID)
	createdRules := make([]*store.ACLRule, 0, len(req.TargetNodeIDs))
	targetNames := make([]string, 0, len(req.TargetNodeIDs))

	for _, rawNID := range req.TargetNodeIDs {
		nid := strings.TrimSpace(rawNID)
		if nid == "" {
			continue
		}
		node, nerr := s.store.GetNode(nid)
		if nerr != nil || node.NetworkID != req.NetworkID {
			continue
		}
		targetNames = append(targetNames, node.Name)

		// Deduplicate identical enabled allow rule.
		dup := false
		for _, er := range existingRules {
			if er.Enabled && er.Action == "allow" &&
				er.SrcType == "group" && er.SrcID == grp.ID &&
				er.DstType == "node" && er.DstID == node.ID &&
				strings.EqualFold(er.Protocols, req.Protocols) &&
				strings.TrimSpace(er.Ports) == strings.TrimSpace(req.Ports) {
				dup = true
				break
			}
		}
		if dup {
			continue
		}
		portDesc := "全端口"
		if req.Ports != "*" && req.Ports != "" {
			portDesc = "端口 " + req.Ports
		}
		rule, rerr := s.store.CreateACLRule(store.ACLRule{
			NetworkID: req.NetworkID,
			Name:      fmt.Sprintf("%s 访问 %s (%s)", grp.Name, node.Name, portDesc),
			Priority:  100,
			Enabled:   true,
			Action:    "allow",
			SrcType:   "group",
			SrcID:     grp.ID,
			DstType:   "node",
			DstID:     node.ID,
			Protocols: req.Protocols,
			Ports:     req.Ports,
			Note:      strings.TrimSpace(req.Note),
		})
		if rerr == nil && rule != nil {
			createdRules = append(createdRules, rule)
		}
	}

	note := strings.TrimSpace(req.Note)
	if note == "" && len(targetNames) > 0 {
		note = "分享访问: " + strings.Join(targetNames, ", ")
	}
	inv, err := s.store.CreateInvite(store.Invite{
		NetworkID:    req.NetworkID,
		GroupID:      grp.ID,
		GroupName:    grp.Name,
		NamePrefix:   strings.TrimSpace(req.NamePrefix),
		Role:         req.Role,
		MaxUses:      req.MaxUses,
		NodeTTLHours: req.NodeTTLHours,
		AutoApprove:  req.AutoApprove,
		Note:         note,
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	inv.GroupName = grp.Name

	preview, _ := s.store.EffectiveAccessForGroup(grp.ID, req.NetworkID)
	s.audit(r, s.currentUser(r), "share.create", "invite", inv.ID,
		fmt.Sprintf("group=%s targets=%s relays=%v max_uses=%d", grp.Name, strings.Join(targetNames, ","), grp.AllowedRelays, inv.MaxUses))
	go s.BroadcastNetwork(req.NetworkID)

	writeJSON(w, http.StatusCreated, map[string]any{
		"invite":        inv,
		"group":         grp,
		"rules_created": len(createdRules),
		"preview":       preview,
	})
}
