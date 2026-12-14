package server

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/star5o/peergate/internal/store"
	"github.com/star5o/peergate/pkg/protocol"
)

func (s *Server) audit(r *http.Request, actor *store.User, action, targetType, targetID, detail string) {
	entry := store.AuditLog{
		Action:     action,
		TargetType: targetType,
		TargetID:   targetID,
		Detail:     detail,
	}
	if r != nil {
		entry.RemoteIP = clientIP(r)
	}
	if actor != nil {
		entry.ActorUserID = actor.ID
		entry.ActorName = actor.Username
		entry.ActorRole = actor.Role
	} else {
		entry.ActorName = "anonymous"
	}
	s.store.RecordAudit(entry)
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	actor := s.currentUser(r)
	if actor == nil {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	var req struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if actor.HasPassword {
		if _, err := s.store.AuthenticateUser(actor.Username, req.CurrentPassword); err != nil {
			writeError(w, http.StatusBadRequest, "当前密码不正确")
			return
		}
	}
	if err := s.store.SetUserPassword(actor.ID, req.NewPassword); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit(r, actor, "auth.change_password", "user", actor.ID, "self password updated")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleAdminSetUserPassword(w http.ResponseWriter, r *http.Request) {
	actor := s.currentUser(r)
	targetID := r.PathValue("id")
	target, err := s.store.GetUser(targetID)
	if err != nil {
		writeError(w, http.StatusNotFound, "user not found")
		return
	}
	if store.IsAdminRole(target.Role) && !store.IsOwnerRole(actor.Role) && actor.ID != target.ID {
		writeError(w, http.StatusForbidden, "仅 Owner 可重置管理员密码")
		return
	}
	var req struct {
		Password string `json:"password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.store.SetUserPassword(targetID, req.Password); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit(r, actor, "user.reset_password", "user", targetID, "username="+target.Username)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleApproveNode(w http.ResponseWriter, r *http.Request) {
	actor := s.currentUser(r)
	id := r.PathValue("id")
	var req struct {
		Approved bool `json:"approved"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	node, err := s.store.SetNodeApproved(id, req.Approved)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit(r, actor, "node.approve", "node", id, fmt.Sprintf("name=%s approved=%v", node.Name, req.Approved))
	go s.BroadcastNetwork(node.NetworkID)
	writeJSON(w, http.StatusOK, node)
}

func (s *Server) handleApproveNodeRoutes(w http.ResponseWriter, r *http.Request) {
	actor := s.currentUser(r)
	id := r.PathValue("id")
	var req struct {
		ApprovedRoutes []string `json:"approved_routes"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	node, err := s.store.ApproveNodeRoutes(id, req.ApprovedRoutes)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit(r, actor, "node.approve_routes", "node", id, fmt.Sprintf("name=%s routes=%s", node.Name, strings.Join(node.ApprovedRoutes, ",")))
	go s.BroadcastNetwork(node.NetworkID)
	writeJSON(w, http.StatusOK, node)
}

func (s *Server) handleListAudit(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	logs, err := s.store.ListAuditLogs(q, limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"logs": logs})
}

// Member Self-Service Portal APIs (strictly scoped to the logged-in user)

func (s *Server) handleMemberPortal(w http.ResponseWriter, r *http.Request) {
	u := s.currentUser(r)
	if u == nil {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	netID := r.URL.Query().Get("network_id")
	networks, _ := s.store.ListNetworks()
	if netID == "" && len(networks) > 0 {
		netID = networks[0].ID
	}
	myNodes, _ := s.store.ListNodesForUser(u.ID, netID)
	if myNodes == nil {
		myNodes = []store.Node{}
	}
	permittedPeers, _ := s.store.ListPermittedPeersForUser(u.ID, netID)
	if permittedPeers == nil {
		permittedPeers = []protocol.PeerInfo{}
	}
	myInvites, _ := s.store.ListInvitesForUser(u.ID)
	if myInvites == nil {
		myInvites = []store.Invite{}
	}
	myFlows, _ := s.store.ListFlowsForUser(u.ID, store.FlowFilter{NetworkID: netID, Limit: 80})
	if myFlows == nil {
		myFlows = []protocol.FlowEvent{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"user":                    u,
		"public_url":              s.publicBaseURL,
		"host_domain":             s.store.HostDomain(),
		"require_device_approval": s.store.RequireDeviceApproval(),
		"network_id":              netID,
		"networks":                networks,
		"my_nodes":                myNodes,
		"permitted_peers":         permittedPeers,
		"my_invites":              myInvites,
		"my_flows":                myFlows,
	})
}

func (s *Server) handleMemberCreateInvite(w http.ResponseWriter, r *http.Request) {
	u := s.currentUser(r)
	if u == nil {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	var req struct {
		NetworkID  string `json:"network_id"`
		NamePrefix string `json:"name_prefix"`
		Note       string `json:"note"`
	}
	_ = decodeJSON(r, &req)
	if req.NetworkID == "" {
		req.NetworkID = "net-default"
	}
	// Strictly lock the self-service invite to the member's own user ID, member role, 1 use, no privilege escalation!
	role := "member"
	if store.IsAdminRole(u.Role) {
		role = u.Role
	}
	inv, err := s.store.CreateInvite(store.Invite{
		NetworkID:   req.NetworkID,
		UserID:      u.ID,
		NamePrefix:  req.NamePrefix,
		Role:        role,
		MaxUses:     1,
		AutoApprove: false,
		Note:        strings.TrimSpace(req.Note),
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit(r, u, "member.create_invite", "invite", inv.ID, "code="+inv.Code)
	writeJSON(w, http.StatusCreated, inv)
}

func (s *Server) handleMemberUpdateNode(w http.ResponseWriter, r *http.Request) {
	u := s.currentUser(r)
	id := r.PathValue("id")
	node, err := s.store.GetNode(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "device not found")
		return
	}
	if node.UserID != u.ID && !store.IsAdminRole(u.Role) {
		writeError(w, http.StatusForbidden, "仅能管理自己名下的设备")
		return
	}
	var req struct {
		Name string `json:"name"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	updated, err := s.store.UpdateNode(id, req.Name, node.Role, node.OverlayIP, node.Disabled, node.ExpiresAt)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit(r, u, "member.rename_node", "node", id, "name="+updated.Name)
	go s.BroadcastNetwork(updated.NetworkID)
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleMemberDeleteNode(w http.ResponseWriter, r *http.Request) {
	u := s.currentUser(r)
	id := r.PathValue("id")
	node, err := s.store.GetNode(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "device not found")
		return
	}
	if node.UserID != u.ID && !store.IsAdminRole(u.Role) {
		writeError(w, http.StatusForbidden, "仅能解绑自己名下的设备")
		return
	}
	s.KickNode(id, "unbound by owner")
	if err := s.store.DeleteNode(id); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit(r, u, "member.delete_node", "node", id, "name="+node.Name)
	go s.BroadcastNetwork(node.NetworkID)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
