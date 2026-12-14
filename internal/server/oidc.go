package server

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/star5o/peergate/internal/store"
)

type oidcPendingState struct {
	Verifier  string
	ExpiresAt time.Time
}

type oidcStateStore struct {
	mu    sync.Mutex
	items map[string]oidcPendingState
}

func newOIDCStateStore() *oidcStateStore {
	return &oidcStateStore{items: make(map[string]oidcPendingState)}
}

func (st *oidcStateStore) Create() (state, verifier, challenge string) {
	b1 := make([]byte, 24)
	b2 := make([]byte, 32)
	_, _ = rand.Read(b1)
	_, _ = rand.Read(b2)
	state = base64.RawURLEncoding.EncodeToString(b1)
	verifier = base64.RawURLEncoding.EncodeToString(b2)
	sum := sha256.Sum256([]byte(verifier))
	challenge = base64.RawURLEncoding.EncodeToString(sum[:])

	st.mu.Lock()
	now := time.Now()
	for k, v := range st.items {
		if now.After(v.ExpiresAt) {
			delete(st.items, k)
		}
	}
	st.items[state] = oidcPendingState{Verifier: verifier, ExpiresAt: now.Add(10 * time.Minute)}
	st.mu.Unlock()
	return state, verifier, challenge
}

func (st *oidcStateStore) Consume(state string) (string, bool) {
	st.mu.Lock()
	defer st.mu.Unlock()
	it, ok := st.items[state]
	if !ok {
		return "", false
	}
	delete(st.items, state)
	if time.Now().After(it.ExpiresAt) {
		return "", false
	}
	return it.Verifier, true
}

type oidcEndpoints struct {
	AuthURL     string `json:"authorization_endpoint"`
	TokenURL    string `json:"token_endpoint"`
	UserInfoURL string `json:"userinfo_endpoint"`
}

func resolveOIDCEndpoints(cfg store.OIDCConfig) (oidcEndpoints, error) {
	if cfg.Provider == "github" {
		return oidcEndpoints{
			AuthURL:     "https://github.com/login/oauth/authorize",
			TokenURL:    "https://github.com/login/oauth/access_token",
			UserInfoURL: "https://api.github.com/user",
		}, nil
	}
	issuer := strings.TrimRight(strings.TrimSpace(cfg.IssuerURL), "/")
	if issuer == "" {
		return oidcEndpoints{}, errors.New("OIDC issuer URL is not configured")
	}
	client := &http.Client{Timeout: 8 * time.Second}
	resp, err := client.Get(issuer + "/.well-known/openid-configuration")
	if err != nil {
		return oidcEndpoints{}, fmt.Errorf("discover OIDC metadata: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return oidcEndpoints{}, fmt.Errorf("OIDC discovery HTTP %d", resp.StatusCode)
	}
	var ep oidcEndpoints
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&ep); err != nil {
		return oidcEndpoints{}, err
	}
	if ep.AuthURL == "" || ep.TokenURL == "" || ep.UserInfoURL == "" {
		return oidcEndpoints{}, errors.New("incomplete OIDC discovery document")
	}
	return ep, nil
}

func (s *Server) callbackURL(r *http.Request) string {
	base := strings.TrimRight(s.publicBaseURL, "/")
	if base == "" || strings.Contains(base, "example.com") {
		scheme := "http"
		if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
			scheme = "https"
		}
		base = scheme + "://" + r.Host
	}
	return base + "/api/v1/auth/oidc/callback"
}

func (s *Server) handleAuthProviders(w http.ResponseWriter, r *http.Request) {
	cfg := s.store.GetOIDCConfig(false)
	writeJSON(w, http.StatusOK, map[string]any{
		"password":          true,
		"oidc_enabled":      cfg.Enabled && cfg.ClientID != "" && cfg.HasClientSecret,
		"oidc_provider":     cfg.Provider,
		"oidc_display_name": cfg.DisplayName,
	})
}

func (s *Server) handleOIDCStart(w http.ResponseWriter, r *http.Request) {
	cfg := s.store.GetOIDCConfig(true)
	if !cfg.Enabled || cfg.ClientID == "" || cfg.ClientSecret == "" {
		writeError(w, http.StatusBadRequest, "OIDC/GitHub login is not enabled")
		return
	}
	ep, err := resolveOIDCEndpoints(cfg)
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	state, _, challenge := s.oidcStates.Create()
	q := url.Values{}
	q.Set("client_id", cfg.ClientID)
	q.Set("redirect_uri", s.callbackURL(r))
	q.Set("response_type", "code")
	q.Set("state", state)
	if cfg.Provider == "github" {
		q.Set("scope", "read:user user:email")
	} else {
		q.Set("scope", "openid profile email")
		q.Set("code_challenge", challenge)
		q.Set("code_challenge_method", "S256")
	}
	http.Redirect(w, r, ep.AuthURL+"?"+q.Encode(), http.StatusFound)
}

func (s *Server) handleOIDCCallback(w http.ResponseWriter, r *http.Request) {
	cfg := s.store.GetOIDCConfig(true)
	if !cfg.Enabled || cfg.ClientID == "" || cfg.ClientSecret == "" {
		http.Redirect(w, r, "/?auth_error="+url.QueryEscape("SSO 未启用"), http.StatusFound)
		return
	}
	state := r.URL.Query().Get("state")
	code := r.URL.Query().Get("code")
	verifier, ok := s.oidcStates.Consume(state)
	if !ok || code == "" {
		http.Redirect(w, r, "/?auth_error="+url.QueryEscape("登录状态已失效，请重试"), http.StatusFound)
		return
	}
	ep, err := resolveOIDCEndpoints(cfg)
	if err != nil {
		http.Redirect(w, r, "/?auth_error="+url.QueryEscape(err.Error()), http.StatusFound)
		return
	}

	form := url.Values{}
	form.Set("client_id", cfg.ClientID)
	form.Set("client_secret", cfg.ClientSecret)
	form.Set("code", code)
	form.Set("redirect_uri", s.callbackURL(r))
	if cfg.Provider != "github" {
		form.Set("grant_type", "authorization_code")
		form.Set("code_verifier", verifier)
	}
	tokReq, _ := http.NewRequestWithContext(r.Context(), http.MethodPost, ep.TokenURL, strings.NewReader(form.Encode()))
	tokReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tokReq.Header.Set("Accept", "application/json")
	hc := &http.Client{Timeout: 10 * time.Second}
	tokResp, err := hc.Do(tokReq)
	if err != nil {
		http.Redirect(w, r, "/?auth_error="+url.QueryEscape("换取 OAuth Token 失败"), http.StatusFound)
		return
	}
	defer tokResp.Body.Close()
	var tokBody struct {
		AccessToken string `json:"access_token"`
		Error       string `json:"error"`
	}
	_ = json.NewDecoder(io.LimitReader(tokResp.Body, 1<<20)).Decode(&tokBody)
	if tokBody.AccessToken == "" {
		http.Redirect(w, r, "/?auth_error="+url.QueryEscape("OAuth 认证未返回 access_token"), http.StatusFound)
		return
	}

	// Fetch user profile
	uiReq, _ := http.NewRequestWithContext(r.Context(), http.MethodGet, ep.UserInfoURL, nil)
	uiReq.Header.Set("Authorization", "Bearer "+tokBody.AccessToken)
	uiReq.Header.Set("Accept", "application/json")
	uiReq.Header.Set("User-Agent", "PeerGate/"+Version)
	uiResp, err := hc.Do(uiReq)
	if err != nil {
		http.Redirect(w, r, "/?auth_error="+url.QueryEscape("拉取用户信息失败"), http.StatusFound)
		return
	}
	defer uiResp.Body.Close()
	var raw map[string]any
	_ = json.NewDecoder(io.LimitReader(uiResp.Body, 1<<20)).Decode(&raw)

	var sub, username, displayName, email string
	if cfg.Provider == "github" {
		if idf, ok := raw["id"].(float64); ok && idf > 0 {
			sub = fmt.Sprintf("%.0f", idf)
		}
		username, _ = raw["login"].(string)
		displayName, _ = raw["name"].(string)
		email, _ = raw["email"].(string)
		if email == "" {
			email = fetchGitHubPrimaryEmail(r.Context(), hc, tokBody.AccessToken)
		}
	} else {
		sub, _ = raw["sub"].(string)
		username, _ = raw["preferred_username"].(string)
		if username == "" {
			username, _ = raw["nickname"].(string)
		}
		displayName, _ = raw["name"].(string)
		email, _ = raw["email"].(string)
		if username == "" && email != "" {
			username = strings.Split(email, "@")[0]
		}
	}

	if cfg.AllowedDomains != "" && !emailDomainAllowed(email, cfg.AllowedDomains) {
		s.audit(r, nil, "auth.oidc_denied", "user", username, "email domain not in allowed list: "+email)
		http.Redirect(w, r, "/?auth_error="+url.QueryEscape("该邮箱域名不在允许范围内"), http.StatusFound)
		return
	}

	u, err := s.store.UpsertOIDCUser(cfg.Provider, sub, username, displayName, email, cfg.AutoCreateMember, cfg.DefaultGroupID)
	if err != nil {
		s.audit(r, nil, "auth.oidc_failed", "user", username, err.Error())
		http.Redirect(w, r, "/?auth_error="+url.QueryEscape(err.Error()), http.StatusFound)
		return
	}

	tok := s.signSessionToken(u.ID, u.Role)
	http.SetCookie(w, &http.Cookie{
		Name:     "pg_session",
		Value:    tok,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   7 * 24 * 3600,
	})
	s.audit(r, u, "auth.oidc_login", "user", u.ID, "provider="+cfg.Provider)
	http.Redirect(w, r, "/", http.StatusFound)
}

func fetchGitHubPrimaryEmail(ctx interface{ Done() <-chan struct{} }, hc *http.Client, token string) string {
	req, err := http.NewRequest(http.MethodGet, "https://api.github.com/user/emails", nil)
	if err != nil {
		return ""
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "PeerGate/"+Version)
	resp, err := hc.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	var emails []struct {
		Email    string `json:"email"`
		Primary  bool   `json:"primary"`
		Verified bool   `json:"verified"`
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&emails) != nil {
		return ""
	}
	for _, e := range emails {
		if e.Primary && e.Verified {
			return e.Email
		}
	}
	for _, e := range emails {
		if e.Verified {
			return e.Email
		}
	}
	return ""
}

func emailDomainAllowed(email, allowedCSV string) bool {
	parts := strings.Split(strings.ToLower(strings.TrimSpace(email)), "@")
	if len(parts) != 2 || parts[1] == "" {
		return false
	}
	dom := parts[1]
	for _, d := range strings.Split(allowedCSV, ",") {
		if strings.EqualFold(strings.TrimSpace(d), dom) {
			return true
		}
	}
	return false
}
