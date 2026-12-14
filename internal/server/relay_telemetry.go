package server

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/star5o/peergate/internal/relay"
	"github.com/star5o/peergate/pkg/protocol"
	"github.com/star5o/peergate/pkg/updater"
)

type relayRuntime struct {
	Version      string
	Online       bool
	ActivePeers  int
	RelayedBytes uint64
	AvgRTTMs     float64
	Source       string // builtin | probe | client
	LastSeen     time.Time
	ProbedAt     time.Time
}

// RelayView extends protocol.RelayInfo with live version & health telemetry for the Web Console.
type RelayView struct {
	protocol.RelayInfo
	Version      string  `json:"version,omitempty"`
	Online       bool    `json:"online"`
	ActivePeers  int     `json:"active_peers,omitempty"`
	RelayedBytes uint64  `json:"relayed_bytes,omitempty"`
	AvgRTTMs     float64 `json:"avg_rtt_ms,omitempty"`
	Source       string  `json:"source,omitempty"`
}

func (s *Server) recordClientRelayTelemetry(hb protocol.NodeHeartbeat) {
	if len(hb.RelayVersions) == 0 && len(hb.RelayRTTMs) == 0 {
		return
	}
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.relayClientObs == nil {
		s.relayClientObs = make(map[string]relayRuntime)
	}
	for id, ver := range hb.RelayVersions {
		cur := s.relayClientObs[id]
		if strings.TrimSpace(ver) != "" {
			cur.Version = strings.TrimSpace(ver)
		}
		cur.Online = true
		cur.Source = "client"
		cur.LastSeen = now
		s.relayClientObs[id] = cur
	}
	for id, rtt := range hb.RelayRTTMs {
		cur := s.relayClientObs[id]
		cur.Online = true
		if rtt > 0 {
			cur.AvgRTTMs = rtt
		}
		cur.Source = "client"
		cur.LastSeen = now
		s.relayClientObs[id] = cur
	}
}

func (s *Server) enrichRelays(ctx context.Context, relays []protocol.RelayInfo) []RelayView {
	out := make([]RelayView, len(relays))
	now := time.Now()

	var wg sync.WaitGroup
	for i, r := range relays {
		out[i] = RelayView{RelayInfo: r}

		// Built-in control-plane WSS relay
		if r.ID == "relay-builtin-wss" || (s.publicBaseURL != "" && strings.HasPrefix(strings.Replace(r.WSSURL, "wss://", "https://", 1), s.publicBaseURL)) {
			st := s.relayHub.Stats()
			out[i].Version = protocol.Version
			out[i].Online = r.Enabled
			out[i].ActivePeers = st.ActivePeers
			out[i].RelayedBytes = st.RelayedBytes
			out[i].Source = "builtin"
			continue
		}

		// Merge fresh client-observed telemetry (crucial for private LAN relays unreachable from Control Plane)
		s.mu.RLock()
		cObs, hasClient := s.relayClientObs[r.ID]
		pObs, hasProbe := s.relayProbeObs[r.ID]
		s.mu.RUnlock()

		if hasClient && now.Sub(cObs.LastSeen) < 90*time.Second {
			out[i].Online = true
			out[i].Version = cObs.Version
			out[i].AvgRTTMs = cObs.AvgRTTMs
			out[i].Source = "client"
		}

		if hasProbe && now.Sub(pObs.ProbedAt) < 15*time.Second {
			if pObs.Online {
				out[i].Online = true
				if pObs.Version != "" {
					out[i].Version = pObs.Version
				}
				out[i].ActivePeers = pObs.ActivePeers
				out[i].RelayedBytes = pObs.RelayedBytes
				out[i].Source = "probe"
			}
			continue
		}

		// Probe external relay /health concurrently (skip private/LAN-only when client already reported? No, fast 1.2s timeout handles both cleanly).
		if r.Enabled && r.WSSURL != "" && r.Region != "lan" {
			wg.Add(1)
			go func(idx int, info protocol.RelayInfo) {
				defer wg.Done()
				res := probeRelayHealth(ctx, info)
				s.mu.Lock()
				if s.relayProbeObs == nil {
					s.relayProbeObs = make(map[string]relayRuntime)
				}
				s.relayProbeObs[info.ID] = res
				s.mu.Unlock()
				if res.Online {
					out[idx].Online = true
					if res.Version != "" {
						out[idx].Version = res.Version
					}
					out[idx].ActivePeers = res.ActivePeers
					out[idx].RelayedBytes = res.RelayedBytes
					out[idx].Source = "probe"
				}
			}(i, r)
		}
	}
	wg.Wait()
	return out
}

func probeRelayHealth(parentCtx context.Context, r protocol.RelayInfo) relayRuntime {
	now := time.Now()
	rt := relayRuntime{ProbedAt: now}
	healthURL := relayHealthURL(r.WSSURL)
	if healthURL == "" {
		return rt
	}
	ctx, cancel := context.WithTimeout(parentCtx, 1500*time.Millisecond)
	defer cancel()

	tr := &http.Transport{}
	if r.CertSHA256 != "" {
		tr.TLSClientConfig = &tls.Config{
			InsecureSkipVerify:    true,
			VerifyPeerCertificate: relay.VerifyPinnedCert(r.CertSHA256),
		}
	}
	client := &http.Client{Transport: tr, Timeout: 1500 * time.Millisecond}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, healthURL, nil)
	if err != nil {
		return rt
	}
	resp, err := client.Do(req)
	if err != nil {
		return rt
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return rt
	}
	var st relay.Stats
	if json.NewDecoder(resp.Body).Decode(&st) == nil {
		rt.Online = true
		rt.Version = strings.TrimSpace(st.Version)
		rt.ActivePeers = st.ActivePeers
		rt.RelayedBytes = st.RelayedBytes
		rt.Source = "probe"
		rt.LastSeen = now
	}
	return rt
}

func relayHealthURL(wssURL string) string {
	u, err := url.Parse(strings.TrimSpace(wssURL))
	if err != nil || u.Host == "" {
		return ""
	}
	switch u.Scheme {
	case "wss":
		u.Scheme = "https"
	case "ws":
		u.Scheme = "http"
	case "https", "http":
	default:
		return ""
	}
	u.Path = "/health"
	u.RawQuery = ""
	return u.String()
}

func (s *Server) handleCheckUpdate(w http.ResponseWriter, r *http.Request) {
	force := r.URL.Query().Get("force") == "1" || r.URL.Query().Get("force") == "true"
	info, err := updater.Check(r.Context(), protocol.Version, "server", force)
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, info)
}
