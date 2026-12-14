package mobile

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"time"

	"github.com/star5o/peergate/pkg/engine"
)

// SocketProtector is implemented by Kotlin's PeerGateVpnService (calling VpnService.protect(fd)).
type SocketProtector interface {
	Protect(fd int) bool
}

// Client is the gomobile-exported PeerGate controller embedded inside PeerGate.apk.
type Client struct {
	mu  sync.Mutex
	eng *engine.Engine
}

// NewClient initializes a PeerGate mobile client storing state at statePath (e.g. filesDir/state.json).
func NewClient(statePath string, protector SocketProtector) *Client {
	return &Client{
		eng: engine.New(engine.Options{
			StatePath:       statePath,
			SkipIfaceConfig: true,
			Protector:       protector,
		}),
	}
}

// Join enrolls the Android device using an invite code and returns the synced config JSON.
func (c *Client) Join(serverURL, inviteCode, deviceName string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	bundle, err := c.eng.Join(ctx, serverURL, inviteCode, deviceName, "")
	if err != nil {
		return "", err
	}
	b, err := json.Marshal(bundle)
	return string(b), err
}

// PrepareConfigJSON pulls the latest overlay IP and dynamic custom CIDR from the control plane
// (falling back to local offline cache) so Android's VpnService.Builder can call
// addAddress(overlayIP, prefixLen) and addRoute(networkAddr, prefixLen) WITHOUT setting DNS.
func (c *Client) PrepareConfigJSON() (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	bundle, err := c.eng.FetchConfig(ctx)
	if err != nil {
		bundle = c.eng.CachedBundle()
		if bundle == nil {
			return "", errors.New("not joined or control plane unreachable: " + err.Error())
		}
	}
	b, err := json.Marshal(bundle)
	return string(b), err
}

// StartWithTUNFd attaches wireguard-go + PeerGateBind + AuditingTUN to Android's VpnService TUN fd.
func (c *Client) StartWithTUNFd(tunFd int, mtu int) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if mtu <= 0 {
		mtu = engine.DefaultMTU
	}
	dev, err := openTUNFromFD(tunFd, mtu)
	if err != nil {
		return err
	}
	c.eng.SetCustomTUN(dev, true)
	return c.eng.Start(context.Background())
}

// Stop shuts down the tunnel cleanly.
func (c *Client) Stop() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.eng.Stop()
}

// SetMode switches path mode ("auto", "direct", "relay", "fallback").
func (c *Client) SetMode(mode string) error {
	return c.eng.SetMode(mode)
}

// TriggerProbe re-probes campus/LAN direct reachability (e.g. on Wi-Fi/5G switch).
func (c *Client) TriggerProbe() {
	c.eng.TriggerProbe()
}

// StatusJSON returns the full live StatusSnapshot JSON for the Jetpack Compose UI.
func (c *Client) StatusJSON() string {
	b, _ := json.Marshal(c.eng.Status())
	return string(b)
}
