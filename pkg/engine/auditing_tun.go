package engine

import (
	"os"

	"github.com/star5o/peergate/pkg/acl"
	"github.com/star5o/peergate/pkg/transport"
	"golang.zx2c4.com/wireguard/tun"
)

// AuditingTUN wraps a tun.Device with PeerGate's in-process stateful ACL filter and flow auditor.
// Zero host firewall (iptables/nftables/fw4) mutations are required on any OS.
type AuditingTUN struct {
	inner tun.Device
	acl   *acl.Engine
	bind  *transport.Bind
}

// NewAuditingTUN creates a filtering/auditing TUN wrapper around inner.
func NewAuditingTUN(inner tun.Device, aclEngine *acl.Engine, bind *transport.Bind) *AuditingTUN {
	return &AuditingTUN{
		inner: inner,
		acl:   aclEngine,
		bind:  bind,
	}
}

func (t *AuditingTUN) File() *os.File          { return t.inner.File() }
func (t *AuditingTUN) MTU() (int, error)       { return t.inner.MTU() }
func (t *AuditingTUN) Name() (string, error)   { return t.inner.Name() }
func (t *AuditingTUN) Events() <-chan tun.Event { return t.inner.Events() }
func (t *AuditingTUN) Close() error            { return t.inner.Close() }
func (t *AuditingTUN) BatchSize() int          { return t.inner.BatchSize() }

// Read captures outbound packets leaving the local OS toward WireGuard for stateful tracking.
func (t *AuditingTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	n, err := t.inner.Read(bufs, sizes, offset)
	if n > 0 && t.acl != nil {
		for i := 0; i < n; i++ {
			sz := sizes[i]
			if sz <= 0 || offset+sz > len(bufs[i]) {
				continue
			}
			pkt := bufs[i][offset : offset+sz]
			meta, ok := acl.ParseIPv4(pkt)
			if !ok {
				continue
			}
			var pathType string
			if t.bind != nil {
				pathType = t.bind.PathForAddr(meta.DstIP)
			}
			t.acl.TrackOutboundMeta(meta, pathType)
		}
	}
	return n, err
}

// Write filters inbound packets arriving from WireGuard before injecting them into the local OS TUN.
func (t *AuditingTUN) Write(bufs [][]byte, offset int) (int, error) {
	if t.acl == nil {
		return t.inner.Write(bufs, offset)
	}

	var allowedBufs [][]byte
	for i, b := range bufs {
		allowed := false
		if offset < len(b) {
			if meta, ok := acl.ParseIPv4(b[offset:]); ok {
				var pathType string
				if t.bind != nil {
					pathType = t.bind.PathForAddr(meta.SrcIP)
				}
				allowed, _ = t.acl.CheckInboundMeta(meta, pathType)
			}
		}
		if allowed {
			if allowedBufs != nil {
				allowedBufs = append(allowedBufs, b)
			}
		} else if allowedBufs == nil {
			// Lazily allocate only when at least one packet in the batch is dropped.
			allowedBufs = make([][]byte, i, len(bufs)-1)
			copy(allowedBufs, bufs[:i])
		}
	}
	if allowedBufs == nil {
		// Fast path: every packet in bufs was allowed — pass bufs straight through with zero allocation.
		_, err := t.inner.Write(bufs, offset)
		if err != nil {
			return 0, err
		}
		return len(bufs), nil
	}
	if len(allowedBufs) == 0 {
		// All packets dropped by ACL; report success to wireguard-go so peer loop stays healthy.
		return len(bufs), nil
	}
	_, err := t.inner.Write(allowedBufs, offset)
	if err != nil {
		return 0, err
	}
	return len(bufs), nil
}
