package wg

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"

	"golang.zx2c4.com/wireguard/tun"
)

// Defaults for the queue between wireguard-go and the bridge. They bound how
// much packet memory the tunnel can hold, which matters on iOS where the network
// extension has a small budget.
const (
	l3QueueLen         = 64
	l3DefaultBatchSize = 64
)

var (
	// ErrL3Closed is returned once the device is closed.
	ErrL3Closed = errors.New("wg: l3 device closed")
	// ErrL3TooLarge is returned for a packet bigger than the MTU.
	ErrL3TooLarge = errors.New("wg: packet exceeds mtu")
)

// IPTunnel is the raw IP path of a WireGuard device, for callers that bridge
// whole IP packets (ICMP, or inbound connections to this peer) instead of
// dialing TCP/UDP inside the tunnel.
type IPTunnel interface {
	// WriteIP sends one IP packet into the tunnel.
	WriteIP(pkt []byte) error
	// ReadIP returns the next packet that arrived from the tunnel.
	ReadIP() ([]byte, error)
	// Addresses are the tunnel addresses configured for this peer.
	Addresses() []netip.Prefix
	// MTU of the tunnel device.
	MTU() int
	// Dropped counts inbound packets discarded because the queue was full.
	Dropped() uint64
	// Close shuts the tunnel down and unblocks pending reads.
	Close() error
}

// l3Device is a tun.Device whose packets travel over Go queues instead of a
// kernel interface. wireguard-go reads from it to encrypt, and writes into it
// after decrypting, so it is the natural seam for an IP-level bridge: the same
// two queues can be reached from outside through l3Pipe.
//
// Direction naming is from wireguard-go's point of view:
//   - Read  = outbound (our side -> the peer)
//   - Write = inbound (the peer -> our side)
type l3Device struct {
	mtu       int
	batchSize int

	outbound chan []byte
	inbound  chan []byte
	events   chan tun.Event
	closed   chan struct{}

	closeOnce sync.Once
	dropped   atomic.Uint64
}

func newL3Device(mtu int) *l3Device {
	return &l3Device{
		mtu:       mtu,
		batchSize: l3DefaultBatchSize,
		outbound:  make(chan []byte, l3QueueLen),
		inbound:   make(chan []byte, l3QueueLen),
		events:    make(chan tun.Event, 4),
		closed:    make(chan struct{}),
	}
}

func (d *l3Device) File() *os.File { return nil }

func (d *l3Device) MTU() (int, error) { return d.mtu, nil }

func (d *l3Device) Name() (string, error) { return "wg-l3", nil }

func (d *l3Device) Events() <-chan tun.Event { return d.events }

func (d *l3Device) BatchSize() int { return d.batchSize }

// Read hands outbound packets to wireguard-go, blocking until one is queued or
// the device closes.
func (d *l3Device) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	var pkt []byte
	select {
	case <-d.closed:
		return 0, ErrL3Closed
	case pkt = <-d.outbound:
	}

	// BatchSize advertises more than one, so drain whatever else is already
	// queued: one wake-up per burst instead of per packet.
	n := 0
	for {
		sizes[n] = copy(bufs[n][offset:], pkt)
		n++
		if n == len(bufs) {
			return n, nil
		}
		select {
		case pkt = <-d.outbound:
		default:
			return n, nil
		}
	}
}

// Write accepts decapsulated packets from wireguard-go. It never blocks: a full
// queue drops the packet, because stalling here would stall the whole tunnel.
func (d *l3Device) Write(bufs [][]byte, offset int) (int, error) {
	for _, buf := range bufs {
		pkt := append([]byte(nil), buf[offset:]...)
		select {
		case d.inbound <- pkt:
		default:
			d.dropped.Add(1)
		}
	}
	return len(bufs), nil
}

func (d *l3Device) Close() error {
	d.closeOnce.Do(func() {
		close(d.closed)
		close(d.events)
	})
	return nil
}

// start emits EventUp so wireguard-go considers the device usable.
func (d *l3Device) start() {
	select {
	case d.events <- tun.EventUp:
	default:
	}
}

// l3Pipe is the outside view of an l3Device: the raw IP path of the tunnel.
type l3Pipe struct {
	dev   *l3Device
	addrs []netip.Prefix
}

var _ IPTunnel = (*l3Pipe)(nil)

func (p *l3Pipe) WriteIP(pkt []byte) error {
	select {
	case <-p.dev.closed:
		return ErrL3Closed
	default:
	}
	if len(pkt) > p.dev.mtu {
		return fmt.Errorf("%w: %d > %d", ErrL3TooLarge, len(pkt), p.dev.mtu)
	}
	select {
	case p.dev.outbound <- append([]byte(nil), pkt...):
		return nil
	case <-p.dev.closed:
		return ErrL3Closed
	}
}

func (p *l3Pipe) ReadIP() ([]byte, error) {
	select {
	case <-p.dev.closed:
		return nil, ErrL3Closed
	case pkt := <-p.dev.inbound:
		return pkt, nil
	}
}

func (p *l3Pipe) Addresses() []netip.Prefix {
	return append([]netip.Prefix(nil), p.addrs...)
}

func (p *l3Pipe) MTU() int { return p.dev.mtu }

func (p *l3Pipe) Dropped() uint64 { return p.dev.dropped.Load() }

func (p *l3Pipe) Close() error { return p.dev.Close() }
// ipTunnels exposes l3 pipes to callers that live outside the dialer, such as an
// application bridging its own TUN into this tunnel. Keyed by the configured
// endpoint, which is what the caller has in its configuration.
var ipTunnels sync.Map // string -> IPTunnel

func registerIPTunnel(key string, t IPTunnel) {
	if key == "" || t == nil {
		return
	}
	ipTunnels.Store(key, t)
}

// LookupIPTunnel returns the raw IP path of the tunnel configured for endpoint,
// or false when no l3 tunnel with that endpoint is up.
func LookupIPTunnel(endpoint string) (IPTunnel, bool) {
	v, ok := ipTunnels.Load(endpoint)
	if !ok {
		return nil, false
	}
	t, ok := v.(IPTunnel)
	return t, ok
}

// unregisterIPTunnel is called when a device is torn down.
func unregisterIPTunnel(key string, t IPTunnel) {
	if cur, ok := ipTunnels.Load(key); ok && cur == t {
		ipTunnels.Delete(key)
	}
}
