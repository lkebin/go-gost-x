package wg

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"syscall"
	"time"

	"github.com/go-gost/core/logger"
	netdialer "github.com/go-gost/x/internal/net/dialer"
)

const (
	relayDialTimeout = 5 * time.Second
	relayUDPIdle     = 60 * time.Second
	relayBufSize     = 65536 // max UDP datagram: smaller buffers silently truncate
)

// relayHandler relays inbound tunnel connections (any port, via the stack's
// catch-all forwarders) to a local service: loopback first, then the primary
// interface address for services bound only to the LAN.
type relayHandler struct {
	log       logger.Logger
	localNets []netip.Prefix // this peer's localIPs: relaying into these would self-connect
	ifce      func() string  // primary interface name; injectable for tests
}

// relayTCP owns conn: it is always closed before return.
func (h *relayHandler) relayTCP(ctx context.Context, conn net.Conn, port uint16) {
	defer conn.Close()
	remote, err := h.dialTarget(ctx, "tcp", port)
	if err != nil {
		h.log.Debugf("wg: inbound relay tcp/%d: %v", port, err)
		return
	}
	copyBoth(conn, remote)
}

// relayUDP owns conn. Both sides are connected datagram sockets (net.Conn);
// pump with an idle deadline refreshed on every packet in either direction.
func (h *relayHandler) relayUDP(ctx context.Context, conn net.Conn, port uint16) {
	defer conn.Close()
	remote, err := h.dialTarget(ctx, "udp", port)
	if err != nil {
		h.log.Debugf("wg: inbound relay udp/%d: %v", port, err)
		return
	}
	defer remote.Close()

	done := make(chan struct{}, 2)
	pump := func(dst io.Writer, src io.Reader, resetDeadline func()) {
		b := make([]byte, relayBufSize)
		for {
			n, err := src.Read(b)
			if err != nil {
				done <- struct{}{}
				return
			}
			resetDeadline()
			if _, err := dst.Write(b[:n]); err != nil {
				done <- struct{}{}
				return
			}
		}
	}
	refresh := func() {
		conn.SetDeadline(time.Now().Add(relayUDPIdle))
		remote.SetDeadline(time.Now().Add(relayUDPIdle))
	}
	refresh()
	go pump(remote, conn, refresh)
	go pump(conn, remote, refresh)
	<-done // 任一方向结束即回收会话
}

// copyBoth copies in both directions and closes both conns when either side
// finishes, unblocking the other copy.
func copyBoth(a, b net.Conn) {
	done := make(chan struct{}, 2)
	go func() { io.Copy(a, b); done <- struct{}{} }()
	go func() { io.Copy(b, a); done <- struct{}{} }()
	<-done
	a.Close()
	b.Close()
	<-done
}

// dialTarget resolves the local relay target for an inbound port. Loopback
// needs no interface binding; the LAN fallback binds to the physical
// interface so the relay can never re-enter our own TUN. UDP has no
// connect-time refusal signal, so the fallback is TCP-only.
func (h *relayHandler) dialTarget(ctx context.Context, network string, port uint16) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, relayDialTimeout)
	defer cancel()

	loopback := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port)
	if h.blocked(loopback.Addr()) {
		return nil, errors.New("wg: relay target inside tunnel networks")
	}
	d := &net.Dialer{Control: controlSocket}
	c, err := d.DialContext(ctx, network, loopback.String())
	if err == nil {
		return c, nil
	}
	if network != "tcp" || !errors.Is(err, syscall.ECONNREFUSED) {
		return nil, err
	}
	ifce := h.ifce()
	if ifce == "" {
		return nil, err
	}
	ip := interfaceIPv4(ifce)
	if !ip.IsValid() || h.blocked(ip) {
		return nil, err
	}
	nd := &netdialer.Dialer{Interface: ifce, Log: h.log}
	return nd.Dial(ctx, network, netip.AddrPortFrom(ip, port).String())
}

func (h *relayHandler) blocked(ip netip.Addr) bool {
	for _, p := range h.localNets {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// controlSocket applies gost's global socket hook (Android VpnService.protect)
// to relay sockets, mirroring the wireguard transport bind.
func controlSocket(network, address string, c syscall.RawConn) error {
	if fn := netdialer.GlobalSocketControl; fn != nil {
		return c.Control(fn)
	}
	return nil
}

// primaryInterface returns the first up, non-loopback interface with a global
// unicast IPv4 — the usual default-route interface (en0/Wi-Fi).
func primaryInterface() string {
	ifces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	for _, i := range ifces {
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagLoopback != 0 {
			continue
		}
		if interfaceIPv4(i.Name).IsValid() {
			return i.Name
		}
	}
	return ""
}

func interfaceIPv4(name string) netip.Addr {
	i, err := net.InterfaceByName(name)
	if err != nil {
		return netip.Addr{}
	}
	addrs, err := i.Addrs()
	if err != nil {
		return netip.Addr{}
	}
	for _, a := range addrs {
		if ipn, ok := a.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(ipn.IP); ok && ip.Is4() && ip.IsGlobalUnicast() {
				return ip
			}
		}
	}
	return netip.Addr{}
}