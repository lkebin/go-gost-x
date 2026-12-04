package wg

import (
	"context"
	"fmt"
	"net"
	"net/netip"

	"github.com/go-gost/core/logger"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const (
	stackNIC         = 1
	stackQueueLen    = 256  // channel endpoint queue; l3 queues stay at 64
	relayMaxInFlight = 1024 // same ceiling sing-tun uses
)

// tunnelStack is the tunnel's userspace network: outbound TCP/UDP via gonet,
// inbound any-port via catch-all forwarders + relayHandler. The setup mirrors
// wireguard's netstack.CreateNetTUN (same options, same defaults); the difference
// is that we own the *stack.Stack, so forwarders can be attached.
type tunnelStack struct {
	stack   *stack.Stack
	ep      *channel.Endpoint
	bridge  *pipeBridge
	pipe    *l3Pipe
	dns     []netip.Addr
	dnsPort uint16 // 53 in production; tests point it at a local fake server
}

func newTunnelStack(pipe *l3Pipe, localIPs []netip.Prefix, dns []netip.Addr, log logger.Logger) (*tunnelStack, error) {
	opts := stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol6, icmp.NewProtocol4},
		HandleLocal:        true, // self-addressed traffic loops inside the stack
	}
	s := stack.New(opts)
	sackEnabledOpt := tcpip.TCPSACKEnabled(true) // disabled by default, netstack enables it
	if err := s.SetTransportProtocolOption(tcp.ProtocolNumber, &sackEnabledOpt); err != nil {
		s.Close()
		return nil, fmt.Errorf("wg: enable tcp sack: %v", err)
	}
	ep := channel.New(stackQueueLen, uint32(pipe.MTU()), "")
	if err := s.CreateNIC(stackNIC, ep); err != nil {
		s.Close()
		return nil, fmt.Errorf("wg: create nic: %v", err)
	}
	for _, p := range localIPs {
		proto := tcpip.NetworkProtocolNumber(ipv4.ProtocolNumber)
		if p.Addr().Is6() {
			proto = ipv6.ProtocolNumber
		}
		if err := s.AddProtocolAddress(stackNIC, tcpip.ProtocolAddress{
			Protocol:          proto,
			AddressWithPrefix: tcpip.AddrFromSlice(p.Addr().AsSlice()).WithPrefix(),
		}, stack.AddressProperties{}); err != nil {
			s.Close()
			return nil, fmt.Errorf("wg: add address %v: %v", p, err)
		}
	}
	s.AddRoute(tcpip.Route{Destination: header.IPv4EmptySubnet, NIC: stackNIC})
	s.AddRoute(tcpip.Route{Destination: header.IPv6EmptySubnet, NIC: stackNIC})

	// Loop guard: only this peer's own tunnel addresses. allowedIPs must NOT
	// be blacklisted — the default 0.0.0.0/0 would block every relay target,
	// and relay targets are always code-built loopback/LAN addresses that
	// cannot re-enter the tunnel (LAN dials bind the physical interface).
	nets := append([]netip.Prefix{}, localIPs...)
	r := &relayHandler{log: log, localNets: nets, ifce: primaryInterface}

	tcpF := tcp.NewForwarder(s, 0, relayMaxInFlight, func(req *tcp.ForwarderRequest) {
		port := req.ID().LocalPort // Complete() releases the segment: read ID first
		// Dial the local target before completing the handshake, so a refusal
		// reaches the peer as RST at connect time instead of a post-connect FIN.
		remote, err := r.dialTarget(context.Background(), "tcp", port)
		if err != nil {
			r.log.Debugf("wg: inbound relay tcp/%d: %v", port, err)
			req.Complete(true)
			return
		}
		var wq waiter.Queue
		tcpEP, tcpErr := req.CreateEndpoint(&wq)
		if tcpErr != nil {
			remote.Close()
			req.Complete(true)
			return
		}
		req.Complete(false) // finish the handshake
		go copyBoth(gonet.NewTCPConn(&wq, tcpEP), remote)
	})
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpF.HandlePacket)

	udpF := udp.NewForwarder(s, func(req *udp.ForwarderRequest) {
		port := req.ID().LocalPort
		var wq waiter.Queue
		udpEP, err := req.CreateEndpoint(&wq)
		if err != nil {
			return
		}
		go r.relayUDP(context.Background(), gonet.NewUDPConn(&wq, udpEP), port)
	})
	s.SetTransportProtocolHandler(udp.ProtocolNumber, udpF.HandlePacket)

	return &tunnelStack{
		stack:   s,
		ep:      ep,
		bridge:  newPipeBridge(pipe, ep),
		pipe:    pipe,
		dns:     dns,
		dnsPort: 53,
	}, nil
}

func networkProto(addr netip.Addr) tcpip.NetworkProtocolNumber {
	if addr.Is6() {
		return header.IPv6ProtocolNumber
	}
	return header.IPv4ProtocolNumber
}

func (s *tunnelStack) dialTCP(ctx context.Context, ap netip.AddrPort) (net.Conn, error) {
	return gonet.DialContextTCP(ctx, s.stack, tcpip.FullAddress{
		Addr: tcpip.AddrFromSlice(ap.Addr().AsSlice()),
		Port: ap.Port(),
	}, networkProto(ap.Addr()))
}

func (s *tunnelStack) dialUDP(ap netip.AddrPort) (*gonet.UDPConn, error) {
	raddr := tcpip.FullAddress{Addr: tcpip.AddrFromSlice(ap.Addr().AsSlice()), Port: ap.Port()}
	return gonet.DialUDP(s.stack, nil, &raddr, networkProto(ap.Addr()))
}

// close mirrors netstack's Close order, then releases the pipe. Idempotent:
// l3Device.Close is sync.Once-guarded and channel/stack tolerate re-close.
func (s *tunnelStack) close() error {
	s.bridge.close()
	s.stack.RemoveNIC(stackNIC)
	s.stack.Close()
	s.ep.Close()
	return s.pipe.Close()
}