package wg

import (
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// pipeBridge moves packets between the tunnel's raw IP queues and gvisor's
// channel endpoint — the same seam wireguard's netstack uses (InjectInbound /
// WriteNotify), with the l3Device queues in place of netstack's internal ones.
type pipeBridge struct {
	pipe   *l3Pipe
	ep     *channel.Endpoint
	notify *channel.NotificationHandle
}

func newPipeBridge(pipe *l3Pipe, ep *channel.Endpoint) *pipeBridge {
	b := &pipeBridge{pipe: pipe, ep: ep}
	b.notify = ep.AddNotify(b)
	go b.inboundLoop()
	return b
}

// WriteNotify is called by the channel endpoint whenever the stack wrote
// packets: drain them into the tunnel (wireguard-go encrypts from the queue).
func (b *pipeBridge) WriteNotify() {
	for {
		pkt := b.ep.Read()
		if pkt == nil {
			return
		}
		view := pkt.ToView()
		_ = b.pipe.WriteIP(view.AsSlice()) // WriteIP copies; full queue blocks like netstack
		pkt.DecRef()
	}
}

// inboundLoop delivers decapsulated packets from the tunnel into the stack.
func (b *pipeBridge) inboundLoop() {
	for {
		pkt, err := b.pipe.ReadIP()
		if err != nil {
			return // pipe closed: device is going down
		}
		var proto tcpip.NetworkProtocolNumber
		switch header.IPVersion(pkt) {
		case header.IPv4Version:
			proto = header.IPv4ProtocolNumber
		case header.IPv6Version:
			proto = header.IPv6ProtocolNumber
		default:
			continue
		}
		pb := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(pkt)})
		b.ep.InjectInbound(proto, pb)
		pb.DecRef()
	}
}

func (b *pipeBridge) close() {
	b.ep.RemoveNotify(b.notify)
}