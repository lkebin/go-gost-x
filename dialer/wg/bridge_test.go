package wg

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// fakeDispatcher 只关心 DeliverNetworkPacket；嵌入接口补齐其余方法。
type fakeDispatcher struct {
	stack.NetworkDispatcher
	fn func(tcpip.NetworkProtocolNumber, *stack.PacketBuffer)
}

func (f fakeDispatcher) DeliverNetworkPacket(p tcpip.NetworkProtocolNumber, pkt *stack.PacketBuffer) {
	f.fn(p, pkt)
}

// testIPv4Packet 构造一个带合法校验和的最小 IPv4 包。
func testIPv4Packet(src, dst netip.Addr, payload []byte) []byte {
	pkt := make([]byte, 20+len(payload))
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	pkt[8] = 64
	pkt[9] = 6
	copy(pkt[12:16], src.AsSlice())
	copy(pkt[16:20], dst.AsSlice())
	copy(pkt[20:], payload)
	var sum uint32
	for i := 0; i < 20; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(pkt[i : i+2]))
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	binary.BigEndian.PutUint16(pkt[10:12], ^uint16(sum))
	return pkt
}

func TestBridgeInboundReachesStack(t *testing.T) {
	dev := newL3Device(1420)
	pipe := &l3Pipe{dev: dev}
	ep := channel.New(256, 1420, "")
	got := make(chan []byte, 1)
	ep.Attach(fakeDispatcher{fn: func(_ tcpip.NetworkProtocolNumber, pb *stack.PacketBuffer) {
		got <- pb.ToView().AsSlice()
	}})
	b := newPipeBridge(pipe, ep)
	defer b.close()
	want := testIPv4Packet(netip.MustParseAddr("10.7.0.2"), netip.MustParseAddr("10.7.0.1"), []byte("syn"))
	if _, err := dev.Write([][]byte{want}, 0); err != nil { // wireguard-go 解密后写入
		t.Fatal(err)
	}
	select {
	case pkt := <-got:
		if !bytes.Equal(pkt, want) {
			t.Fatalf("packet mismatch: %x != %x", pkt, want)
		}
	case <-time.After(time.Second):
		t.Fatal("inbound packet never reached the dispatcher")
	}
}

func TestBridgeOutboundReachesPipe(t *testing.T) {
	dev := newL3Device(1420)
	pipe := &l3Pipe{dev: dev}
	ep := channel.New(256, 1420, "")
	b := newPipeBridge(pipe, ep)
	defer b.close()
	want := testIPv4Packet(netip.MustParseAddr("10.7.0.1"), netip.MustParseAddr("10.7.0.2"), []byte("syn"))
	pb := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(want)})
	var list stack.PacketBufferList
	list.PushBack(pb)
	if n, err := ep.WritePackets(list); n != 1 || err != nil {
		t.Fatalf("WritePackets = %d, %v", n, err)
	}
	bufs, sizes := [][]byte{make([]byte, 1500)}, []int{0}
	done := make(chan struct{})
	go func() {
		n, err := dev.Read(bufs, sizes, 0) // wireguard-go 加密前读取
		if err != nil || n != 1 {
			t.Errorf("Read = %d, %v", n, err)
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("outbound packet never reached the pipe")
	}
	if !bytes.Equal(bufs[0][:sizes[0]], want) {
		t.Fatal("outbound packet mismatch")
	}
}