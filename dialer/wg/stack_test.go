package wg

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/header"
	xlogger "github.com/go-gost/x/logger"
)

func newTestStack(t *testing.T) (*l3Device, *tunnelStack) {
	t.Helper()
	dev := newL3Device(1420)
	pipe := &l3Pipe{dev: dev, addrs: []netip.Prefix{netip.MustParsePrefix("10.7.0.1/32")}}
	s, err := newTunnelStack(pipe,
		[]netip.Prefix{netip.MustParsePrefix("10.7.0.1/32")},
		[]netip.Prefix{netip.MustParsePrefix("10.7.0.0/24")},
		nil, xlogger.Nop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.close() })
	return dev, s
}

// 出站拨号必须从队列里发出一个源地址正确的 TCP SYN。
func TestStackDialEmitsSYN(t *testing.T) {
	dev, s := newTestStack(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	go s.dialTCP(ctx, netip.MustParseAddrPort("10.7.0.2:80")) // 无对端，阻塞在握手，预期
	bufs, sizes := [][]byte{make([]byte, 1500)}, []int{0}
	done := make(chan struct{})
	go func() {
		n, err := dev.Read(bufs, sizes, 0)
		if err != nil || n == 0 {
			t.Errorf("Read = %d, %v", n, err)
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("no packet left the stack")
	}
	pkt := bufs[0][:sizes[0]]
	if header.IPVersion(pkt) != header.IPv4Version {
		t.Fatalf("not ipv4: %x", pkt[:1])
	}
	v4 := header.IPv4(pkt)
	if v4.SourceAddress().String() != "10.7.0.1" || v4.DestinationAddress().String() != "10.7.0.2" {
		t.Fatalf("addresses = %s -> %s", v4.SourceAddress(), v4.DestinationAddress())
	}
	if v4.Protocol() != 6 { // TCP
		t.Fatalf("protocol = %d", v4.Protocol())
	}
	th := header.TCP(pkt[header.IPv4MinimumSize:])
	if th.Flags()&header.TCPFlagSyn == 0 {
		t.Fatal("expected SYN")
	}
}

func TestStackCloseUnblocksPipe(t *testing.T) {
	dev := newL3Device(1420)
	pipe := &l3Pipe{dev: dev}
	s, err := newTunnelStack(pipe, nil, nil, nil, xlogger.Nop())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.close(); err != nil {
		t.Fatal(err)
	}
	if _, err := pipe.ReadIP(); err == nil {
		t.Fatal("ReadIP should fail after close")
	}
	if err := s.close(); err != nil { // 重复 close 安全
		t.Fatal(err)
	}
}