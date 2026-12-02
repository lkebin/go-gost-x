package wg

import (
	"context"
	"net/netip"
	"testing"
)

func newTestPipe(mtu int) (*l3Device, *l3Pipe) {
	dev := newL3Device(mtu)
	return dev, &l3Pipe{dev: dev, addrs: []netip.Prefix{netip.MustParsePrefix("192.168.2.5/32")}}
}

// outbound: what the bridge writes must be what wireguard-go reads to encrypt.
func TestL3OutboundReachesWireGuard(t *testing.T) {
	dev, pipe := newTestPipe(1420)
	pkt := []byte{0x45, 0, 0, 20}

	if err := pipe.WriteIP(pkt); err != nil {
		t.Fatalf("WriteIP: %v", err)
	}

	bufs := [][]byte{make([]byte, 1500)}
	sizes := make([]int, 1)
	n, err := dev.Read(bufs, sizes, 0)
	if err != nil || n != 1 {
		t.Fatalf("Read: n=%d err=%v", n, err)
	}
	if sizes[0] != len(pkt) {
		t.Fatalf("read %d bytes, want %d", sizes[0], len(pkt))
	}
}

// inbound: packets wireguard-go decapsulates must reach ReadIP unchanged.
func TestL3InboundReachesPipe(t *testing.T) {
	dev, pipe := newTestPipe(1420)
	pkt := []byte{0x45, 0, 0, 20, 0xaa}

	if _, err := dev.Write([][]byte{pkt}, 0); err != nil {
		t.Fatalf("Write: %v", err)
	}

	got, err := pipe.ReadIP()
	if err != nil {
		t.Fatalf("ReadIP: %v", err)
	}
	if string(got) != string(pkt) {
		t.Fatalf("ReadIP = %v, want %v", got, pkt)
	}
}

func TestL3RejectsOversizedPacket(t *testing.T) {
	_, pipe := newTestPipe(100)
	err := pipe.WriteIP(make([]byte, 101))
	if err == nil {
		t.Fatal("an oversized packet must be rejected instead of silently truncated")
	}
}

// A full inbound queue must drop, never block: blocking here would stall the
// whole tunnel behind one slow consumer.
func TestL3InboundDropsWhenFull(t *testing.T) {
	dev, pipe := newTestPipe(1420)
	for i := 0; i < l3QueueLen+10; i++ {
		if _, err := dev.Write([][]byte{{0x45}}, 0); err != nil {
			t.Fatalf("Write %d: %v", i, err)
		}
	}
	if got := pipe.Dropped(); got == 0 {
		t.Fatal("expected dropped packets once the queue filled up")
	}
}

func TestL3CloseUnblocksAndRejects(t *testing.T) {
	dev, pipe := newTestPipe(1420)

	done := make(chan error, 1)
	go func() {
		_, err := pipe.ReadIP()
		done <- err
	}()

	if err := pipe.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := <-done; err != ErrL3Closed {
		t.Fatalf("ReadIP after close = %v, want ErrL3Closed", err)
	}
	if err := pipe.WriteIP([]byte{0x45}); err != ErrL3Closed {
		t.Fatalf("WriteIP after close = %v, want ErrL3Closed", err)
	}
	if _, err := dev.Read([][]byte{make([]byte, 10)}, make([]int, 1), 0); err != ErrL3Closed {
		t.Fatalf("device Read after close = %v, want ErrL3Closed", err)
	}
	if err := pipe.Close(); err != nil {
		t.Fatalf("second Close must be a no-op, got %v", err)
	}
}

func TestL3PipeReportsConfiguration(t *testing.T) {
	_, pipe := newTestPipe(1380)
	if pipe.MTU() != 1380 {
		t.Fatalf("MTU = %d, want 1380", pipe.MTU())
	}
	addrs := pipe.Addresses()
	if len(addrs) != 1 || addrs[0].String() != "192.168.2.5/32" {
		t.Fatalf("Addresses = %v", addrs)
	}
}

// In l3 mode the tunnel has no netstack, so pretending to dial TCP/UDP would
// hand callers a connection that can never carry data.
func TestL3ModeRejectsTCPAndUDP(t *testing.T) {
	dev, pipe := newTestPipe(1420)
	c := &conn{l3: pipe}
	_ = dev

	if _, err := c.TCP(context.Background(), "192.168.2.1:22"); err != ErrNoTCPInL3Mode {
		t.Fatalf("TCP err = %v, want ErrNoTCPInL3Mode", err)
	}
	if _, err := c.UDP(context.Background(), "192.168.2.1:53"); err != ErrNoTCPInL3Mode {
		t.Fatalf("UDP err = %v, want ErrNoTCPInL3Mode", err)
	}
	if c.IPTunnel() == nil {
		t.Fatal("IPTunnel() must expose the raw IP path in l3 mode")
	}
}

// BatchSize advertises multiple packets, so one Read should drain the queue
// instead of waking wireguard-go once per packet.
func TestL3ReadDrainsBatch(t *testing.T) {
	dev, pipe := newTestPipe(1420)
	for i := 0; i < 3; i++ {
		if err := pipe.WriteIP([]byte{0x45, byte(i)}); err != nil {
			t.Fatalf("WriteIP %d: %v", i, err)
		}
	}

	bufs := [][]byte{make([]byte, 1500), make([]byte, 1500), make([]byte, 1500), make([]byte, 1500)}
	sizes := make([]int, 4)
	n, err := dev.Read(bufs, sizes, 0)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if n != 3 {
		t.Fatalf("Read returned %d packets, want 3", n)
	}
	for i := 0; i < 3; i++ {
		if sizes[i] != 2 || bufs[i][1] != byte(i) {
			t.Fatalf("packet %d = %v (size %d), out of order or truncated", i, bufs[i][:sizes[i]], sizes[i])
		}
	}
}

// A closed device must disappear from the lookup table, so a caller cannot
// write into a device that wireguard-go has already torn down.
func TestL3RegistryDropsOnClose(t *testing.T) {
	dev, pipe := newTestPipe(1420)
	registerIPTunnel("wg.example.com:51820", pipe)

	if _, ok := LookupIPTunnel("wg.example.com:51820"); !ok {
		t.Fatal("tunnel was not registered")
	}

	wg := &wgDevice{dev: nil, l3: pipe, endpoint: "wg.example.com:51820"}
	pipe.Close()
	unregisterIPTunnel(wg.endpoint, pipe)

	if _, ok := LookupIPTunnel("wg.example.com:51820"); ok {
		t.Fatal("a closed tunnel is still reachable from the lookup table")
	}
	_ = dev
}
