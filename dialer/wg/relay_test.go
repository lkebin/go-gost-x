package wg

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	xlogger "github.com/go-gost/x/logger"
)

func testRelayHandler(nets ...netip.Prefix) *relayHandler {
	return &relayHandler{log: xlogger.Nop(), localNets: nets, ifce: func() string { return "" }}
}

// tcpEchoListener 起一个本机 echo 服务，返回地址与关闭函数。
func tcpEchoListener(t *testing.T) (netip.AddrPort, func()) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				b := make([]byte, 4096)
				for {
					n, err := c.Read(b)
					if err != nil {
						return
					}
					if _, err := c.Write(b[:n]); err != nil {
						return
					}
				}
			}(c)
		}
	}()
	return netip.MustParseAddrPort(l.Addr().String()), func() { l.Close() }
}

func TestRelayTCP(t *testing.T) {
	ap, stop := tcpEchoListener(t)
	defer stop()
	h := testRelayHandler()
	client, tunnelSide := net.Pipe()
	defer client.Close()
	go h.relayTCP(context.Background(), tunnelSide, ap.Port())
	client.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := client.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 5)
	if _, err := client.Read(b); err != nil {
		t.Fatal(err)
	}
	if string(b) != "hello" {
		t.Fatalf("echo = %q", b)
	}
}

func TestRelayTCPRefusedClosesConn(t *testing.T) {
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	ap := netip.MustParseAddrPort(l.Addr().String())
	l.Close() // 确保无监听
	h := testRelayHandler()
	client, tunnelSide := net.Pipe()
	defer client.Close()
	go h.relayTCP(context.Background(), tunnelSide, ap.Port())
	client.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := client.Read(make([]byte, 1)); err == nil {
		t.Fatal("expected the tunnel side to be closed after refusal")
	}
}

func TestRelayRejectsTunnelNets(t *testing.T) {
	ap, stop := tcpEchoListener(t)
	defer stop()
	h := testRelayHandler(netip.MustParsePrefix("127.0.0.0/8")) // 目标网段=隧道网段 → 拒绝
	client, tunnelSide := net.Pipe()
	defer client.Close()
	go h.relayTCP(context.Background(), tunnelSide, ap.Port())
	client.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := client.Read(make([]byte, 1)); err == nil {
		t.Fatal("expected refusal for a target inside tunnel networks")
	}
}

func TestRelayUDP(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	go func() {
		b := make([]byte, 4096)
		for {
			n, addr, err := pc.ReadFrom(b)
			if err != nil {
				return
			}
			pc.WriteTo(b[:n], addr)
		}
	}()
	ap := netip.MustParseAddrPort(pc.LocalAddr().String())
	h := testRelayHandler()
	// “隧道侧”用一个已连接的 UDP socket 模拟（gonet.UDPConn 同为已连接语义）
	uc, err := net.Dial("udp", ap.String())
	if err != nil {
		t.Fatal(err)
	}
	defer uc.Close()
	go h.relayUDP(context.Background(), uc, ap.Port())
	uc.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := uc.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 4)
	if _, err := uc.Read(b); err != nil {
		t.Fatal(err)
	}
	if string(b) != "ping" {
		t.Fatalf("echo = %q", b)
	}
}