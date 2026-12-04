package wg

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	xlogger "github.com/go-gost/x/logger"
	"golang.org/x/crypto/curve25519"
)

func genKeyPair(t *testing.T) (priv, pub key) {
	t.Helper()
	var sk [32]byte
	if _, err := rand.Read(sk[:]); err != nil {
		t.Fatal(err)
	}
	pk, err := curve25519.X25519(sk[:], curve25519.Basepoint)
	if err != nil {
		t.Fatal(err)
	}
	copy(priv[:], sk[:])
	copy(pub[:], pk)
	return
}

func listenPortOf(t *testing.T, d *wgDevice) uint16 {
	t.Helper()
	s, err := d.dev.IpcGet()
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(s, "\n") {
		if strings.HasPrefix(line, "listen_port=") {
			p, _ := strconv.Atoi(strings.TrimPrefix(line, "listen_port="))
			return uint16(p)
		}
	}
	t.Fatal("no listen_port in IpcGet")
	return 0
}

// newTestPair: A=10.7.0.1, B=10.7.0.2，经 127.0.0.1 UDP 互联。
func newTestPair(t *testing.T) (a, b *wgDevice) {
	t.Helper()
	return newTestPairWithAllowed(t, "10.7.0.0/24")
}

func newTestPairWithAllowed(t *testing.T, allowed string) (a, b *wgDevice) {
	t.Helper()
	privA, pubA := genKeyPair(t)
	privB, pubB := genKeyPair(t)
	mk := func(priv, peerPub key, local string) metadata {
		return metadata{
			privateKey:    priv,
			peerPublicKey: peerPub,
			endpoint:      "127.0.0.1:1", // 占位，下面回填
			localIPs:      []netip.Prefix{netip.MustParsePrefix(local)},
			allowedIPs:    []netip.Prefix{netip.MustParsePrefix(allowed)},
			mtu:           1420,
		}
	}
	ctx := context.Background()
	a, err := newDevice(ctx, mk(privA, pubB, "10.7.0.1/32"), xlogger.Nop(), 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close() })
	b, err = newDevice(ctx, mk(privB, pubA, "10.7.0.2/32"), xlogger.Nop(), 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { b.Close() })
	if err := a.dev.IpcSet(fmt.Sprintf("public_key=%s\nendpoint=127.0.0.1:%d\n", pubB.hex(), listenPortOf(t, b))); err != nil {
		t.Fatal(err)
	}
	if err := b.dev.IpcSet(fmt.Sprintf("public_key=%s\nendpoint=127.0.0.1:%d\n", pubA.hex(), listenPortOf(t, a))); err != nil {
		t.Fatal(err)
	}
	return a, b
}

// 全链路：A 出站 → WG → B 入站 forwarder → relay 到 B 本机 echo。
func TestPairTCPThroughRelay(t *testing.T) {
	a, _ := newTestPair(t)
	ap, stop := tcpEchoListener(t)
	defer stop()
	c := &conn{ts: a.ts}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	remote, err := c.TCP(ctx, netip.AddrPortFrom(netip.MustParseAddr("10.7.0.2"), ap.Port()).String())
	if err != nil {
		t.Fatal(err)
	}
	defer remote.Close()
	remote.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := remote.Write([]byte("through")); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 7)
	if _, err := remote.Read(b); err != nil {
		t.Fatal(err)
	}
	if string(b) != "through" {
		t.Fatalf("echo = %q", b)
	}
}

func TestPairTCPRefused(t *testing.T) {
	a, _ := newTestPair(t)
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	ap := netip.MustParseAddrPort(l.Addr().String())
	l.Close() // 确保无监听
	c := &conn{ts: a.ts}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	start := time.Now()
	if _, err := c.TCP(ctx, netip.AddrPortFrom(netip.MustParseAddr("10.7.0.2"), ap.Port()).String()); err == nil {
		t.Fatal("expected refusal for a port with no listener")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("refusal took %v: peer must get RST promptly, not a timeout", elapsed)
	}
}

func TestPairUDPThroughRelay(t *testing.T) {
	a, _ := newTestPair(t)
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
	c := &conn{ts: a.ts}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	remote, err := c.UDP(ctx, netip.AddrPortFrom(netip.MustParseAddr("10.7.0.2"), ap.Port()).String())
	if err != nil {
		t.Fatal(err)
	}
	defer remote.Close()
	// 底层是已连接的 *gonet.UDPConn，按 net.Conn 读写
	uc := remote.(net.Conn)
	uc.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := uc.Write([]byte("datagram")); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 8)
	if _, err := uc.Read(b); err != nil {
		t.Fatal(err)
	}
	if string(b) != "datagram" {
		t.Fatalf("echo = %q", b)
	}
}

// 自连回环：A 拨自己的 WG 地址，HandleLocal 使流量在栈内闭环，不经隧道。
func TestPairHairpinSelf(t *testing.T) {
	a, _ := newTestPair(t)
	ap, stop := tcpEchoListener(t)
	defer stop()
	c := &conn{ts: a.ts}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	remote, err := c.TCP(ctx, netip.AddrPortFrom(netip.MustParseAddr("10.7.0.1"), ap.Port()).String())
	if err != nil {
		t.Fatal(err)
	}
	defer remote.Close()
	remote.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := remote.Write([]byte("self")); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 4)
	if _, err := remote.Read(b); err != nil {
		t.Fatal(err)
	}
}

// 隧道 DNS：A 的 resolver 指向 B（10.7.0.2），DNS 查询经 UDP relay 到 B 本机假 DNS。
func TestPairDNSThroughRelay(t *testing.T) {
	a, _ := newTestPair(t)
	mux := dns.NewServeMux()
	mux.HandleFunc("example.test.", func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		if r.Question[0].Qtype == dns.TypeA {
			m.Answer = append(m.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.ParseIP("10.7.0.99"),
			})
		}
		w.WriteMsg(m)
	})
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{PacketConn: pc, Handler: mux}
	go srv.ActivateAndServe()
	defer srv.Shutdown()
	dnsPort := uint16(netip.MustParseAddrPort(pc.LocalAddr().String()).Port())

	a.ts.dns = []netip.Addr{netip.MustParseAddr("10.7.0.2")}
	a.ts.dnsPort = dnsPort
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ips, err := a.ts.lookupHost(ctx, "example.test")
	if err != nil {
		t.Fatal(err)
	}
	if len(ips) != 1 || ips[0] != "10.7.0.99" {
		t.Fatalf("lookup = %v", ips)
	}
}
// C1 回归：默认 allowedIPs=0.0.0.0/0 不得使防环黑名单误杀入站 relay。
func TestPairDefaultAllowedIPs(t *testing.T) {
	a, _ := newTestPairWithAllowed(t, "0.0.0.0/0")
	ap, stop := tcpEchoListener(t)
	defer stop()
	c := &conn{ts: a.ts}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	remote, err := c.TCP(ctx, netip.AddrPortFrom(netip.MustParseAddr("10.7.0.2"), ap.Port()).String())
	if err != nil {
		t.Fatal(err)
	}
	defer remote.Close()
	remote.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := remote.Write([]byte("default")); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 7)
	if _, err := remote.Read(b); err != nil {
		t.Fatal(err)
	}
	if string(b) != "default" {
		t.Fatalf("echo = %q", b)
	}
}

// I1 回归：大 UDP 数据报经 relay 不得静默截断。
func TestPairUDPLargeDatagram(t *testing.T) {
	a, _ := newTestPair(t)
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	go func() {
		b := make([]byte, 65536)
		for {
			n, addr, err := pc.ReadFrom(b)
			if err != nil {
				return
			}
			pc.WriteTo(b[:n], addr)
		}
	}()
	ap := netip.MustParseAddrPort(pc.LocalAddr().String())
	c := &conn{ts: a.ts}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	remote, err := c.UDP(ctx, netip.AddrPortFrom(netip.MustParseAddr("10.7.0.2"), ap.Port()).String())
	if err != nil {
		t.Fatal(err)
	}
	defer remote.Close()
	uc := remote.(net.Conn)
	uc.SetDeadline(time.Now().Add(5 * time.Second))
	payload := make([]byte, 3000)
	for i := range payload {
		payload[i] = byte(i % 251)
	}
	if _, err := uc.Write(payload); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 65536)
	n, err := uc.Read(b)
	if err != nil {
		t.Fatal(err)
	}
	if n != len(payload) || !bytes.Equal(b[:n], payload) {
		t.Fatalf("datagram truncated or corrupted: got %d bytes, want %d", n, len(payload))
	}
}

// I2 回归：UDP 应答 TC=1 时必须回退 TCP 重查（netstack 原有行为）。
func TestPairDNSTruncatedTCPFallback(t *testing.T) {
	a, _ := newTestPair(t)
	mux := dns.NewServeMux()
	mux.HandleFunc("big.test.", func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		if w.RemoteAddr().Network() == "udp" {
			m.Truncated = true
		} else {
			m.Answer = append(m.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.ParseIP("10.7.0.98"),
			})
		}
		w.WriteMsg(m)
	})
	// TCP 与 UDP 共用同一端口
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	pc, err := net.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatal(err)
	}
	tcpSrv := &dns.Server{Listener: l, Handler: mux}
	udpSrv := &dns.Server{PacketConn: pc, Handler: mux}
	go tcpSrv.ActivateAndServe()
	go udpSrv.ActivateAndServe()
	defer tcpSrv.Shutdown()
	defer udpSrv.Shutdown()

	a.ts.dns = []netip.Addr{netip.MustParseAddr("10.7.0.2")}
	a.ts.dnsPort = uint16(port)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ips, err := a.ts.lookupHost(ctx, "big.test")
	if err != nil {
		t.Fatal(err)
	}
	if len(ips) != 1 || ips[0] != "10.7.0.98" {
		t.Fatalf("lookup = %v", ips)
	}
}

// Focus 5 守卫：DNS 服务器不可达时必须在 deadline 内报错，不得挂死。
func TestPairDNSUnreachable(t *testing.T) {
	a, _ := newTestPair(t)
	a.ts.dns = []netip.Addr{netip.MustParseAddr("10.7.0.2")}
	a.ts.dnsPort = 1 // 无服务
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	start := time.Now()
	if _, err := a.ts.lookupHost(ctx, "nowhere.test"); err == nil {
		t.Fatal("expected error for unreachable dns")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("lookup took %v: must honor the deadline", elapsed)
	}
}
