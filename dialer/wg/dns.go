package wg

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"time"

	"github.com/miekg/dns"
)

const dnsQueryTimeout = 5 * time.Second

// lookupHost resolves a name through the tunnel's configured dns servers.
// Queries travel inside the tunnel (gonet), exactly like the netstack resolver
// they replace, including the UDP -> TCP fallback on truncated answers.
func (s *tunnelStack) lookupHost(ctx context.Context, host string) ([]string, error) {
	if len(s.dns) == 0 {
		return nil, errors.New("wg: no dns configured")
	}
	var lastErr error
	for _, server := range s.dns {
		for _, qtype := range []uint16{dns.TypeA, dns.TypeAAAA} {
			answers, err := s.dnsQuery(ctx, server, host, qtype)
			if err != nil {
				lastErr = err
				continue
			}
			if len(answers) > 0 {
				return answers, nil
			}
		}
	}
	if lastErr != nil {
		return nil, fmt.Errorf("wg: resolve %q: %w", host, lastErr)
	}
	return nil, fmt.Errorf("wg: resolve %q: no usable address", host)
}

func (s *tunnelStack) dnsQuery(ctx context.Context, server netip.Addr, host string, qtype uint16) ([]string, error) {
	conn, err := s.dialUDP(netip.AddrPortFrom(server, s.dnsPort))
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	conn.SetDeadline(s.dnsDeadline(ctx))

	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(host), qtype)
	req, err := m.Pack()
	if err != nil {
		return nil, err
	}
	if _, err := conn.Write(req); err != nil {
		return nil, err
	}
	resp := make([]byte, s.pipe.MTU())
	n, err := conn.Read(resp)
	if err != nil {
		return nil, err
	}
	var reply dns.Msg
	if err := reply.Unpack(resp[:n]); err != nil {
		return nil, err
	}
	if reply.Truncated {
		// TC=1: the answer does not fit in a datagram. Retry over TCP,
		// like the netstack resolver did.
		return s.dnsQueryTCP(ctx, server, m)
	}
	return dnsAnswers(&reply), nil
}

// dnsQueryTCP re-sends the query over TCP with the 2-byte length framing.
func (s *tunnelStack) dnsQueryTCP(ctx context.Context, server netip.Addr, m *dns.Msg) ([]string, error) {
	conn, err := s.dialTCP(ctx, netip.AddrPortFrom(server, s.dnsPort))
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	conn.SetDeadline(s.dnsDeadline(ctx))

	req, err := m.Pack()
	if err != nil {
		return nil, err
	}
	frame := make([]byte, 2+len(req))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(req)))
	copy(frame[2:], req)
	if _, err := conn.Write(frame); err != nil {
		return nil, err
	}
	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return nil, err
	}
	resp := make([]byte, binary.BigEndian.Uint16(lenBuf[:]))
	if _, err := io.ReadFull(conn, resp); err != nil {
		return nil, err
	}
	var reply dns.Msg
	if err := reply.Unpack(resp); err != nil {
		return nil, err
	}
	return dnsAnswers(&reply), nil
}

func (s *tunnelStack) dnsDeadline(ctx context.Context) time.Time {
	deadline := time.Now().Add(dnsQueryTimeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	return deadline
}

func dnsAnswers(reply *dns.Msg) []string {
	var out []string
	for _, rr := range reply.Answer {
		switch v := rr.(type) {
		case *dns.A:
			out = append(out, v.A.String())
		case *dns.AAAA:
			out = append(out, v.AAAA.String())
		}
	}
	return out
}