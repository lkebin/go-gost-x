package wg

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/miekg/dns"
)

const dnsQueryTimeout = 5 * time.Second

// lookupHost resolves a name through the tunnel's configured dns servers.
// Queries travel as plain UDP inside the tunnel (gonet), exactly like the
// netstack resolver they replace.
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
	deadline := time.Now().Add(dnsQueryTimeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	conn.SetDeadline(deadline)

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
	var out []string
	for _, rr := range reply.Answer {
		switch v := rr.(type) {
		case *dns.A:
			out = append(out, v.A.String())
		case *dns.AAAA:
			out = append(out, v.AAAA.String())
		}
	}
	return out, nil
}