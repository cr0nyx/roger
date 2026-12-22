package main

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"testing"
)

func TestSocksReplyAddressFamilies(t *testing.T) {
	tests := []struct {
		name string
		ip   net.IP
		atyp byte
		addr []byte
	}{
		{name: "IPv4", ip: net.ParseIP("192.0.2.10"), atyp: 1, addr: []byte{192, 0, 2, 10}},
		{name: "IPv6", ip: net.ParseIP("2001:db8::10"), atyp: 4, addr: net.ParseIP("2001:db8::10").To16()},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			server, client := net.Pipe()
			defer server.Close()
			defer client.Close()

			s := &session{local: server}
			errCh := make(chan error, 1)
			go func() { errCh <- s.socksReply(socksOK, tc.ip, 0x1234) }()

			got := make([]byte, 4+len(tc.addr)+2)
			if _, err := io.ReadFull(client, got); err != nil {
				t.Fatalf("read SOCKS5 reply: %v", err)
			}
			if err := <-errCh; err != nil {
				t.Fatalf("write SOCKS5 reply: %v", err)
			}
			if got[0] != socksVersion || got[1] != socksOK || got[2] != 0 || got[3] != tc.atyp {
				t.Fatalf("unexpected SOCKS5 reply header: %v", got[:4])
			}
			if string(got[4:4+len(tc.addr)]) != string(tc.addr) {
				t.Fatalf("unexpected SOCKS5 reply address: %v", got[4:4+len(tc.addr)])
			}
			if port := binary.BigEndian.Uint16(got[len(got)-2:]); port != 0x1234 {
				t.Fatalf("unexpected SOCKS5 reply port: %d", port)
			}
		})
	}
}

func TestSocksReplyRejectsInvalidAddressAndPort(t *testing.T) {
	s := &session{}
	if err := s.socksReply(socksOK, nil, 80); err == nil {
		t.Fatal("expected nil address to fail")
	}
	if err := s.socksReply(socksOK, net.IPv4(127, 0, 0, 1), -1); err == nil {
		t.Fatal("expected negative port to fail")
	}
	if err := s.socksReply(socksOK, net.IPv4(127, 0, 0, 1), 65536); err == nil {
		t.Fatal("expected oversized port to fail")
	}
}

func TestResolveTargetHostUsesLocalDNSWithoutRemoteFallback(t *testing.T) {
	cfg := defaultConfig()
	cfg.localDNS = true
	c := &client{
		cfg: cfg,
		lookupIP: func(host string) ([]net.IP, error) {
			if host != "target.example" {
				t.Fatalf("lookup host = %q", host)
			}
			return []net.IP{net.ParseIP("192.0.2.44")}, nil
		},
	}

	resolved, err := c.resolveTargetHost("target.example")
	if err != nil {
		t.Fatalf("resolve local target: %v", err)
	}
	if resolved != "192.0.2.44" {
		t.Fatalf("resolved host = %q", resolved)
	}

	c.lookupIP = func(string) ([]net.IP, error) {
		return nil, errors.New("resolver unavailable")
	}
	if resolved, err := c.resolveTargetHost("target.example"); err == nil || resolved != "" {
		t.Fatalf("failed local lookup fell back to remote DNS: host=%q err=%v", resolved, err)
	}
}

func TestResolveTargetHostSkipsLookupForNumericAddresses(t *testing.T) {
	cfg := defaultConfig()
	cfg.localDNS = true
	c := &client{
		cfg: cfg,
		lookupIP: func(string) ([]net.IP, error) {
			t.Fatal("numeric target unexpectedly used DNS")
			return nil, nil
		},
	}
	for _, host := range []string{"192.0.2.1", "2001:db8::1", "fe80::1%eth0"} {
		resolved, err := c.resolveTargetHost(host)
		if err != nil || resolved != host {
			t.Fatalf("resolveTargetHost(%q) = %q, %v", host, resolved, err)
		}
	}
}

func TestParseIPPreservesIPv4AndIPv6(t *testing.T) {
	fallback := net.IPv4(127, 0, 0, 1)
	for _, input := range []string{"192.0.2.1", "2001:db8::1", "[2001:db8::2]"} {
		got := parseIP(input, fallback)
		want := net.ParseIP(input)
		if want == nil {
			want = net.ParseIP(input[1 : len(input)-1])
		}
		if !got.Equal(want) {
			t.Fatalf("parseIP(%q) = %v, want %v", input, got, want)
		}
	}
	if got := parseIP("example.invalid", fallback); !got.Equal(fallback) {
		t.Fatalf("invalid address fallback = %v, want %v", got, fallback)
	}
}
