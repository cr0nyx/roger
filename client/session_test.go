package main

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestStreamingModesOwnHalfCloseCleanup(t *testing.T) {
	for _, mode := range []string{"full-duplex", "h2", "h3"} {
		if !isStreamingMode(mode) {
			t.Fatalf("isStreamingMode(%q) = false", mode)
		}
	}
	for _, mode := range []string{"classic", "half-duplex", "auto", ""} {
		if isStreamingMode(mode) {
			t.Fatalf("isStreamingMode(%q) = true", mode)
		}
	}
}

func TestWriterDrainsAfterLocalEOFBeforeDisconnect(t *testing.T) {
	cfg := defaultConfig()
	cfg.key = "drain-test-key"
	codec, err := newCodec(cfg.key, cfg)
	if err != nil {
		t.Fatalf("codec: %v", err)
	}
	commands := make(chan string, 8)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		info, decodeErr := codec.decodeBody(body)
		if decodeErr != nil {
			t.Errorf("decode request: %v", decodeErr)
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		commands <- string(info["CMD"])
		_, _ = w.Write([]byte(codec.encodeBody(map[string][]byte{"STATUS": []byte("OK")})))
	}))
	defer server.Close()
	cfg.urls = []string{server.URL}
	c := &client{cfg: cfg, codec: codec, httpClient: http.DefaultClient, headers: http.Header{}}
	local, peer := net.Pipe()
	defer peer.Close()

	oldTimeout := tcpDrainTimeout
	tcpDrainTimeout = 150 * time.Millisecond
	defer func() { tcpDrainTimeout = oldTimeout }()

	s := &session{
		client:       c,
		local:        local,
		mark:         "drain-mark",
		cmd:          "CONNECT",
		closed:       make(chan struct{}),
		activeMode:   "classic",
		readBuf:      cfg.readBuf,
		maxReadSize:  cfg.maxReadSize,
		tuneStart:    time.Now(),
		tuneLastData: time.Now(),
	}
	done := make(chan struct{})
	go func() {
		s.writer()
		close(done)
	}()
	go func() {
		_, _ = peer.Write([]byte("final upload bytes"))
		_ = peer.Close()
	}()

	want := []string{"FORWARD", "SHUT_WR", "DISCONNECT"}
	for i, expected := range want {
		select {
		case got := <-commands:
			if got != expected {
				t.Fatalf("command %d = %q, want %q", i, got, expected)
			}
		case <-time.After(time.Second):
			t.Fatalf("timed out waiting for %s", expected)
		}
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("writer did not finish after drain timeout")
	}
}

func TestRemoteForwardBridgeKeepsConnectionSlotUntilBridgeReturns(t *testing.T) {
	c := &client{connectionSlots: make(chan struct{}, 1)}
	c.acquireConnection()

	started := make(chan struct{})
	releaseBridge := make(chan struct{})
	c.startRemoteForwardBridge(func() {
		close(started)
		<-releaseBridge
	})

	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("remote-forward bridge did not start asynchronously")
	}

	nextSlot := make(chan struct{})
	go func() {
		c.acquireConnection()
		close(nextSlot)
	}()
	select {
	case <-nextSlot:
		t.Fatal("active remote-forward bridge released its connection slot early")
	case <-time.After(50 * time.Millisecond):
	}

	close(releaseBridge)
	select {
	case <-nextSlot:
		c.releaseConnection()
	case <-time.After(time.Second):
		t.Fatal("remote-forward bridge did not release its connection slot")
	}
}

func TestFixedTargetUsesLocalDNS(t *testing.T) {
	cfg := defaultConfig()
	cfg.key = "fixed-target-local-dns"
	cfg.localDNS = true
	cfg.target = "target.example:443"
	codec, err := newCodec(cfg.key, cfg)
	if err != nil {
		t.Fatalf("codec: %v", err)
	}
	requestedIP := make(chan string, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		info, decodeErr := codec.decodeBody(body)
		if decodeErr != nil {
			t.Errorf("decode request: %v", decodeErr)
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		requestedIP <- string(info["IP"])
		_, _ = w.Write([]byte(codec.encodeBody(map[string][]byte{"STATUS": []byte("OK")})))
	}))
	defer server.Close()
	cfg.urls = []string{server.URL}
	c := &client{
		cfg:        cfg,
		codec:      codec,
		httpClient: http.DefaultClient,
		headers:    http.Header{},
		lookupIP: func(host string) ([]net.IP, error) {
			if host != "target.example" {
				t.Fatalf("lookup host = %q", host)
			}
			return []net.IP{net.ParseIP("192.0.2.55")}, nil
		},
	}
	s := &session{
		client:       c,
		closed:       make(chan struct{}),
		activeMode:   "classic",
		readBuf:      cfg.readBuf,
		maxReadSize:  cfg.maxReadSize,
		tuneStart:    time.Now(),
		tuneLastData: time.Now(),
	}
	if err := s.handleFixedTarget(); err != nil {
		t.Fatalf("handle fixed target: %v", err)
	}
	if s.target != "192.0.2.55" {
		t.Fatalf("fixed target host = %q", s.target)
	}
	select {
	case got := <-requestedIP:
		if got != "192.0.2.55" {
			t.Fatalf("server received target IP %q", got)
		}
	case <-time.After(time.Second):
		t.Fatal("server did not receive fixed-target setup")
	}
}

func TestSetupBindUsesAllocatedAddress(t *testing.T) {
	cfg := defaultConfig()
	cfg.key = "bind-test-key"
	codec, err := newCodec(cfg.key, cfg)
	if err != nil {
		t.Fatalf("codec: %v", err)
	}
	c := &client{cfg: cfg, codec: codec, httpClient: http.DefaultClient, headers: http.Header{}}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := codec.encodeBody(map[string][]byte{
			"STATUS": []byte("OK"),
			"IP":     []byte("127.0.0.1"),
			"PORT":   []byte("34567"),
		})
		_, _ = w.Write([]byte(body))
	}))
	defer server.Close()
	cfg.urls = []string{server.URL}

	s := &session{
		client:       c,
		target:       "127.0.0.1",
		port:         0,
		closed:       make(chan struct{}),
		lastUDPUse:   time.Now(),
		activeMode:   "classic",
		readBuf:      cfg.readBuf,
		maxReadSize:  cfg.maxReadSize,
		tuneStart:    time.Now(),
		tuneLastData: time.Now(),
	}
	ip, port, err := s.setupBind()
	if err != nil {
		t.Fatalf("setupBind: %v", err)
	}
	if ip != "127.0.0.1" || port != 34567 {
		t.Fatalf("setupBind returned %s:%d", ip, port)
	}
}
