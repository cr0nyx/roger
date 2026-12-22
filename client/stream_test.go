package main

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"strings"
	"sync"
	"testing"
	"time"
)

type trackingCloser struct {
	closed chan struct{}
	once   sync.Once
}

func (c *trackingCloser) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}

func TestIterFullDuplexBodyRejectsInvalidChunkLengths(t *testing.T) {
	headers := map[string]string{"transfer-encoding": "chunked"}
	for _, body := range []string{"-1\r\n", "ffffffff\r\n"} {
		t.Run(body, func(t *testing.T) {
			err := iterFullDuplexBody(bufio.NewReader(strings.NewReader(body)), headers, func([]byte) bool {
				t.Fatalf("yield should not be called for invalid chunk length")
				return false
			})
			if err == nil {
				t.Fatalf("expected invalid chunk length to fail")
			}
		})
	}
}

func TestWaitForStreamUploadWaitsForRequestCompletion(t *testing.T) {
	uploadDone := make(chan struct{})
	go func() {
		time.Sleep(30 * time.Millisecond)
		close(uploadDone)
	}()
	started := time.Now()
	if !waitForStreamUpload(uploadDone, time.Second) {
		t.Fatal("uploader completion was not observed")
	}
	if elapsed := time.Since(started); elapsed < 20*time.Millisecond {
		t.Fatalf("wait returned before uploader completion: %s", elapsed)
	}
}

func TestWaitForStreamUploadIsBounded(t *testing.T) {
	uploadDone := make(chan struct{})
	started := time.Now()
	if waitForStreamUpload(uploadDone, 30*time.Millisecond) {
		t.Fatal("unfinished uploader unexpectedly completed")
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("bounded uploader wait took too long: %s", elapsed)
	}
}

func TestFullDuplexUploadCompletionAllowsResponseDrain(t *testing.T) {
	uploadDone := make(chan struct{})
	readDone := make(chan struct{})
	closer := &trackingCloser{closed: make(chan struct{})}
	done := make(chan struct{})
	go func() {
		closeFullDuplexAfterDrain(closer, uploadDone, readDone, 200*time.Millisecond)
		close(done)
	}()

	close(uploadDone)
	select {
	case <-closer.closed:
		t.Fatal("connection closed immediately after uploader completion")
	case <-time.After(30 * time.Millisecond):
	}

	close(readDone)
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("response drain wait did not finish")
	}
	select {
	case <-closer.closed:
		t.Fatal("normal response completion forced the connection closed")
	default:
	}
}

func TestFullDuplexResponseDrainIsBounded(t *testing.T) {
	uploadDone := make(chan struct{})
	readDone := make(chan struct{})
	closer := &trackingCloser{closed: make(chan struct{})}
	close(uploadDone)

	started := time.Now()
	closeFullDuplexAfterDrain(closer, uploadDone, readDone, 30*time.Millisecond)
	select {
	case <-closer.closed:
	default:
		t.Fatal("stalled response did not force the connection closed")
	}
	if elapsed := time.Since(started); elapsed < 20*time.Millisecond || elapsed > time.Second {
		t.Fatalf("bounded response drain took %s", elapsed)
	}
}

func TestFullDuplexUploadOrdersDisconnectAfterDataAndShutdown(t *testing.T) {
	cfg := defaultConfig()
	cfg.key = "full-duplex-upload-order"
	cfg.halfClose = true
	codec, err := newCodec(cfg.key, cfg)
	if err != nil {
		t.Fatalf("codec: %v", err)
	}
	local, peer := net.Pipe()
	requestClient, requestServer := net.Pipe()
	defer local.Close()
	defer peer.Close()
	defer requestClient.Close()
	defer requestServer.Close()

	s := &session{
		client:       &client{cfg: cfg, codec: codec},
		local:        local,
		mark:         "upload-order-mark",
		cmd:          "BIND",
		closed:       make(chan struct{}),
		activeMode:   "full-duplex",
		readBuf:      cfg.readBuf,
		maxReadSize:  cfg.maxReadSize,
		tuneStart:    time.Now(),
		tuneLastData: time.Now(),
	}
	remoteClosed := make(chan struct{})
	close(remoteClosed)
	uploadDone := make(chan struct{})
	gracefulDisconnect := make(chan struct{})
	go s.fullDuplexUpload(requestClient, &sync.Mutex{}, remoteClosed, uploadDone, gracefulDisconnect)

	payload := []byte("final reverse payload")
	go func() {
		_, _ = peer.Write(payload)
		_ = peer.Close()
	}()

	reader := bufio.NewReader(httputil.NewChunkedReader(requestServer))
	commands := []string{}
	for {
		info, readErr := codec.readStreamFrame(reader)
		if readErr != nil {
			if readErr != io.EOF {
				t.Fatalf("read stream frame: %v", readErr)
			}
			break
		}
		commands = append(commands, string(info["CMD"]))
		if string(info["CMD"]) == "DATA" && string(info["DATA"]) != string(payload) {
			t.Fatalf("DATA payload = %q, want %q", info["DATA"], payload)
		}
	}

	if got, want := strings.Join(commands, ","), "DATA,SHUT_WR,DISCONNECT"; got != want {
		t.Fatalf("full-duplex command order = %s, want %s", got, want)
	}
	select {
	case <-uploadDone:
	case <-time.After(time.Second):
		t.Fatal("full-duplex uploader did not finish")
	}
	select {
	case <-gracefulDisconnect:
	default:
		t.Fatal("full-duplex uploader did not report graceful disconnect")
	}
}

func TestHTTPStreamUploadOrdersDisconnectAfterDataAndShutdown(t *testing.T) {
	cfg := defaultConfig()
	cfg.key = "http-stream-upload-order"
	cfg.halfClose = true
	codec, err := newCodec(cfg.key, cfg)
	if err != nil {
		t.Fatalf("codec: %v", err)
	}
	local, peer := net.Pipe()
	requestClient, requestServer := net.Pipe()
	defer local.Close()
	defer peer.Close()
	defer requestClient.Close()
	defer requestServer.Close()

	s := &session{
		client:       &client{cfg: cfg, codec: codec},
		local:        local,
		mark:         "http-upload-order-mark",
		cmd:          "BIND",
		closed:       make(chan struct{}),
		activeMode:   "h3",
		readBuf:      cfg.readBuf,
		maxReadSize:  cfg.maxReadSize,
		tuneStart:    time.Now(),
		tuneLastData: time.Now(),
	}
	remoteClosed := make(chan struct{})
	close(remoteClosed)
	uploadDone := make(chan struct{})
	gracefulDisconnect := make(chan struct{})
	go s.httpStreamUpload(requestClient, &sync.Mutex{}, remoteClosed, uploadDone, gracefulDisconnect)

	payload := []byte("final HTTP stream payload")
	go func() {
		_, _ = peer.Write(payload)
		_ = peer.Close()
	}()

	reader := bufio.NewReader(requestServer)
	commands := []string{}
	for {
		info, readErr := codec.readStreamFrame(reader)
		if readErr != nil {
			if readErr != io.EOF {
				t.Fatalf("read stream frame: %v", readErr)
			}
			break
		}
		commands = append(commands, string(info["CMD"]))
		if string(info["CMD"]) == "DATA" && string(info["DATA"]) != string(payload) {
			t.Fatalf("DATA payload = %q, want %q", info["DATA"], payload)
		}
	}

	if got, want := strings.Join(commands, ","), "DATA,SHUT_WR,DISCONNECT"; got != want {
		t.Fatalf("HTTP stream command order = %s, want %s", got, want)
	}
	select {
	case <-uploadDone:
	case <-time.After(time.Second):
		t.Fatal("HTTP stream uploader did not finish")
	}
	select {
	case <-gracefulDisconnect:
	default:
		t.Fatal("HTTP stream uploader did not report graceful disconnect")
	}
}

func TestIterFullDuplexFramesRejectsInvalidFrameLengths(t *testing.T) {
	c := newTestCodec(t, nil)
	s := &session{client: &client{cfg: defaultConfig(), codec: c}}
	headers := map[string]string{"content-length": "8"}
	for _, prefix := range []string{"-000001", "ffffffff"} {
		t.Run(prefix, func(t *testing.T) {
			err := s.iterFullDuplexFrames(bufio.NewReader(strings.NewReader(prefix)), headers, func(map[string][]byte) bool {
				t.Fatalf("yield should not be called for invalid frame length")
				return false
			})
			if err == nil {
				t.Fatalf("expected invalid frame length to fail")
			}
		})
	}
}

func newFullDuplexTestSession(t *testing.T, rawURL string) (*session, net.Conn) {
	t.Helper()
	cfg := defaultConfig()
	cfg.key = "full-duplex-timeout-test"
	cfg.urls = []string{rawURL}
	cfg.mode = "full-duplex"
	codec, err := newCodec(cfg.key, cfg)
	if err != nil {
		t.Fatalf("codec: %v", err)
	}
	local, peer := net.Pipe()
	return &session{
		client: &client{
			cfg:        cfg,
			codec:      codec,
			httpClient: http.DefaultClient,
			headers:    make(http.Header),
		},
		local:        local,
		closed:       make(chan struct{}),
		activeMode:   "full-duplex",
		readBuf:      cfg.readBuf,
		maxReadSize:  cfg.maxReadSize,
		tuneStart:    time.Now(),
		tuneLastData: time.Now(),
	}, peer
}

func TestFullDuplexSetupTimeoutBoundsStalledResponseHeaders(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()
	serverDone := make(chan struct{})
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			return
		}
		defer conn.Close()
		<-serverDone
	}()
	defer close(serverDone)

	s, peer := newFullDuplexTestSession(t, "http://"+listener.Addr().String()+"/")
	defer peer.Close()
	oldTimeout := fullDuplexSetupTimeout
	fullDuplexSetupTimeout = 50 * time.Millisecond
	defer func() { fullDuplexSetupTimeout = oldTimeout }()

	done := make(chan struct{})
	go func() {
		s.fullDuplexExchange()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("full-duplex setup remained blocked on response headers")
	}
}

func TestFullDuplexLocalEOFUnblocksStalledResponseBody(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			return
		}
		defer conn.Close()
		reader := bufio.NewReader(conn)
		for {
			line, readErr := reader.ReadString('\n')
			if readErr != nil {
				return
			}
			if line == "\r\n" || line == "\n" {
				break
			}
		}
		_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n"))
		_, _ = io.Copy(io.Discard, reader)
	}()

	s, peer := newFullDuplexTestSession(t, "http://"+listener.Addr().String()+"/")
	_ = peer.Close()
	oldDrainTimeout := tcpDrainTimeout
	oldSetupTimeout := fullDuplexSetupTimeout
	tcpDrainTimeout = 50 * time.Millisecond
	fullDuplexSetupTimeout = time.Second
	defer func() {
		tcpDrainTimeout = oldDrainTimeout
		fullDuplexSetupTimeout = oldSetupTimeout
	}()

	done := make(chan struct{})
	go func() {
		s.fullDuplexExchange()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("full-duplex response reader remained blocked after local EOF")
	}
}
