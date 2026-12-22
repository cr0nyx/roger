package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/quic-go/quic-go/http3"
)

func (c *client) streamHTTPConnection() (net.Conn, *bufio.Reader, error) {
	return c.streamHTTPConnectionTimeout(0)
}

func (c *client) streamHTTPConnectionTimeout(timeout time.Duration) (net.Conn, *bufio.Reader, error) {
	u, err := url.Parse(c.tunnelURL())
	if err != nil {
		return nil, nil, err
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, nil, errors.New("full-duplex mode supports only http and https URLs")
	}
	host := u.Hostname()
	if host == "" {
		return nil, nil, errors.New("full-duplex mode got URL without host")
	}
	port := u.Port()
	if port == "" {
		if u.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	path := u.RequestURI()
	if path == "" {
		path = "/"
	}

	dialer := net.Dialer{}
	if timeout > 0 {
		dialer.Timeout = timeout
	}
	conn, err := dialer.Dial("tcp", net.JoinHostPort(host, port))
	if err != nil {
		return nil, nil, err
	}
	if timeout > 0 {
		_ = conn.SetDeadline(time.Now().Add(timeout))
	}
	if u.Scheme == "https" {
		tlsConn := tls.Client(conn, &tls.Config{InsecureSkipVerify: c.cfg.skipTLSVerify, ServerName: host})
		if err := tlsConn.Handshake(); err != nil {
			_ = conn.Close()
			return nil, nil, fmt.Errorf("TLS handshake or certificate verification failed: %w", err)
		}
		conn = tlsConn
	}

	headers := cloneHeader(c.headers)
	hostHeader := headers.Get("Host")
	if hostHeader == "" {
		hostHeader = u.Host
	}
	headers.Del("Host")
	headers.Set("Accept-Encoding", "identity")
	headers.Set("Connection", "close")
	headers.Del("Content-Length")
	headers.Del("content-length")
	headers.Set("Transfer-Encoding", "chunked")

	var req strings.Builder
	req.WriteString("POST ")
	req.WriteString(path)
	req.WriteString(" HTTP/1.1\r\n")
	req.WriteString("Host: ")
	req.WriteString(hostHeader)
	req.WriteString("\r\n")
	for key, values := range headers {
		for _, value := range values {
			req.WriteString(key)
			req.WriteString(": ")
			req.WriteString(value)
			req.WriteString("\r\n")
		}
	}
	req.WriteString("\r\n")
	if _, err := conn.Write([]byte(req.String())); err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	return conn, bufio.NewReader(conn), nil
}

func sendHTTPChunk(conn net.Conn, data []byte) error {
	if _, err := fmt.Fprintf(conn, "%x\r\n", len(data)); err != nil {
		return err
	}
	if _, err := conn.Write(data); err != nil {
		return err
	}
	_, err := conn.Write([]byte("\r\n"))
	return err
}

func finishHTTPChunks(conn net.Conn) error {
	_, err := conn.Write([]byte("0\r\n\r\n"))
	return err
}

func waitForStreamUpload(uploadDone <-chan struct{}, timeout time.Duration) bool {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-uploadDone:
		return true
	case <-timer.C:
		return false
	}
}

func abortStreamAfterDrain(uploadDone, readDone <-chan struct{}, timeout time.Duration, abort func()) {
	select {
	case <-uploadDone:
		timer := time.NewTimer(timeout)
		defer timer.Stop()
		select {
		case <-readDone:
		case <-timer.C:
			abort()
		}
	case <-readDone:
	}
}

func closeFullDuplexAfterDrain(conn io.Closer, uploadDone, readDone <-chan struct{}, timeout time.Duration) {
	abortStreamAfterDrain(uploadDone, readDone, timeout, func() {
		_ = conn.Close()
	})
}

func (s *session) sendFullDuplexFrame(conn net.Conn, sendMu *sync.Mutex, info map[string][]byte) error {
	frame := s.client.codec.encodeStreamFrame(info)
	sendMu.Lock()
	defer sendMu.Unlock()
	return sendHTTPChunk(conn, frame)
}

func (s *session) sendHTTP2StreamFrame(w io.Writer, sendMu *sync.Mutex, info map[string][]byte) error {
	frame := s.client.codec.encodeStreamFrame(info)
	sendMu.Lock()
	defer sendMu.Unlock()
	_, err := w.Write(frame)
	return err
}

func (s *session) sendHTTP3StreamFrame(w io.Writer, sendMu *sync.Mutex, info map[string][]byte) error {
	return s.sendHTTP2StreamFrame(w, sendMu, info)
}

func readFullDuplexResponseHeaders(reader *bufio.Reader) (int, map[string]string, error) {
	for {
		statusLine, err := reader.ReadString('\n')
		if err != nil {
			return 0, nil, err
		}
		parts := strings.SplitN(strings.TrimSpace(statusLine), " ", 3)
		if len(parts) < 2 {
			return 0, nil, errors.New("full-duplex HTTP status decode error")
		}
		status, err := strconv.Atoi(parts[1])
		if err != nil {
			return 0, nil, err
		}
		headers := map[string]string{}
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				return 0, nil, err
			}
			line = strings.TrimRight(line, "\r\n")
			if line == "" {
				break
			}
			key, value, ok := strings.Cut(line, ":")
			if ok {
				headers[strings.ToLower(strings.TrimSpace(key))] = strings.TrimSpace(value)
			}
		}
		if status != httpContinue {
			return status, headers, nil
		}
	}
}

const httpContinue = 100

func readFullDuplexExact(reader *bufio.Reader, size int) ([]byte, error) {
	data := make([]byte, size)
	_, err := io.ReadFull(reader, data)
	return data, err
}

func iterFullDuplexBody(reader *bufio.Reader, headers map[string]string, yield func([]byte) bool) error {
	if strings.Contains(strings.ToLower(headers["transfer-encoding"]), "chunked") {
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				return err
			}
			sizeText := strings.TrimSpace(strings.SplitN(line, ";", 2)[0])
			if sizeText == "" {
				continue
			}
			size, err := parseStreamFrameLen(sizeText)
			if err != nil {
				return err
			}
			if size == 0 {
				for {
					trailer, err := reader.ReadString('\n')
					if err != nil {
						return err
					}
					if trailer == "\r\n" || trailer == "\n" {
						return nil
					}
				}
			}
			chunk, err := readFullDuplexExact(reader, size)
			if err != nil {
				return err
			}
			tail, err := readFullDuplexExact(reader, 2)
			if err != nil {
				return err
			}
			if string(tail) != "\r\n" {
				return errors.New("full-duplex HTTP chunk delimiter decode error")
			}
			if len(chunk) > 0 && !yield(chunk) {
				return nil
			}
		}
	}

	if contentLength := strings.TrimSpace(headers["content-length"]); contentLength != "" {
		remaining, err := strconv.Atoi(contentLength)
		if err != nil {
			return err
		}
		if remaining < 0 {
			return fmt.Errorf("invalid negative content length: %d", remaining)
		}
		for remaining > 0 {
			size := remaining
			if size > 4096 {
				size = 4096
			}
			chunk, err := readFullDuplexExact(reader, size)
			if err != nil {
				return err
			}
			remaining -= len(chunk)
			if !yield(chunk) {
				return nil
			}
		}
		return nil
	}

	buf := make([]byte, 4096)
	for {
		n, err := reader.Read(buf)
		if n > 0 && !yield(buf[:n]) {
			return nil
		}
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
	}
}

func (s *session) iterFullDuplexFrames(reader *bufio.Reader, headers map[string]string, yield func(map[string][]byte) bool) error {
	buffer := []byte{}
	var frameErr error
	err := iterFullDuplexBody(reader, headers, func(chunk []byte) bool {
		buffer = append(buffer, chunk...)
		for len(buffer) >= 8 {
			frameLen, err := parseStreamFrameLen(string(buffer[:8]))
			if err != nil {
				s.logf(3, "Stream frame length decode error: %v", err)
				frameErr = err
				return false
			}
			if len(buffer) < 8+frameLen {
				break
			}
			frame := append([]byte(nil), buffer[8:8+frameLen]...)
			buffer = buffer[8+frameLen:]
			rinfo, err := s.client.codec.decodeStreamFrame(frame)
			if err != nil {
				s.logf(3, "Stream frame decode error: %v", err)
				frameErr = err
				return false
			}
			if !yield(rinfo) {
				return false
			}
		}
		return true
	})
	if err != nil {
		return err
	}
	return frameErr
}

func (c *client) probeFullDuplexMode() bool {
	conn, reader, err := c.streamHTTPConnectionTimeout(5 * time.Second)
	if err != nil {
		c.logf(3, "[PROBE] full failed: %v", err)
		return false
	}
	defer conn.Close()

	mark := "__roger_probe__full_go"
	frame := c.codec.encodeStreamFrame(map[string][]byte{"CMD": []byte("PROBE"), "MARK": []byte(mark), "MODE": []byte("full")})
	if err := sendHTTPChunk(conn, frame); err != nil {
		return false
	}
	if err := finishHTTPChunks(conn); err != nil {
		return false
	}
	status, headers, err := readFullDuplexResponseHeaders(reader)
	if err != nil || status < 200 || status >= 300 {
		return false
	}
	var ok bool
	probeSession := &session{client: c}
	_ = probeSession.iterFullDuplexFrames(reader, headers, func(rinfo map[string][]byte) bool {
		ok = string(rinfo["STATUS"]) == "OK"
		return false
	})
	return ok
}

func (c *client) probeHTTP2StreamMode() bool {
	pr, pw := io.Pipe()
	defer pr.Close()
	defer pw.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := c.newRequest(http.MethodPost, c.tunnelURL(), pr)
	if err != nil {
		return false
	}
	req = req.WithContext(ctx)
	c.applyHeaders(req)
	req.Header.Set("Content-Type", "application/octet-stream")
	respCh := make(chan *http.Response, 1)
	errCh := make(chan error, 1)
	go func() {
		resp, err := c.httpClient.Do(req)
		if err != nil {
			select {
			case errCh <- err:
			case <-ctx.Done():
			}
			return
		}
		select {
		case respCh <- resp:
		case <-ctx.Done():
			_ = resp.Body.Close()
		}
	}()
	frame := c.codec.encodeStreamFrame(map[string][]byte{"CMD": []byte("PROBE"), "MARK": []byte("__roger_probe__h2_go"), "MODE": []byte("h2")})
	writeCh := make(chan error, 1)
	go func() {
		_, err := pw.Write(frame)
		if err == nil {
			err = pw.Close()
		}
		writeCh <- err
	}()
	select {
	case err := <-writeCh:
		if err != nil {
			_ = pw.Close()
			return false
		}
	case <-ctx.Done():
		_ = pw.CloseWithError(ctx.Err())
		return false
	}

	select {
	case err := <-errCh:
		c.logf(3, "[PROBE] h2 failed: %v", err)
		return false
	case resp := <-respCh:
		defer resp.Body.Close()
		if resp.ProtoMajor != 2 || resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return false
		}
		readCh := make(chan map[string][]byte, 1)
		go func() {
			reader := bufio.NewReader(resp.Body)
			rinfo, err := c.codec.readStreamFrame(reader)
			if err == nil {
				readCh <- rinfo
			} else {
				readCh <- nil
			}
		}()
		select {
		case rinfo := <-readCh:
			return rinfo != nil && string(rinfo["STATUS"]) == "OK"
		case <-ctx.Done():
			_ = resp.Body.Close()
			return false
		}
	case <-ctx.Done():
		_ = pr.CloseWithError(ctx.Err())
		return false
	}
}

func (c *client) h3Client() (*http.Client, *http3.Transport) {
	transport := &http3.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: c.cfg.skipTLSVerify,
			NextProtos:         []string{"h3"},
		},
	}
	return &http.Client{
		Timeout:   0,
		Transport: transport,
	}, transport
}

func (c *client) probeHTTP3StreamMode() bool {
	pr, pw := io.Pipe()
	defer pr.Close()
	defer pw.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := c.newRequest(http.MethodPost, c.tunnelURL(), pr)
	if err != nil {
		return false
	}
	req = req.WithContext(ctx)
	c.applyHeaders(req)
	req.Header.Set("Content-Type", "application/octet-stream")
	respCh := make(chan *http.Response, 1)
	errCh := make(chan error, 1)
	h3Client, h3Transport := c.h3Client()
	defer h3Transport.Close()
	go func() {
		resp, err := h3Client.Do(req)
		if err != nil {
			select {
			case errCh <- err:
			case <-ctx.Done():
			}
			return
		}
		select {
		case respCh <- resp:
		case <-ctx.Done():
			_ = resp.Body.Close()
		}
	}()
	frame := c.codec.encodeStreamFrame(map[string][]byte{"CMD": []byte("PROBE"), "MARK": []byte("__roger_probe__h3_go"), "MODE": []byte("h3")})
	writeCh := make(chan error, 1)
	go func() {
		_, err := pw.Write(frame)
		if err == nil {
			err = pw.Close()
		}
		writeCh <- err
	}()
	select {
	case err := <-writeCh:
		if err != nil {
			_ = pw.Close()
			return false
		}
	case <-ctx.Done():
		_ = pw.CloseWithError(ctx.Err())
		return false
	}

	select {
	case err := <-errCh:
		c.logf(3, "[PROBE] h3 failed: %v", err)
		return false
	case resp := <-respCh:
		defer resp.Body.Close()
		if resp.ProtoMajor != 3 || resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return false
		}
		readCh := make(chan map[string][]byte, 1)
		go func() {
			reader := bufio.NewReader(resp.Body)
			rinfo, err := c.codec.readStreamFrame(reader)
			if err == nil {
				readCh <- rinfo
			} else {
				readCh <- nil
			}
		}()
		select {
		case rinfo := <-readCh:
			return rinfo != nil && string(rinfo["STATUS"]) == "OK"
		case <-ctx.Done():
			_ = resp.Body.Close()
			return false
		}
	case <-ctx.Done():
		_ = pr.CloseWithError(ctx.Err())
		return false
	}
}

func (s *session) fullDuplexUpload(conn net.Conn, sendMu *sync.Mutex, remoteClosed <-chan struct{}, uploadDone chan<- struct{}, gracefulDisconnect chan<- struct{}) {
	defer close(uploadDone)
	localEOF := false
	if s.cmd == "UDP" {
		s.fullDuplexUDPUpload(conn, sendMu)
		disconnectErr := s.sendFullDuplexFrame(conn, sendMu, map[string][]byte{"CMD": []byte("DISCONNECT"), "MARK": []byte(s.mark)})
		finishErr := finishHTTPChunks(conn)
		if disconnectErr == nil && finishErr == nil {
			close(gracefulDisconnect)
		}
		return
	}

	buf := make([]byte, s.currentReadBuf())
	for {
		if len(buf) != s.currentReadBuf() {
			buf = make([]byte, s.currentReadBuf())
		}
		n, err := s.readLocal(buf)
		if n > 0 {
			data := append([]byte(nil), buf[:n]...)
			if err := s.sendFullDuplexFrame(conn, sendMu, map[string][]byte{"CMD": []byte("DATA"), "MARK": []byte(s.mark), "DATA": data}); err != nil {
				break
			}
			s.requestCount++
			s.recordTune(len(data), 0, 0)
			s.logf(2, "[%s:%d] [%s] No.%d >>>> [%d byte]", s.target, s.port, s.mark, s.requestCount, len(data))
		}
		if err != nil {
			if s.sendFullDuplexFrame(conn, sendMu, map[string][]byte{"CMD": []byte("SHUT_WR"), "MARK": []byte(s.mark)}) == nil {
				s.halfMu.Lock()
				s.localEOF = true
				s.halfMu.Unlock()
				localEOF = true
			}
			break
		}
	}

	if localEOF {
		timer := time.NewTimer(tcpDrainTimeout)
		defer timer.Stop()
		select {
		case <-s.closed:
			_ = finishHTTPChunks(conn)
			return
		case <-remoteClosed:
			// Continue with an in-band DISCONNECT after every queued DATA and
			// SHUT_WR frame has been written to this stream.
		case <-timer.C:
		}
	}

	var disconnectErr error
	if !s.isClosed() {
		disconnectErr = s.sendFullDuplexFrame(conn, sendMu, map[string][]byte{"CMD": []byte("DISCONNECT"), "MARK": []byte(s.mark)})
	}
	finishErr := finishHTTPChunks(conn)
	if disconnectErr == nil && finishErr == nil && !s.isClosed() {
		close(gracefulDisconnect)
	}
}

func (s *session) fullDuplexUDPUpload(conn net.Conn, sendMu *sync.Mutex) {
	buf := make([]byte, 65535)
	for {
		_ = s.udpConn.SetReadDeadline(time.Now().Add(time.Second))
		n, addr, err := s.udpConn.ReadFromUDP(buf)
		if err != nil {
			if s.isClosed() || errors.Is(err, net.ErrClosed) {
				return
			}
			if s.udpIdleExpired() {
				return
			}
			continue
		}
		datagram, err := parseSocksUDPDatagram(buf[:n])
		if err != nil {
			log.Printf("[UDP] dropping malformed SOCKS5 UDP packet: %v", err)
			continue
		}
		if !s.acceptUDPSource(addr) {
			log.Printf("[UDP] dropping packet from non-client address %s", addr.String())
			continue
		}
		if !s.prepareUDPDestination(&datagram) {
			continue
		}
		s.touchUDPActivity()
		for _, frag := range fragmentUDP(datagram.payload, s.client.cfg.udpFragSize) {
			info := map[string][]byte{
				"CMD":  []byte("DATA"),
				"MARK": []byte(s.mark),
				"IP":   []byte(datagram.host),
				"PORT": []byte(strconv.Itoa(datagram.port)),
				"DATA": frag.data,
			}
			if frag.meta != nil {
				info["UDPFRAG"] = frag.meta
			}
			if err := s.sendFullDuplexFrame(conn, sendMu, info); err != nil {
				return
			}
		}
		s.requestCount++
		s.recordTune(len(datagram.payload), 0, 0)
		s.logf(2, "[%s:%d] [%s] No.%d >>>> [%d byte]", s.target, s.port, s.mark, s.requestCount, len(datagram.payload))
	}
}

func (s *session) httpStreamUpload(w io.WriteCloser, sendMu *sync.Mutex, remoteClosed <-chan struct{}, uploadDone chan<- struct{}, gracefulDisconnect chan<- struct{}) {
	graceful := false
	defer func() {
		closeErr := w.Close()
		if graceful && closeErr == nil && !s.isClosed() {
			close(gracefulDisconnect)
		}
		close(uploadDone)
	}()
	localEOF := false
	if s.cmd == "UDP" {
		s.http2StreamUDPUpload(w, sendMu)
		graceful = s.sendHTTP2StreamFrame(w, sendMu, map[string][]byte{"CMD": []byte("DISCONNECT"), "MARK": []byte(s.mark)}) == nil
		return
	}

	buf := make([]byte, s.currentReadBuf())
	for {
		if len(buf) != s.currentReadBuf() {
			buf = make([]byte, s.currentReadBuf())
		}
		n, err := s.readLocal(buf)
		if n > 0 {
			data := append([]byte(nil), buf[:n]...)
			if err := s.sendHTTP2StreamFrame(w, sendMu, map[string][]byte{"CMD": []byte("DATA"), "MARK": []byte(s.mark), "DATA": data}); err != nil {
				return
			}
			s.requestCount++
			s.recordTune(len(data), 0, 0)
			s.logf(2, "[%s:%d] [%s] No.%d >>>> [%d byte]", s.target, s.port, s.mark, s.requestCount, len(data))
		}
		if err != nil {
			if s.sendHTTP2StreamFrame(w, sendMu, map[string][]byte{"CMD": []byte("SHUT_WR"), "MARK": []byte(s.mark)}) == nil {
				s.halfMu.Lock()
				s.localEOF = true
				s.halfMu.Unlock()
				localEOF = true
			}
			break
		}
	}

	if localEOF {
		timer := time.NewTimer(tcpDrainTimeout)
		defer timer.Stop()
		select {
		case <-s.closed:
			return
		case <-remoteClosed:
			// Continue with an in-band DISCONNECT after every queued DATA and
			// SHUT_WR frame has been written to this stream.
		case <-timer.C:
		}
	}

	if !s.isClosed() {
		graceful = s.sendHTTP2StreamFrame(w, sendMu, map[string][]byte{"CMD": []byte("DISCONNECT"), "MARK": []byte(s.mark)}) == nil
	}
}

func (s *session) http2StreamUDPUpload(w io.Writer, sendMu *sync.Mutex) {
	buf := make([]byte, 65535)
	for {
		_ = s.udpConn.SetReadDeadline(time.Now().Add(time.Second))
		n, addr, err := s.udpConn.ReadFromUDP(buf)
		if err != nil {
			if s.isClosed() || errors.Is(err, net.ErrClosed) {
				return
			}
			if s.udpIdleExpired() {
				return
			}
			continue
		}
		datagram, err := parseSocksUDPDatagram(buf[:n])
		if err != nil {
			log.Printf("[UDP] dropping malformed SOCKS5 UDP packet: %v", err)
			continue
		}
		if !s.acceptUDPSource(addr) {
			log.Printf("[UDP] dropping packet from non-client address %s", addr.String())
			continue
		}
		if !s.prepareUDPDestination(&datagram) {
			continue
		}
		s.touchUDPActivity()
		for _, frag := range fragmentUDP(datagram.payload, s.client.cfg.udpFragSize) {
			info := map[string][]byte{
				"CMD":  []byte("DATA"),
				"MARK": []byte(s.mark),
				"IP":   []byte(datagram.host),
				"PORT": []byte(strconv.Itoa(datagram.port)),
				"DATA": frag.data,
			}
			if frag.meta != nil {
				info["UDPFRAG"] = frag.meta
			}
			if err := s.sendHTTP2StreamFrame(w, sendMu, info); err != nil {
				return
			}
		}
		s.requestCount++
		s.recordTune(len(datagram.payload), 0, 0)
		s.logf(2, "[%s:%d] [%s] No.%d >>>> [%d byte]", s.target, s.port, s.mark, s.requestCount, len(datagram.payload))
	}
}

func (s *session) fullDuplexExchange() bool {
	conn, reader, err := s.client.streamHTTPConnectionTimeout(fullDuplexSetupTimeout)
	if err != nil {
		log.Printf("[FULL-DUPLEX] %v", err)
		s.close()
		return false
	}
	defer conn.Close()

	sendMu := &sync.Mutex{}
	if err := s.sendFullDuplexFrame(conn, sendMu, map[string][]byte{"CMD": []byte("DUPLEX"), "MARK": []byte(s.mark)}); err != nil {
		s.close()
		return false
	}

	status, headers, err := readFullDuplexResponseHeaders(reader)
	if err != nil || status < 200 || status >= 300 {
		log.Printf("[FULL-DUPLEX] response status/read failed: status=%d err=%v", status, err)
		s.close()
		return false
	}
	// The setup deadline covers dialing, TLS, and response headers. Streaming
	// traffic is long-lived, so clear it once the server accepts the exchange.
	_ = conn.SetDeadline(time.Time{})

	remoteClosed := make(chan struct{})
	var remoteOnce sync.Once
	uploadDone := make(chan struct{})
	gracefulDisconnect := make(chan struct{})
	go s.fullDuplexUpload(conn, sendMu, remoteClosed, uploadDone, gracefulDisconnect)

	// Writing the final request chunk does not mean the server has consumed all
	// preceding stream frames. Give the response reader a bounded grace period
	// before forcing the connection closed, otherwise a slower request consumer
	// can lose the final queued DATA frames.
	readDone := make(chan struct{})
	go closeFullDuplexAfterDrain(conn, uploadDone, readDone, tcpDrainTimeout)

	succeeded := false
	err = s.iterFullDuplexFrames(reader, headers, func(rinfo map[string][]byte) bool {
		if s.isClosed() {
			return false
		}
		succeeded = true
		if s.client.cfg.halfClose && string(rinfo["CMD"]) == "SHUT_WR" {
			remoteOnce.Do(func() { close(remoteClosed) })
		}
		return s.handleDownlinkInfo(rinfo)
	})
	close(readDone)
	remoteOnce.Do(func() { close(remoteClosed) })
	uploadFinished := waitForStreamUpload(uploadDone, tcpDrainTimeout)
	graceful := false
	select {
	case <-gracefulDisconnect:
		graceful = true
	default:
	}
	if err != nil && !s.isClosed() && !graceful {
		log.Printf("[FULL-DUPLEX] %v", err)
	}

	if !s.isClosed() {
		if uploadFinished && graceful && err == nil {
			s.closeLocalOnly()
		} else {
			s.close()
		}
	}
	return succeeded
}

func (s *session) http2StreamExchange() bool {
	pr, pw := io.Pipe()
	defer pr.Close()
	defer pw.Close()
	ctx, cancel := s.context()
	defer cancel()
	req, err := s.client.newRequest(http.MethodPost, s.client.tunnelURL(), pr)
	if err != nil {
		log.Printf("[H2] %v", err)
		s.close()
		return false
	}
	req = req.WithContext(ctx)
	s.client.applyHeaders(req)
	req.Header.Set("Content-Type", "application/octet-stream")

	respCh := make(chan *http.Response, 1)
	errCh := make(chan error, 1)
	go func() {
		resp, err := s.client.httpClient.Do(req)
		if err != nil {
			select {
			case errCh <- err:
			case <-ctx.Done():
			}
			return
		}
		select {
		case respCh <- resp:
		case <-ctx.Done():
			_ = resp.Body.Close()
		}
	}()

	sendMu := &sync.Mutex{}
	var resp *http.Response
	writeCh := make(chan error, 1)
	go func() {
		writeCh <- s.sendHTTP2StreamFrame(pw, sendMu, map[string][]byte{"CMD": []byte("DUPLEX"), "MARK": []byte(s.mark)})
	}()
	wroteSetup := false
	setupTimer := time.NewTimer(10 * time.Second)
	defer setupTimer.Stop()
	for !wroteSetup || resp == nil {
		select {
		case err := <-writeCh:
			if err != nil {
				_ = pw.Close()
				s.close()
				return false
			}
			wroteSetup = true
		case err := <-errCh:
			log.Printf("[H2] request failed: %v", err)
			_ = pw.Close()
			s.close()
			return false
		case resp = <-respCh:
		case <-setupTimer.C:
			log.Printf("[H2] response timeout")
			_ = pw.CloseWithError(context.DeadlineExceeded)
			s.close()
			return false
		case <-ctx.Done():
			_ = pw.CloseWithError(ctx.Err())
			s.close()
			return false
		}
	}
	defer resp.Body.Close()
	if resp.ProtoMajor != 2 || resp.StatusCode < 200 || resp.StatusCode >= 300 {
		log.Printf("[H2] response status/proto failed: %s %s", resp.Proto, resp.Status)
		_ = pw.Close()
		s.close()
		return false
	}

	remoteClosed := make(chan struct{})
	var remoteOnce sync.Once
	uploadDone := make(chan struct{})
	gracefulDisconnect := make(chan struct{})
	go s.httpStreamUpload(pw, sendMu, remoteClosed, uploadDone, gracefulDisconnect)

	readDone := make(chan struct{})
	go abortStreamAfterDrain(uploadDone, readDone, tcpDrainTimeout, func() {
		cancel()
		_ = resp.Body.Close()
	})

	succeeded := false
	var readErr error
	reader := bufio.NewReader(resp.Body)
	for {
		rinfo, err := s.client.codec.readStreamFrame(reader)
		if err != nil {
			readErr = err
			if !s.isClosed() && !errors.Is(err, io.EOF) {
				log.Printf("[H2] %v", err)
			}
			break
		}
		if s.isClosed() {
			break
		}
		succeeded = true
		if s.client.cfg.halfClose && string(rinfo["CMD"]) == "SHUT_WR" {
			remoteOnce.Do(func() { close(remoteClosed) })
		}
		if !s.handleDownlinkInfo(rinfo) {
			break
		}
	}
	close(readDone)
	remoteOnce.Do(func() { close(remoteClosed) })
	uploadFinished := waitForStreamUpload(uploadDone, tcpDrainTimeout)
	graceful := false
	select {
	case <-gracefulDisconnect:
		graceful = true
	default:
	}
	if !s.isClosed() {
		if uploadFinished && graceful && (readErr == nil || errors.Is(readErr, io.EOF)) {
			s.closeLocalOnly()
		} else {
			s.close()
		}
	}
	return succeeded
}

func (s *session) http3StreamExchange() bool {
	pr, pw := io.Pipe()
	defer pr.Close()
	defer pw.Close()
	ctx, cancel := s.context()
	defer cancel()
	req, err := s.client.newRequest(http.MethodPost, s.client.tunnelURL(), pr)
	if err != nil {
		log.Printf("[H3] %v", err)
		s.close()
		return false
	}
	req = req.WithContext(ctx)
	s.client.applyHeaders(req)
	req.Header.Set("Content-Type", "application/octet-stream")

	h3Client, h3Transport := s.client.h3Client()
	defer h3Transport.Close()
	respCh := make(chan *http.Response, 1)
	errCh := make(chan error, 1)
	go func() {
		resp, err := h3Client.Do(req)
		if err != nil {
			select {
			case errCh <- err:
			case <-ctx.Done():
			}
			return
		}
		select {
		case respCh <- resp:
		case <-ctx.Done():
			_ = resp.Body.Close()
		}
	}()

	sendMu := &sync.Mutex{}
	var resp *http.Response
	writeCh := make(chan error, 1)
	go func() {
		writeCh <- s.sendHTTP3StreamFrame(pw, sendMu, map[string][]byte{"CMD": []byte("DUPLEX"), "MARK": []byte(s.mark)})
	}()
	wroteSetup := false
	setupTimer := time.NewTimer(10 * time.Second)
	defer setupTimer.Stop()
	for !wroteSetup || resp == nil {
		select {
		case err := <-writeCh:
			if err != nil {
				_ = pw.Close()
				s.close()
				return false
			}
			wroteSetup = true
		case err := <-errCh:
			log.Printf("[H3] request failed: %v", err)
			_ = pw.Close()
			s.close()
			return false
		case resp = <-respCh:
		case <-setupTimer.C:
			log.Printf("[H3] response timeout")
			_ = pw.CloseWithError(context.DeadlineExceeded)
			s.close()
			return false
		case <-ctx.Done():
			_ = pw.CloseWithError(ctx.Err())
			s.close()
			return false
		}
	}
	defer resp.Body.Close()
	if resp.ProtoMajor != 3 || resp.StatusCode < 200 || resp.StatusCode >= 300 {
		log.Printf("[H3] response status/proto failed: %s %s", resp.Proto, resp.Status)
		_ = pw.Close()
		s.close()
		return false
	}

	remoteClosed := make(chan struct{})
	var remoteOnce sync.Once
	uploadDone := make(chan struct{})
	gracefulDisconnect := make(chan struct{})
	go s.httpStreamUpload(pw, sendMu, remoteClosed, uploadDone, gracefulDisconnect)

	readDone := make(chan struct{})
	go abortStreamAfterDrain(uploadDone, readDone, tcpDrainTimeout, func() {
		cancel()
		_ = resp.Body.Close()
	})

	succeeded := false
	var readErr error
	reader := bufio.NewReader(resp.Body)
	for {
		rinfo, err := s.client.codec.readStreamFrame(reader)
		if err != nil {
			readErr = err
			if !s.isClosed() && !errors.Is(err, io.EOF) {
				log.Printf("[H3] %v", err)
			}
			break
		}
		if s.isClosed() {
			break
		}
		succeeded = true
		if s.client.cfg.halfClose && string(rinfo["CMD"]) == "SHUT_WR" {
			remoteOnce.Do(func() { close(remoteClosed) })
		}
		if !s.handleDownlinkInfo(rinfo) {
			break
		}
	}
	close(readDone)
	remoteOnce.Do(func() { close(remoteClosed) })
	uploadFinished := waitForStreamUpload(uploadDone, tcpDrainTimeout)
	graceful := false
	select {
	case <-gracefulDisconnect:
		graceful = true
	default:
	}
	if !s.isClosed() {
		if uploadFinished && graceful && (readErr == nil || errors.Is(readErr, io.EOF)) {
			s.closeLocalOnly()
		} else {
			s.close()
		}
	}
	return succeeded
}

func (s *session) halfComplete() bool {
	s.halfMu.Lock()
	defer s.halfMu.Unlock()
	return s.localEOF && s.remoteEOF
}
