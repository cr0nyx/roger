package main

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/quic-go/quic-go/http3"
)

var (
	DATA           = 1
	CMD            = 2
	MARK           = 3
	STATUS         = 4
	ERROR          = 5
	IP             = 6
	PORT           = 7
	REDIRECTURL    = 8
	FORCEREDIRECT  = 9
	UDPFRAG        = 10
	DATACOMP       = 11
	READBUFOPT     = 12
	MAXREADOPT     = 13
	UDPFRAGOPT     = 14
	HALFCLOSEOPT   = 15
	CLIENTCOMPOPT  = 16
	SERVERCOMPOPT  = 17
	CLIENTLIMITOPT = 18
	SERVERLIMITOPT = 19
	UDPTIMEOUTOPT  = 20
	MODEOPT        = 21
	MODES          = 22

	en     = []byte("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/")
	de     = []byte("BASE64 CHARSLIST")
	en_map = make(map[byte]byte)
	de_map = make(map[byte]byte)

	roger_hello = []byte("Roger says, 'All seems fine'")

	sessions          = make(map[string]*session)
	settings          = make(map[string]sessionSettings)
	setupReservations = make(map[string]*setupReservation)

	lock sync.Mutex
)

const (
	MAX_RAW_DATA_SIZE            = 1024 * 1024
	MAX_STREAM_FRAME_SIZE        = 2 * 1024 * 1024
	MAX_HTTP_BODY_SIZE           = 3 * 1024 * 1024
	MAX_REDIRECT_BODY_SIZE       = 4 * 1024 * 1024
	MAX_READ_BUFFER_SIZE         = 1024 * 1024
	MAX_READ_SIZE                = 1024 * 1024
	MAX_UDP_FRAGMENT_SIZE        = 65507
	MAX_TCP_WRITE_QUEUE_SIZE     = 6 * 1024 * 1024
	MAX_TCP_WRITE_QUEUE_ITEMS    = 100
	UDP_REASSEMBLY_TTL           = 30 * time.Second
	MAX_UDP_REASSEMBLY           = 64
	MAX_UDP_REASSEMBLY_FRAGMENTS = 4096
	MIN_UDP_FRAGMENT_SIZE        = (MAX_UDP_FRAGMENT_SIZE + MAX_UDP_REASSEMBLY_FRAGMENTS - 1) / MAX_UDP_REASSEMBLY_FRAGMENTS
	TCP_SESSION_IDLE_TIME        = TCP_IDLE_TIMEOUT * time.Second
	MAX_SERVER_SESSION_CAP       = MAX_SERVER_SESSIONS
	SETUP_RESERVATION_TIMEOUT    = 30 * time.Second
)

var (
	errFullDuplexDisconnect = errors.New("full-duplex disconnect")
	sessionDrainTimeout     = 5 * time.Second
)

func readLimited(r io.Reader, limit int64) ([]byte, error) {
	var out bytes.Buffer
	n, err := io.CopyN(&out, r, limit+1)
	if err != nil && err != io.EOF {
		return nil, err
	}
	if n > limit {
		return nil, fmt.Errorf("body exceeds %d bytes", limit)
	}
	return out.Bytes(), nil
}

type sessionSettings struct {
	readbuf     int
	maxread     int
	udpfrag     int
	halfClose   bool
	serverComp  string
	serverLimit int
	udpTimeout  int
	mode        string
}

func defaultSettings() sessionSettings {
	return sessionSettings{
		readbuf:     READBUF,
		maxread:     MAXREADSIZE,
		udpfrag:     UDPFRAGSIZE,
		halfClose:   HALF_CLOSE_MODE,
		serverComp:  "optimal",
		serverLimit: 1024,
		udpTimeout:  UDP_IDLE_TIMEOUT,
		mode:        "classic",
	}
}

func intSetting(info map[int][]byte, key int, fallback int) int {
	value := strings.TrimSpace(string(info[key]))
	if value == "" {
		return fallback
	}
	parsed := 0
	_, err := fmt.Sscanf(value, "%d", &parsed)
	if err != nil || parsed <= 0 {
		return fallback
	}
	return parsed
}

func boundedIntSetting(info map[int][]byte, key int, fallback, maximum int) int {
	value := intSetting(info, key, fallback)
	if value > maximum {
		return fallback
	}
	return value
}

func udpFragmentSetting(info map[int][]byte, key int, fallback int) int {
	value := intSetting(info, key, fallback)
	if value < MIN_UDP_FRAGMENT_SIZE || value > MAX_UDP_FRAGMENT_SIZE {
		return fallback
	}
	return value
}

func normalizeSessionSettings(value sessionSettings) sessionSettings {
	if value.readbuf > value.maxread {
		value.readbuf = value.maxread
	}
	if value.udpfrag > UDPMAXSIZE {
		value.udpfrag = UDPMAXSIZE
	}
	return value
}

func boolSetting(info map[int][]byte, key int, fallback bool) bool {
	value := strings.ToLower(strings.TrimSpace(string(info[key])))
	if value == "" {
		return fallback
	}
	return value == "1" || value == "true"
}

func compressionSetting(info map[int][]byte, key int, fallback string) string {
	value := strings.ToLower(strings.TrimSpace(string(info[key])))
	if value == "dynamic" || value == "optimal" || value == "smart" {
		return value
	}
	return fallback
}

func settingsFromInfo(info map[int][]byte) sessionSettings {
	defaults := defaultSettings()
	return normalizeSessionSettings(sessionSettings{
		readbuf:     boundedIntSetting(info, READBUFOPT, defaults.readbuf, MAX_READ_BUFFER_SIZE),
		maxread:     boundedIntSetting(info, MAXREADOPT, defaults.maxread, MAX_READ_SIZE),
		udpfrag:     udpFragmentSetting(info, UDPFRAGOPT, defaults.udpfrag),
		halfClose:   boolSetting(info, HALFCLOSEOPT, defaults.halfClose),
		serverComp:  compressionSetting(info, SERVERCOMPOPT, defaults.serverComp),
		serverLimit: boundedIntSetting(info, SERVERLIMITOPT, defaults.serverLimit, MAX_RAW_DATA_SIZE),
		udpTimeout:  intSetting(info, UDPTIMEOUTOPT, defaults.udpTimeout),
		mode:        modeSetting(info, MODEOPT, defaults.mode),
	})
}

func modeSetting(info map[int][]byte, key int, fallback string) string {
	value := strings.ToLower(strings.TrimSpace(string(info[key])))
	if value == "classic" || value == "half" || value == "full" || value == "h2" || value == "h3" {
		return value
	}
	return fallback
}

func getSettings(mark string) sessionSettings {
	lock.Lock()
	defer lock.Unlock()
	sessSettings, ok := settings[mark]
	if ok {
		return sessSettings
	}
	return defaultSettings()
}

func setSettings(mark string, sessSettings sessionSettings) bool {
	lock.Lock()
	defer lock.Unlock()
	settings[mark] = sessSettings
	return true
}

func infoHasSettings(info map[int][]byte) bool {
	for _, key := range []int{READBUFOPT, MAXREADOPT, UDPFRAGOPT, HALFCLOSEOPT, SERVERCOMPOPT, SERVERLIMITOPT, UDPTIMEOUTOPT, MODEOPT} {
		if _, ok := info[key]; ok {
			return true
		}
	}
	return false
}

func sessionSettingsFromRequest(mark string, info map[int][]byte) sessionSettings {
	if infoHasSettings(info) {
		return settingsFromInfo(info)
	}
	return getSettings(mark)
}

func updateSettingsFromInfo(current sessionSettings, info map[int][]byte) sessionSettings {
	updated := current
	if _, ok := info[READBUFOPT]; ok {
		updated.readbuf = boundedIntSetting(info, READBUFOPT, updated.readbuf, MAX_READ_BUFFER_SIZE)
	}
	if _, ok := info[MAXREADOPT]; ok {
		updated.maxread = boundedIntSetting(info, MAXREADOPT, updated.maxread, MAX_READ_SIZE)
	}
	if _, ok := info[UDPFRAGOPT]; ok {
		updated.udpfrag = udpFragmentSetting(info, UDPFRAGOPT, updated.udpfrag)
	}
	if _, ok := info[HALFCLOSEOPT]; ok {
		updated.halfClose = boolSetting(info, HALFCLOSEOPT, updated.halfClose)
	}
	if _, ok := info[SERVERCOMPOPT]; ok {
		updated.serverComp = compressionSetting(info, SERVERCOMPOPT, updated.serverComp)
	}
	if _, ok := info[SERVERLIMITOPT]; ok {
		updated.serverLimit = boundedIntSetting(info, SERVERLIMITOPT, updated.serverLimit, MAX_RAW_DATA_SIZE)
	}
	if _, ok := info[UDPTIMEOUTOPT]; ok {
		updated.udpTimeout = intSetting(info, UDPTIMEOUTOPT, updated.udpTimeout)
	}
	if _, ok := info[MODEOPT]; ok {
		updated.mode = modeSetting(info, MODEOPT, updated.mode)
	}
	return normalizeSessionSettings(updated)
}

func updateSessionSettings(mark string, info map[int][]byte) bool {
	lock.Lock()
	defer lock.Unlock()
	if sess, ok := sessions[mark]; ok {
		settings[mark] = sess.UpdateSettings(info)
		return true
	}
	if sessSettings, ok := settings[mark]; ok {
		settings[mark] = updateSettingsFromInfo(sessSettings, info)
		return true
	}
	return false
}

type udpReassembly struct {
	count   int
	total   int
	size    int
	created time.Time
	chunks  map[int][]byte
}

type udpFragment struct {
	meta []byte
	data []byte
}

func udpFragmentPayload(data []byte, udpFragSize int) []udpFragment {
	if udpFragSize < MIN_UDP_FRAGMENT_SIZE {
		udpFragSize = MIN_UDP_FRAGMENT_SIZE
	}
	if len(data) <= udpFragSize {
		return []udpFragment{{meta: nil, data: data}}
	}
	count := (len(data) + udpFragSize - 1) / udpFragSize
	if count < 1 {
		count = 1
	}
	id := rand.Uint32()
	fragments := make([]udpFragment, 0, count)
	for i := 0; i < count; i++ {
		start := i * udpFragSize
		end := start + udpFragSize
		if end > len(data) {
			end = len(data)
		}
		meta := make([]byte, 12)
		binary.BigEndian.PutUint32(meta[0:4], id)
		binary.BigEndian.PutUint16(meta[4:6], uint16(i))
		binary.BigEndian.PutUint16(meta[6:8], uint16(count))
		binary.BigEndian.PutUint32(meta[8:12], uint32(len(data)))
		fragments = append(fragments, udpFragment{meta: meta, data: data[start:end]})
	}
	return fragments
}

func udpReassembleFragment(buffers map[uint32]*udpReassembly, data []byte, meta []byte) ([]byte, bool) {
	now := time.Now()
	for id, entry := range buffers {
		if now.Sub(entry.created) > UDP_REASSEMBLY_TTL {
			delete(buffers, id)
		}
	}
	if len(meta) == 0 {
		return data, true
	}
	if len(meta) != 12 {
		return nil, false
	}
	id := binary.BigEndian.Uint32(meta[0:4])
	index := int(binary.BigEndian.Uint16(meta[4:6]))
	count := int(binary.BigEndian.Uint16(meta[6:8]))
	total := int(binary.BigEndian.Uint32(meta[8:12]))
	if count < 1 || count > MAX_UDP_REASSEMBLY_FRAGMENTS || index >= count || total > UDPMAXSIZE || len(data) > total || len(data) > UDPMAXSIZE {
		return nil, false
	}
	if count > 1 && len(data) == 0 {
		return nil, false
	}
	entry := buffers[id]
	if entry == nil {
		if len(buffers) >= MAX_UDP_REASSEMBLY {
			return nil, false
		}
		entry = &udpReassembly{count: count, total: total, created: now, chunks: make(map[int][]byte)}
		buffers[id] = entry
	}
	if entry.count != count || entry.total != total {
		delete(buffers, id)
		return nil, false
	}
	chunk := make([]byte, len(data))
	copy(chunk, data)
	if old, ok := entry.chunks[index]; ok {
		entry.size -= len(old)
	}
	entry.size += len(chunk)
	if entry.size > total || entry.size > UDPMAXSIZE {
		delete(buffers, id)
		return nil, false
	}
	entry.chunks[index] = chunk
	if len(entry.chunks) != count {
		return nil, false
	}
	assembled := make([]byte, 0, total)
	for i := 0; i < count; i++ {
		assembled = append(assembled, entry.chunks[i]...)
	}
	delete(buffers, id)
	if len(assembled) != total {
		return nil, false
	}
	return assembled, true
}

func zip(tomap map[byte]byte, a []byte, b []byte) {
	size := len(a)
	for i := 0; i < size; i++ {
		tomap[a[i]] = b[i]
	}
}

func base64decode(data []byte) ([]byte, error) {
	size := len(data)
	out := make([]byte, size)
	for i := 0; i < size; i++ {
		n := de_map[data[i]]
		if n == 0 {
			out[i] = data[i]
		} else {
			out[i] = n
		}
	}
	return base64.StdEncoding.DecodeString(string(out))
}

func base64decodeCompact(data []byte) ([]byte, error) {
	size := len(data)
	out := make([]byte, size)
	for i := 0; i < size; i++ {
		n := de_map[data[i]]
		if n == 0 {
			out[i] = data[i]
		} else {
			out[i] = n
		}
	}
	for len(out)%4 != 0 {
		out = append(out, '=')
	}
	return base64.StdEncoding.DecodeString(string(out))
}

func base64encode(rawdata []byte) []byte {
	data := []byte(base64.StdEncoding.EncodeToString(rawdata))
	size := len(data)
	out := make([]byte, size)
	for i := 0; i < size; i++ {
		n := en_map[data[i]]
		if n == 0 {
			out[i] = data[i]
		} else {
			out[i] = n
		}
	}
	return out
}

func blv_decode(data []byte) (map[int][]byte, error) {
	info := make(map[int][]byte)
	in := bytes.NewReader(data)
	var b_byte byte
	var l_int32 int32

	for true {
		err := binary.Read(in, binary.BigEndian, &b_byte)
		if err != nil {
			break
		}
		if err := binary.Read(in, binary.BigEndian, &l_int32); err != nil {
			return nil, fmt.Errorf("truncated BLV length")
		}
		b := int(b_byte)
		l := int(l_int32) - BLV_L_OFFSET
		if l < 0 {
			return nil, fmt.Errorf("invalid BLV length")
		}
		if l > in.Len() {
			return nil, fmt.Errorf("truncated BLV value")
		}

		v := make([]byte, l)
		if _, err := io.ReadFull(in, v); err != nil {
			return nil, fmt.Errorf("truncated BLV value")
		}
		info[b] = v
	}
	if data, ok := info[DATA]; ok {
		if _, compressed := info[DATACOMP]; compressed {
			if out, err := zlibDecompress(data); err == nil {
				info[DATA] = out
			} else {
				return nil, fmt.Errorf("invalid compressed DATA")
			}
		}
	}
	return info, nil
}

func randbyte() []byte {
	min := 5
	max := 20
	length := rand.Intn(max-min-1) + 1
	data := make([]byte, length)
	rand.Read(data)
	return data
}

func blv_encode(info map[int][]byte, compressionMode string, optimalLimit int) []byte {
	info[0] = randbyte()
	info[39] = randbyte()

	data := bytes.NewBuffer([]byte{})
	dataCompressed := false
	for b, v := range info {
		if b == DATACOMP {
			continue
		}
		if b == DATA && shouldCompressData(compressionMode, v, optimalLimit) {
			v = zlibCompress(v, compressionLevel(compressionMode, len(v)))
			dataCompressed = true
		}
		l := len(v)
		binary.Write(data, binary.BigEndian, byte(b))
		binary.Write(data, binary.BigEndian, int32(l)+BLV_L_OFFSET)
		binary.Write(data, binary.BigEndian, v)
	}
	if dataCompressed {
		v := []byte("1")
		binary.Write(data, binary.BigEndian, byte(DATACOMP))
		binary.Write(data, binary.BigEndian, int32(len(v))+BLV_L_OFFSET)
		binary.Write(data, binary.BigEndian, v)
	}
	return data.Bytes()
}

func blv_encode_compact(info map[int][]byte, compressionMode string, optimalLimit int) []byte {
	data := bytes.NewBuffer([]byte{})
	dataCompressed := false
	for b, v := range info {
		if b == DATACOMP || len(v) == 0 {
			continue
		}
		if b == DATA && shouldCompressData(compressionMode, v, optimalLimit) {
			v = zlibCompress(v, compressionLevel(compressionMode, len(v)))
			dataCompressed = true
		}
		binary.Write(data, binary.BigEndian, byte(b))
		binary.Write(data, binary.BigEndian, int32(len(v))+BLV_L_OFFSET)
		binary.Write(data, binary.BigEndian, v)
	}
	if dataCompressed {
		v := []byte("1")
		binary.Write(data, binary.BigEndian, byte(DATACOMP))
		binary.Write(data, binary.BigEndian, int32(len(v))+BLV_L_OFFSET)
		binary.Write(data, binary.BigEndian, v)
	}
	return data.Bytes()
}

func redirectModeAllowed(info map[int][]byte) bool {
	mode := strings.ToLower(strings.TrimSpace(string(info[MODEOPT])))
	return mode == "" || mode == "classic"
}

func writeClassicInfo(w http.ResponseWriter, info map[int][]byte, statusCode int) {
	w.WriteHeader(statusCode)
	data := blv_encode(info, "optimal", 1024)
	_, _ = w.Write(base64encode(data))
}

func responseSettings(mark string) sessionSettings {
	if sess := getSession(mark); sess != nil {
		return sess.Settings()
	}
	return getSettings(mark)
}

func failInfo(cmd string, mark string, err error) map[int][]byte {
	msg := "unknown error"
	if err != nil && err.Error() != "" {
		msg = err.Error()
	}
	log.Printf("[%s] [%s] FAIL: %s", cmd, mark, msg)
	return map[int][]byte{
		STATUS: []byte("FAIL"),
		ERROR:  []byte(msg),
	}
}

func failInfoText(cmd string, mark string, msg string) map[int][]byte {
	if msg == "" {
		msg = "unknown error"
	}
	log.Printf("[%s] [%s] FAIL: %s", cmd, mark, msg)
	return map[int][]byte{
		STATUS: []byte("FAIL"),
		ERROR:  []byte(msg),
	}
}

func isLocalRedirectURL(rawURL string) bool {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	hostIPs, err := net.LookupIP(parsed.Hostname())
	if err != nil {
		return false
	}
	localAddrs, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, hostIP := range hostIPs {
		if hostIP.IsLoopback() {
			return true
		}
		for _, localAddr := range localAddrs {
			localIP, _, err := net.ParseCIDR(localAddr.String())
			if err == nil && localIP.Equal(hostIP) {
				return true
			}
		}
	}
	return false
}

func relayClassicRequest(w http.ResponseWriter, r *http.Request, info map[int][]byte, head, tail []byte) bool {
	mark := string(info[MARK])
	if !redirectModeAllowed(info) {
		writeClassicInfo(w, failInfoText("REDIRECT", mark, "Redirection is supported in classic mode only"), HTTPCODE)
		return true
	}

	redirectURL := string(info[REDIRECTURL])
	forceRedirect := strings.EqualFold(string(info[FORCEREDIRECT]), "TRUE")
	if !forceRedirect && isLocalRedirectURL(redirectURL) {
		return false
	}
	delete(info, REDIRECTURL)
	delete(info, FORCEREDIRECT)
	encoded := base64encode(blv_encode(info, "optimal", 1024))
	body := make([]byte, 0, len(head)+len(encoded)+len(tail))
	body = append(body, head...)
	body = append(body, encoded...)
	body = append(body, tail...)

	req, err := http.NewRequestWithContext(r.Context(), r.Method, redirectURL, bytes.NewReader(body))
	if err != nil {
		writeClassicInfo(w, failInfo("REDIRECT", mark, err), HTTPCODE)
		return true
	}
	for key, values := range r.Header {
		switch strings.ToLower(key) {
		case "connection", "content-length", "host", "keep-alive", "proxy-connection", "te", "trailer", "transfer-encoding", "upgrade":
			continue
		}
		for _, value := range values {
			req.Header.Add(key, value)
		}
	}
	req.Header.Set("Content-Length", fmt.Sprintf("%d", len(body)))

	client := &http.Client{Timeout: 30 * time.Second}
	response, err := client.Do(req)
	if err != nil {
		writeClassicInfo(w, failInfo("REDIRECT", mark, err), HTTPCODE)
		return true
	}
	defer response.Body.Close()
	responseBody, err := readLimited(response.Body, MAX_REDIRECT_BODY_SIZE)
	if err != nil {
		writeClassicInfo(w, failInfo("REDIRECT", mark, err), HTTPCODE)
		return true
	}
	for key, values := range response.Header {
		switch strings.ToLower(key) {
		case "connection", "content-length", "keep-alive", "proxy-connection", "te", "trailer", "transfer-encoding", "upgrade":
			continue
		}
		for _, value := range values {
			w.Header().Add(key, value)
		}
	}
	w.WriteHeader(response.StatusCode)
	_, _ = w.Write(responseBody)
	return true
}

func compressionLevel(mode string, dataLen int) int {
	if mode == "optimal" || mode == "smart" {
		return 1
	}
	if dataLen <= 8192 {
		return 1
	}
	if dataLen <= 65536 {
		return 3
	}
	return 6
}

func byteEntropy(data []byte) float64 {
	if len(data) == 0 {
		return 0
	}
	var counts [256]int
	for _, b := range data {
		counts[b]++
	}
	entropy := 0.0
	dataLenFloat := float64(len(data))
	for _, count := range counts {
		if count == 0 {
			continue
		}
		probability := float64(count) / dataLenFloat
		entropy -= probability * math.Log2(probability)
	}
	return entropy
}

func shouldCompressData(mode string, data []byte, optimalLimit int) bool {
	if mode == "smart" {
		if len(data) <= 1024 {
			return false
		}
		return byteEntropy(data) < 7.5
	}
	if len(data) <= optimalLimit {
		return false
	}
	return mode == "optimal" || mode == "dynamic"
}

func zlibCompress(data []byte, level int) []byte {
	var out bytes.Buffer
	writer, err := zlib.NewWriterLevel(&out, level)
	if err != nil {
		return data
	}
	_, _ = writer.Write(data)
	_ = writer.Close()
	return out.Bytes()
}

func zlibDecompress(data []byte) ([]byte, error) {
	reader, err := zlib.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	return readLimited(reader, MAX_RAW_DATA_SIZE)
}

func newSession(conn net.Conn, tcp bool, sessSettings sessionSettings) *session {
	sess := &session{
		conn:         conn,
		buf:          new(bytes.Buffer),
		input:        make(chan sessionInput, 100),
		done:         make(chan struct{}),
		tcp:          tcp,
		dst:          "",
		src:          "",
		uOpen:        false,
		udpin:        make(map[uint32]*udpReassembly),
		settings:     sessSettings,
		lastActivity: time.Now(),
	}

	go func() {
		for {
			sessionSettings := sess.Settings()
			if sess.tcp {
				readSize := sessionSettings.readbuf
				for {
					sess.bufMu.Lock()
					remaining := sessionSettings.maxread - sess.buf.Len()
					sess.bufMu.Unlock()
					if remaining > 0 {
						if readSize > remaining {
							readSize = remaining
						}
						break
					}
					select {
					case <-sess.done:
						return
					case <-time.After(10 * time.Millisecond):
					}
				}

				buf := make([]byte, readSize)
				n, err := sess.conn.Read(buf)
				if err != nil {
					if err == io.EOF {
						sess.mu.Lock()
						sess.remoteWriteClosed = true
						sess.mu.Unlock()
						return
					}
					sess.Close()
					return
				}
				sess.Touch()
				sess.bufMu.Lock()
				sess.buf.Write(buf[:n])
				sess.bufMu.Unlock()
			} else {
				if time.Since(sess.LastActivity()) > time.Duration(sessionSettings.udpTimeout)*time.Second {
					sess.Close()
					return
				}
				udpBuf := make([]byte, 65497)
				sess.conn.(*net.UDPConn).SetReadDeadline(time.Now().Add(500 * time.Millisecond))
				n, clientAddr, err := sess.conn.(*net.UDPConn).ReadFromUDP(udpBuf)
				if err != nil {
					if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
						continue
					}
					sess.Close()
					return
				}
				for {
					sess.bufMu.Lock()
					full := len(sess.udpbuf) > 0 && sess.buf.Len() > sessionSettings.maxread
					sess.bufMu.Unlock()
					if !full {
						break
					}
					select {
					case <-sess.done:
						return
					case <-time.After(10 * time.Millisecond):
					}
				}
				sess.bufMu.Lock()
				sess.Touch()
				for _, fragment := range udpFragmentPayload(udpBuf[:n], sessionSettings.udpfrag) {
					packet := make([]byte, len(fragment.data))
					copy(packet, fragment.data)
					meta := make([]byte, len(fragment.meta))
					copy(meta, fragment.meta)
					sess.udpbuf = append(sess.udpbuf, udpPacket{data: packet, meta: meta, addr: clientAddr.String()})
					sess.buf.Write(packet)
				}
				sess.bufMu.Unlock()
			}
		}
	}()

	go func() {
		for {
			select {
			case <-sess.done:
				return
			case input := <-sess.input:
				if input.closeAfter {
					sess.Close()
					return
				}
				if sess.tcp {
					if input.shutdownWrite {
						sess.Touch()
						sess.mu.Lock()
						if sess.closed || sess.localWriteClosed {
							sess.mu.Unlock()
							continue
						}
						sess.localWriteClosed = true
						sess.mu.Unlock()

						tcpConn, ok := sess.conn.(*net.TCPConn)
						if !ok {
							sess.Close()
							return
						}
						if err := tcpConn.CloseWrite(); err != nil {
							sess.Close()
							return
						}
						continue
					}
					err := writeAll(sess.conn, input.data)
					sess.releaseTCPWrite(len(input.data))
					if err != nil {
						sess.Close()
						return
					}
					sess.Touch()
					continue
				}

				if !sess.uOpen {
					continue
				}

				addr, err := net.ResolveUDPAddr("udp", input.dst)
				if err != nil {
					sess.Close()
					return
				}
				sess.Touch()
				packet, complete := udpReassembleFragment(sess.udpin, input.data, input.udpmeta)
				if !complete {
					continue
				}
				_, err = sess.conn.(*net.UDPConn).WriteToUDP(packet, addr)
				if err != nil {
					sess.Close()
					return
				}
			}
		}
	}()
	return sess
}

type setupReservation struct {
	key       string
	createdAt time.Time
	ctx       context.Context
	cancel    context.CancelFunc
	done      chan struct{}
	once      sync.Once
}

type session struct {
	conn                net.Conn
	listener            net.Listener
	buf                 *bytes.Buffer
	bufMu               sync.Mutex
	udpbuf              []udpPacket
	udpin               map[uint32]*udpReassembly
	input               chan sessionInput
	done                chan struct{}
	once                sync.Once
	mu                  sync.Mutex
	closed              bool
	localWriteClosed    bool
	remoteWriteClosed   bool
	remoteWriteNotified bool
	client              string
	tcp                 bool
	dst                 string
	src                 string
	uOpen               bool
	settings            sessionSettings
	lastActivity        time.Time
	setupKey            string
	boundHost           string
	boundPort           string
	pendingWriteBytes   int
	pendingWriteItems   int
}

type sessionInput struct {
	data          []byte
	udpmeta       []byte
	dst           string
	shutdownWrite bool
	closeAfter    bool
}

type udpPacket struct {
	data []byte
	meta []byte
	addr string
}

func getSession(mark string) *session {
	lock.Lock()
	sess := sessions[mark]
	lock.Unlock()
	if sess != nil {
		sess.Touch()
	}
	return sess
}

func deleteSessionIfCurrent(mark string, expected *session) {
	lock.Lock()
	if sessions[mark] == expected {
		delete(sessions, mark)
		delete(settings, mark)
	}
	lock.Unlock()
}

func deleteSession(mark string) {
	lock.Lock()
	delete(sessions, mark)
	delete(settings, mark)
	lock.Unlock()
}

func closeSession(mark string, sess *session) {
	if sess != nil {
		sess.Close()
		deleteSessionIfCurrent(mark, sess)
		return
	}
	deleteSession(mark)
}

func setupFingerprint(command, address string, sessSettings sessionSettings) string {
	return fmt.Sprintf("%s|%s|%d|%d|%d|%t|%s|%d|%d|%s", command, address,
		sessSettings.readbuf, sessSettings.maxread, sessSettings.udpfrag,
		sessSettings.halfClose, sessSettings.serverComp, sessSettings.serverLimit,
		sessSettings.udpTimeout, sessSettings.mode)
}

func existingSetup(mark, key string) (*session, bool) {
	lock.Lock()
	defer lock.Unlock()
	sess := sessions[mark]
	if sess == nil {
		return nil, false
	}
	return sess, sess.setupKey == key
}

func beginSetupReservation(mark, key string) (*session, *setupReservation, bool, string) {
	lock.Lock()
	defer lock.Unlock()
	if sess := sessions[mark]; sess != nil {
		if sess.setupKey == key {
			return sess, nil, false, ""
		}
		return nil, nil, false, "Session mark already in use"
	}
	if reservation := setupReservations[mark]; reservation != nil {
		if reservation.key == key {
			return nil, reservation, false, ""
		}
		return nil, nil, false, "Session mark already in use"
	}
	if MAX_SERVER_SESSION_CAP <= 0 || len(sessions)+len(setupReservations) >= MAX_SERVER_SESSION_CAP {
		return nil, nil, false, "Server session limit reached"
	}
	ctx, cancel := context.WithTimeout(context.Background(), SETUP_RESERVATION_TIMEOUT)
	reservation := &setupReservation{
		key:       key,
		createdAt: time.Now(),
		ctx:       ctx,
		cancel:    cancel,
		done:      make(chan struct{}),
	}
	setupReservations[mark] = reservation
	return nil, reservation, true, ""
}

func finishSetupReservation(reservation *setupReservation) {
	if reservation == nil {
		return
	}
	reservation.cancel()
	reservation.once.Do(func() { close(reservation.done) })
}

func commitSetupReservation(mark string, reservation *setupReservation, sess *session) bool {
	lock.Lock()
	if reservation == nil || setupReservations[mark] != reservation || sessions[mark] != nil {
		lock.Unlock()
		return false
	}
	delete(setupReservations, mark)
	sessions[mark] = sess
	settings[mark] = sess.settings
	lock.Unlock()
	finishSetupReservation(reservation)
	return true
}

func cancelSetupReservation(mark string, reservation *setupReservation) bool {
	lock.Lock()
	if reservation == nil || setupReservations[mark] != reservation {
		lock.Unlock()
		return false
	}
	delete(setupReservations, mark)
	lock.Unlock()
	finishSetupReservation(reservation)
	return true
}

func waitSetupReservation(ctx context.Context, reservation *setupReservation) bool {
	if reservation == nil {
		return false
	}
	timer := time.NewTimer(SETUP_RESERVATION_TIMEOUT)
	defer timer.Stop()
	select {
	case <-reservation.done:
		return true
	case <-ctx.Done():
		return false
	case <-timer.C:
		return false
	}
}

func disconnectMark(mark string) {
	var sess *session
	var reservation *setupReservation
	lock.Lock()
	sess = sessions[mark]
	reservation = setupReservations[mark]
	delete(sessions, mark)
	delete(settings, mark)
	delete(setupReservations, mark)
	lock.Unlock()
	finishSetupReservation(reservation)
	if sess != nil {
		sess.CloseAfterWrites()
	}
}

func cleanupExpiredSessions(now time.Time) {
	var expired []*session
	var marks []string
	var expiredReservations []*setupReservation
	var reservationMarks []string
	lock.Lock()
	for mark, sess := range sessions {
		if now.Sub(sess.LastActivity()) > TCP_SESSION_IDLE_TIME {
			delete(sessions, mark)
			delete(settings, mark)
			expired = append(expired, sess)
			marks = append(marks, mark)
		}
	}
	for mark, reservation := range setupReservations {
		if now.Sub(reservation.createdAt) > SETUP_RESERVATION_TIMEOUT {
			delete(setupReservations, mark)
			expiredReservations = append(expiredReservations, reservation)
			reservationMarks = append(reservationMarks, mark)
		}
	}
	lock.Unlock()
	for i, sess := range expired {
		log.Printf("[CLEANUP] expiring idle session %s", marks[i])
		sess.Close()
	}
	for i, reservation := range expiredReservations {
		log.Printf("[CLEANUP] expiring pending setup %s", reservationMarks[i])
		finishSetupReservation(reservation)
	}
}

func startSessionCleaner() {
	interval := TCP_SESSION_IDLE_TIME / 2
	if interval < time.Second {
		interval = time.Second
	}
	if interval > time.Minute {
		interval = time.Minute
	}
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for now := range ticker.C {
			cleanupExpiredSessions(now)
		}
	}()
}

func splitAddr(addr string) (string, string, bool) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", "", false
	}
	return host, port, true
}

func writeAll(conn net.Conn, data []byte) error {
	for len(data) > 0 {
		n, err := conn.Write(data)
		if err != nil {
			return err
		}
		if n <= 0 {
			return fmt.Errorf("short write")
		}
		data = data[n:]
	}
	return nil
}

func (sess *session) isClosed() bool {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	return sess.closed
}

func (sess *session) Touch() {
	sess.mu.Lock()
	sess.lastActivity = time.Now()
	sess.mu.Unlock()
}

func (sess *session) LastActivity() time.Time {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	return sess.lastActivity
}

func (sess *session) Settings() sessionSettings {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	return sess.settings
}

func (sess *session) UpdateSettings(info map[int][]byte) sessionSettings {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	sess.settings = updateSettingsFromInfo(sess.settings, info)
	return sess.settings
}

func (sess *session) dropBufferedUDPDataLocked(n int) {
	if n <= 0 || sess.buf.Len() == 0 {
		return
	}
	if n >= sess.buf.Len() {
		sess.buf.Reset()
		return
	}
	_ = sess.buf.Next(n)
}

func (sess *session) reserveTCPWrite(size int) error {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	if sess.closed {
		return fmt.Errorf("conn closed")
	}
	if size < 0 || size > MAX_TCP_WRITE_QUEUE_SIZE-sess.pendingWriteBytes || sess.pendingWriteItems >= MAX_TCP_WRITE_QUEUE_ITEMS {
		return fmt.Errorf("TCP write queue limit exceeded")
	}
	sess.pendingWriteBytes += size
	sess.pendingWriteItems++
	return nil
}

func (sess *session) releaseTCPWrite(size int) {
	sess.mu.Lock()
	sess.pendingWriteBytes -= size
	if sess.pendingWriteBytes < 0 {
		sess.pendingWriteBytes = 0
	}
	if sess.pendingWriteItems > 0 {
		sess.pendingWriteItems--
	}
	sess.mu.Unlock()
}

func (sess *session) WriteTCPContext(ctx context.Context, buf []byte) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := sess.reserveTCPWrite(len(buf)); err != nil {
		return err
	}
	queued := false
	defer func() {
		if !queued {
			sess.releaseTCPWrite(len(buf))
		}
	}()

	select {
	case sess.input <- sessionInput{data: buf}:
		queued = true
		return nil
	case <-sess.done:
		return fmt.Errorf("conn closed")
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (sess *session) WriteTCP(buf []byte) error {
	return sess.WriteTCPContext(context.Background(), buf)
}

func (sess *session) WriteUDP(buf []byte, meta []byte, dst string) error {
	sess.mu.Lock()
	if sess.closed {
		sess.mu.Unlock()
		return fmt.Errorf("conn closed")
	}
	if !sess.uOpen {
		sess.uOpen = true
	}
	sess.mu.Unlock()

	dataCopy := make([]byte, len(buf))
	copy(dataCopy, buf)
	metaCopy := make([]byte, len(meta))
	copy(metaCopy, meta)

	select {
	case sess.input <- sessionInput{data: dataCopy, udpmeta: metaCopy, dst: dst}:
		return nil
	case <-sess.done:
		return fmt.Errorf("conn closed")
	}
}

func (sess *session) ShutdownWrite() error {
	sess.mu.Lock()
	if sess.closed {
		sess.mu.Unlock()
		return fmt.Errorf("conn closed")
	}
	if sess.localWriteClosed {
		sess.mu.Unlock()
		return nil
	}
	sess.mu.Unlock()

	if !sess.tcp {
		return fmt.Errorf("conn does not support write shutdown")
	}

	select {
	case sess.input <- sessionInput{shutdownWrite: true}:
		return nil
	case <-sess.done:
		return fmt.Errorf("conn closed")
	}
}

func (sess *session) Close() {
	sess.once.Do(func() {
		sess.mu.Lock()
		sess.closed = true
		sess.mu.Unlock()

		close(sess.done)
		if sess.listener != nil {
			sess.listener.Close()
		}
		if sess.conn != nil {
			sess.conn.Close()
		}
	})
}

func (sess *session) CloseAfterWrites() {
	sess.mu.Lock()
	if sess.closed {
		sess.mu.Unlock()
		return
	}
	sess.mu.Unlock()

	// Preserve queued-write ordering, but never let a blocked peer retain a
	// detached session forever after DISCONNECT.
	go func() {
		timer := time.NewTimer(sessionDrainTimeout)
		defer timer.Stop()

		select {
		case sess.input <- sessionInput{closeAfter: true}:
		case <-sess.done:
			return
		case <-timer.C:
			sess.Close()
			return
		}

		select {
		case <-sess.done:
		case <-timer.C:
			sess.Close()
		}
	}()
}

func writeStreamFrame(w http.ResponseWriter, sess *session, info map[int][]byte) error {
	sessionSettings := sess.Settings()
	data := blv_encode_compact(info, sessionSettings.serverComp, sessionSettings.serverLimit)
	encoded := base64encode(data)
	encoded = []byte(strings.TrimRight(string(encoded), "="))
	_, err := fmt.Fprintf(w, "%08x", len(encoded))
	if err != nil {
		return err
	}
	_, err = w.Write(encoded)
	if flusher, ok := w.(http.Flusher); ok {
		flusher.Flush()
	}
	return err
}

func readStreamFrame(r io.Reader) (map[int][]byte, error) {
	header := make([]byte, 8)
	if _, err := io.ReadFull(r, header); err != nil {
		return nil, err
	}
	frameLen := 0
	if _, err := fmt.Sscanf(string(header), "%08x", &frameLen); err != nil {
		return nil, err
	}
	if frameLen < 0 || frameLen > MAX_STREAM_FRAME_SIZE {
		return nil, fmt.Errorf("invalid stream frame length")
	}
	payload := make([]byte, frameLen)
	if _, err := io.ReadFull(r, payload); err != nil {
		return nil, err
	}
	raw, err := base64decodeCompact(payload)
	if err != nil {
		return nil, err
	}
	return blv_decode(raw)
}

func applyUplinkFrame(sess *session, info map[int][]byte) error {
	cmd := string(info[CMD])
	switch cmd {
	case "HEARTBEAT":
		return nil
	case "UPDATE_SETTINGS":
		sess.UpdateSettings(info)
		return nil
	case "DATA":
		if sess.tcp {
			return sess.WriteTCP(info[DATA])
		}
		ip := string(info[IP])
		port := string(info[PORT])
		dst := net.JoinHostPort(ip, port)
		sess.mu.Lock()
		sess.dst = dst
		sess.mu.Unlock()
		return sess.WriteUDP(info[DATA], info[UDPFRAG], dst)
	case "SHUT_WR":
		if !sess.tcp {
			return nil
		}
		return sess.ShutdownWrite()
	case "DISCONNECT":
		sess.CloseAfterWrites()
		return errFullDuplexDisconnect
	}
	return nil
}

func handleFullDuplex(w http.ResponseWriter, r *http.Request, reader io.Reader, first map[int][]byte) {
	_ = http.NewResponseController(w).EnableFullDuplex()
	if len(first[REDIRECTURL]) > 0 {
		probeSession := &session{settings: defaultSettings()}
		_ = writeStreamFrame(w, probeSession, map[int][]byte{
			STATUS: []byte("FAIL"),
			ERROR:  []byte("Redirection is supported in classic mode only"),
		})
		return
	}
	mark := string(first[MARK])
	if string(first[CMD]) == "PROBE" {
		probeSettings := sessionSettingsFromRequest(mark, first)
		probeSession := &session{settings: probeSettings}
		rinfo := map[int][]byte{STATUS: []byte("OK")}
		if err := writeStreamFrame(w, probeSession, rinfo); err == nil {
			if flusher, ok := w.(http.Flusher); ok {
				flusher.Flush()
			}
		}
		return
	}

	sess := getSession(mark)
	if sess == nil {
		return
	}
	abnormalExit := true
	defer func() {
		if abnormalExit {
			closeSession(mark, sess)
		}
	}()

	if flusher, ok := w.(http.Flusher); ok {
		flusher.Flush()
	}

	uplinkResult := make(chan error, 1)
	go func() {
		for {
			info, err := readStreamFrame(reader)
			if err != nil {
				uplinkResult <- err
				return
			}
			if err := applyUplinkFrame(sess, info); err != nil {
				uplinkResult <- err
				return
			}
		}
	}()

	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	lastHeartbeat := time.Now()
	heartbeatInterval := 5 * time.Second
	uplinkResultCh := (<-chan error)(uplinkResult)
	for {
		select {
		case <-r.Context().Done():
			return
		case <-sess.done:
			deleteSessionIfCurrent(mark, sess)
			abnormalExit = false
			return
		case err := <-uplinkResultCh:
			uplinkResultCh = nil
			if !errors.Is(err, errFullDuplexDisconnect) {
				return
			}
		case <-ticker.C:
			sess.Touch()
			frame := map[int][]byte{STATUS: []byte("OK")}
			sent := false
			sess.bufMu.Lock()
			if sess.tcp {
				if sess.buf.Len() > 0 {
					data := make([]byte, sess.buf.Len())
					copy(data, sess.buf.Bytes())
					sess.buf.Reset()
					frame[CMD] = []byte("DATA")
					frame[DATA] = data
					sent = true
				}
			} else if len(sess.udpbuf) > 0 {
				packet := sess.udpbuf[0]
				sess.udpbuf = sess.udpbuf[1:]
				sess.dropBufferedUDPDataLocked(len(packet.data))
				frame[CMD] = []byte("DATA")
				frame[DATA] = packet.data
				if len(packet.meta) > 0 {
					frame[UDPFRAG] = packet.meta
				}
				if host, port, ok := splitAddr(packet.addr); ok {
					frame[IP] = []byte(host)
					frame[PORT] = []byte(port)
				}
				sent = true
			}
			sess.bufMu.Unlock()
			if !sent {
				sess.mu.Lock()
				remoteWriteClosed := sess.tcp && sess.remoteWriteClosed
				remoteWriteNotified := sess.remoteWriteNotified
				closed := sess.closed
				halfClose := sess.settings.halfClose
				if remoteWriteClosed && halfClose && !remoteWriteNotified {
					sess.remoteWriteNotified = true
				}
				sess.mu.Unlock()
				if remoteWriteClosed && halfClose && !remoteWriteNotified {
					frame[CMD] = []byte("SHUT_WR")
					sent = true
				} else if remoteWriteClosed && !halfClose || closed {
					closeSession(mark, sess)
					abnormalExit = false
					return
				}
			}
			if !sent {
				if time.Since(lastHeartbeat) < heartbeatInterval {
					continue
				}
				frame[CMD] = []byte("HEARTBEAT")
				lastHeartbeat = time.Now()
			}
			if err := writeStreamFrame(w, sess, frame); err != nil {
				return
			}
		}
	}
}

func handleDownlink(w http.ResponseWriter, r *http.Request, mark string) {
	sess := getSession(mark)
	if sess == nil {
		info := map[int][]byte{STATUS: []byte("FAIL"), ERROR: []byte("Session is closed")}
		data := blv_encode(info, defaultSettings().serverComp, defaultSettings().serverLimit)
		fmt.Fprintf(w, "%s", base64encode(data))
		return
	}

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Connection", "Keep-Alive")
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	lastHeartbeat := time.Now()
	heartbeatInterval := 5 * time.Second
	for {
		select {
		case <-r.Context().Done():
			return
		case <-sess.done:
			return
		case <-ticker.C:
			sess.Touch()
			frame := map[int][]byte{STATUS: []byte("OK")}
			sent := false
			sess.bufMu.Lock()
			if sess.tcp {
				if sess.buf.Len() > 0 {
					data := make([]byte, sess.buf.Len())
					copy(data, sess.buf.Bytes())
					sess.buf.Reset()
					frame[CMD] = []byte("DATA")
					frame[DATA] = data
					sent = true
				}
			} else if len(sess.udpbuf) > 0 {
				packet := sess.udpbuf[0]
				sess.udpbuf = sess.udpbuf[1:]
				sess.dropBufferedUDPDataLocked(len(packet.data))
				frame[CMD] = []byte("DATA")
				frame[DATA] = packet.data
				if len(packet.meta) > 0 {
					frame[UDPFRAG] = packet.meta
				}
				if host, port, ok := splitAddr(packet.addr); ok {
					frame[IP] = []byte(host)
					frame[PORT] = []byte(port)
				}
				sent = true
			}
			sess.bufMu.Unlock()
			if !sent {
				sess.mu.Lock()
				remoteWriteClosed := sess.tcp && sess.remoteWriteClosed
				remoteWriteNotified := sess.remoteWriteNotified
				closed := sess.closed
				halfClose := sess.settings.halfClose
				if remoteWriteClosed && halfClose && !remoteWriteNotified {
					sess.remoteWriteNotified = true
				}
				sess.mu.Unlock()
				if remoteWriteClosed && halfClose && !remoteWriteNotified {
					frame[CMD] = []byte("SHUT_WR")
					sent = true
				} else if remoteWriteClosed && !halfClose {
					return
				} else if closed {
					return
				}
			}
			if !sent {
				if time.Since(lastHeartbeat) < heartbeatInterval {
					continue
				}
				frame[CMD] = []byte("HEARTBEAT")
				lastHeartbeat = time.Now()
			}
			if err := writeStreamFrame(w, sess, frame); err != nil {
				return
			}
		}
	}
}

func roger(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()

	reader := bufio.NewReader(r.Body)
	if header, err := reader.Peek(8); err == nil {
		frameLen := 0
		if _, err := fmt.Sscanf(string(header), "%08x", &frameLen); err == nil && frameLen >= 0 && frameLen <= MAX_STREAM_FRAME_SIZE {
			if payload, err := reader.Peek(8 + frameLen); err == nil {
				raw, err := base64decodeCompact(payload[8:])
				if err == nil {
					first, err := blv_decode(raw)
					if err == nil {
						firstCmd := string(first[CMD])
						if firstCmd == "DUPLEX" || firstCmd == "PROBE" {
							reader.Discard(8 + frameLen)
							handleFullDuplex(w, r, reader, first)
							return
						}
					}
				}
			}
		}
	}

	data, err := readLimited(reader, MAX_HTTP_BODY_SIZE)
	if err != nil {
		writeClassicInfo(w, failInfo("REQUEST", "", err), HTTPCODE)
		return
	}

	var requestDataHead, requestDataTail []byte

	if USE_REQUEST_TEMPLATE == 1 && len(data) > 0 {
		if len(data) < START_INDEX+END_INDEX {
			writeClassicInfo(w, failInfoText("REQUEST_TEMPLATE", "", "Invalid request template body"), HTTPCODE)
			return
		}
		requestDataHead = append([]byte(nil), data[:START_INDEX]...)
		requestDataTail = append([]byte(nil), data[len(data)-END_INDEX:]...)
		data = data[START_INDEX:]
		data = data[:len(data)-END_INDEX]
	}

	out, err := base64decode(data)
	if err == nil && len(out) != 0 {
		info, err := blv_decode(out)
		if err != nil {
			w.WriteHeader(HTTPCODE)
			hello, _ := base64decode(roger_hello)
			fmt.Fprintf(w, "%s", hello)
			return
		}
		if len(info[REDIRECTURL]) > 0 {
			if relayClassicRequest(w, r, info, requestDataHead, requestDataTail) {
				return
			}
		}
		w.WriteHeader(HTTPCODE)
		rinfo := make(map[int][]byte)

		cmd := string(info[CMD])
		mark := string(info[MARK])
		switch cmd {
		case "CAPS":
			rinfo[STATUS] = []byte("OK")
			rinfo[MODES] = []byte("classic,half,full,h2,h3")
		case "PROBE":
			rinfo[STATUS] = []byte("OK")
		case "UPDATE_SETTINGS":
			if updateSessionSettings(mark, info) {
				rinfo[STATUS] = []byte("OK")
			} else {
				rinfo = failInfoText(cmd, mark, "Session is closed")
			}
		case "CONNECT":
			ip := string(info[IP])
			portText := string(info[PORT])
			targetAddr := net.JoinHostPort(ip, portText)
			sessSettings := sessionSettingsFromRequest(mark, info)
			setupKey := setupFingerprint(cmd, targetAddr, sessSettings)
			cleanupExpiredSessions(time.Now())
			existing, reservation, owner, admissionError := beginSetupReservation(mark, setupKey)
			if admissionError != "" {
				rinfo = failInfoText(cmd, mark, admissionError)
				break
			}
			if existing != nil {
				existing.Touch()
				rinfo[STATUS] = []byte("OK")
				break
			}
			if !owner {
				if !waitSetupReservation(r.Context(), reservation) {
					rinfo = failInfoText(cmd, mark, "Session setup wait cancelled")
					break
				}
				if replay, identical := existingSetup(mark, setupKey); replay != nil && identical {
					replay.Touch()
					rinfo[STATUS] = []byte("OK")
				} else {
					rinfo = failInfoText(cmd, mark, "Session setup failed")
				}
				break
			}
			dialer := net.Dialer{Timeout: 3 * time.Second}
			conn, err := dialer.DialContext(reservation.ctx, "tcp", targetAddr)
			if err != nil {
				cancelSetupReservation(mark, reservation)
				rinfo = failInfo(cmd, mark, err)
				break
			}
			sess := newSession(conn, true, sessSettings)
			sess.setupKey = setupKey
			if !commitSetupReservation(mark, reservation, sess) {
				sess.Close()
				rinfo = failInfoText(cmd, mark, "Session setup cancelled")
				break
			}
			rinfo[STATUS] = []byte("OK")
		case "BIND":
			ip := string(info[IP])
			portText := string(info[PORT])
			addr := net.JoinHostPort(ip, portText)
			sessSettings := sessionSettingsFromRequest(mark, info)
			setupKey := setupFingerprint(cmd, addr, sessSettings)
			cleanupExpiredSessions(time.Now())
			existing, reservation, owner, admissionError := beginSetupReservation(mark, setupKey)
			if admissionError != "" {
				rinfo = failInfoText(cmd, mark, admissionError)
				break
			}
			if existing != nil {
				existing.Touch()
				rinfo[STATUS] = []byte("OK")
				rinfo[IP] = []byte(existing.boundHost)
				rinfo[PORT] = []byte(existing.boundPort)
				break
			}
			if !owner {
				if !waitSetupReservation(r.Context(), reservation) {
					rinfo = failInfoText(cmd, mark, "Session setup wait cancelled")
					break
				}
				if replay, identical := existingSetup(mark, setupKey); replay != nil && identical {
					replay.Touch()
					rinfo[STATUS] = []byte("OK")
					rinfo[IP] = []byte(replay.boundHost)
					rinfo[PORT] = []byte(replay.boundPort)
				} else {
					rinfo = failInfoText(cmd, mark, "Session setup failed")
				}
				break
			}

			listenConfig := net.ListenConfig{}
			l, err := listenConfig.Listen(reservation.ctx, "tcp", addr)
			if err != nil {
				cancelSetupReservation(mark, reservation)
				rinfo = failInfo(cmd, mark, err)
				break
			}
			tcpListener, ok := l.(*net.TCPListener)
			if !ok {
				l.Close()
				cancelSetupReservation(mark, reservation)
				rinfo = failInfoText(cmd, mark, "Invalid TCP listener")
				break
			}

			boundHost, boundPort, ok := splitAddr(l.Addr().String())
			if !ok {
				l.Close()
				cancelSetupReservation(mark, reservation)
				rinfo = failInfoText(cmd, mark, "Invalid bind address")
				break
			}

			bindSess := &session{
				listener:     l,
				buf:          new(bytes.Buffer),
				input:        make(chan sessionInput, 100),
				done:         make(chan struct{}),
				tcp:          true,
				udpin:        make(map[uint32]*udpReassembly),
				settings:     sessSettings,
				lastActivity: time.Now(),
				setupKey:     setupKey,
				boundHost:    boundHost,
				boundPort:    boundPort,
			}
			if !commitSetupReservation(mark, reservation, bindSess) {
				bindSess.Close()
				rinfo = failInfoText(cmd, mark, "Session setup cancelled")
				break
			}
			rinfo[STATUS] = []byte("OK")
			rinfo[IP] = []byte(boundHost)
			rinfo[PORT] = []byte(boundPort)

			go func() {
				defer l.Close()
				for {
					if bindSess.isClosed() {
						return
					}
					tcpListener.SetDeadline(time.Now().Add(500 * time.Millisecond))
					conn, err := tcpListener.Accept()
					if err != nil {
						if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
							continue
						}
						return
					}
					lock.Lock()
					current := sessions[mark]
					if current != bindSess || bindSess.closed {
						lock.Unlock()
						conn.Close()
						return
					}
					sess := newSession(conn, true, bindSess.settings)
					sess.client = conn.RemoteAddr().String()
					sess.setupKey = bindSess.setupKey
					sess.boundHost = bindSess.boundHost
					sess.boundPort = bindSess.boundPort
					sessions[mark] = sess
					settings[mark] = sess.settings
					lock.Unlock()
					bindSess.Close()
					return
				}
			}()
		case "UDP":
			ip := string(info[IP])
			portText := string(info[PORT])
			requestedAddr := net.JoinHostPort(ip, portText)
			sessSettings := sessionSettingsFromRequest(mark, info)
			setupKey := setupFingerprint(cmd, requestedAddr, sessSettings)
			cleanupExpiredSessions(time.Now())
			existing, reservation, owner, admissionError := beginSetupReservation(mark, setupKey)
			if admissionError != "" {
				rinfo = failInfoText(cmd, mark, admissionError)
				break
			}
			if existing != nil {
				existing.Touch()
				rinfo[STATUS] = []byte("OK")
				rinfo[IP] = []byte(existing.boundHost)
				rinfo[PORT] = []byte(existing.boundPort)
				break
			}
			if !owner {
				if !waitSetupReservation(r.Context(), reservation) {
					rinfo = failInfoText(cmd, mark, "Session setup wait cancelled")
					break
				}
				if replay, identical := existingSetup(mark, setupKey); replay != nil && identical {
					replay.Touch()
					rinfo[STATUS] = []byte("OK")
					rinfo[IP] = []byte(replay.boundHost)
					rinfo[PORT] = []byte(replay.boundPort)
				} else {
					rinfo = failInfoText(cmd, mark, "Session setup failed")
				}
				break
			}
			listenConfig := net.ListenConfig{}
			packetConn, err := listenConfig.ListenPacket(reservation.ctx, "udp", requestedAddr)
			if err != nil {
				cancelSetupReservation(mark, reservation)
				rinfo = failInfo(cmd, mark, err)
				break
			}
			conn, ok := packetConn.(*net.UDPConn)
			if !ok {
				packetConn.Close()
				cancelSetupReservation(mark, reservation)
				rinfo = failInfoText(cmd, mark, "Invalid UDP listener")
				break
			}
			sess := newSession(conn, false, sessSettings)
			sess.setupKey = setupKey
			host, port, ok := splitAddr(conn.LocalAddr().String())
			if ok {
				sess.boundHost = host
				sess.boundPort = port
			}
			if !commitSetupReservation(mark, reservation, sess) {
				sess.Close()
				rinfo = failInfoText(cmd, mark, "Session setup cancelled")
				break
			}
			if ok {
				rinfo[IP] = []byte(host)
				rinfo[PORT] = []byte(port)
			}
			rinfo[STATUS] = []byte("OK")
		case "CHECK":
			session := getSession(mark)

			rinfo[STATUS] = []byte("OK")
			if session != nil {
				session.mu.Lock()
				client := session.client
				session.mu.Unlock()
				host, port, ok := splitAddr(client)
				if ok {
					rinfo[IP] = []byte(host)
					rinfo[PORT] = []byte(port)
				}
			}
		case "FORWARD":
			sess := getSession(mark)
			if sess != nil {
				data := info[DATA]
				var err error
				if sess.tcp {
					err = sess.WriteTCPContext(r.Context(), data)
				} else {
					ip := string(info[IP])
					port := string(info[PORT])
					dst := net.JoinHostPort(ip, port)
					sess.mu.Lock()
					sess.dst = dst
					sess.mu.Unlock()
					err = sess.WriteUDP(data, info[UDPFRAG], dst)
				}
				if err == nil {
					rinfo[STATUS] = []byte("OK")
				} else {
					rinfo = failInfo(cmd, mark, err)
				}
			} else {
				rinfo = failInfoText(cmd, mark, "Session is closed")
			}

		case "READ":
			sess := getSession(mark)
			if sess != nil {
				rinfo[STATUS] = []byte("OK")
				sess.bufMu.Lock()
				hasData := false
				if sess.tcp {
					if sess.buf.Len() > 0 {
						data := make([]byte, sess.buf.Len())
						copy(data, sess.buf.Bytes())
						rinfo[DATA] = data
						sess.buf.Reset()
						hasData = true
					}
				} else if len(sess.udpbuf) > 0 {
					packet := sess.udpbuf[0]
					sess.udpbuf = sess.udpbuf[1:]
					sess.dropBufferedUDPDataLocked(len(packet.data))
					rinfo[DATA] = packet.data
					if len(packet.meta) > 0 {
						rinfo[UDPFRAG] = packet.meta
					}
					host, port, ok := splitAddr(packet.addr)
					if ok {
						rinfo[IP] = []byte(host)
						rinfo[PORT] = []byte(port)
					}
					hasData = true
				}
				sess.bufMu.Unlock()
				if !hasData {
					sess.mu.Lock()
					remoteWriteClosed := sess.tcp && sess.remoteWriteClosed
					remoteWriteNotified := sess.remoteWriteNotified
					halfClose := sess.settings.halfClose
					if remoteWriteClosed && halfClose && !remoteWriteNotified {
						sess.remoteWriteNotified = true
					}
					closed := sess.closed
					sess.mu.Unlock()
					if remoteWriteClosed && halfClose && !remoteWriteNotified {
						rinfo[CMD] = []byte("SHUT_WR")
					} else if remoteWriteClosed && !halfClose {
						closeSession(mark, sess)
						rinfo = failInfoText(cmd, mark, "Session is closed")
					} else if closed {
						rinfo = failInfoText(cmd, mark, "Session is closed")
					}
				}
			} else {
				rinfo = failInfoText(cmd, mark, "Session is closed")
			}

		case "DOWNLINK":
			handleDownlink(w, r, mark)
			return

		case "SHUT_WR":
			sess := getSession(mark)
			if sess != nil {
				err := sess.ShutdownWrite()
				if err == nil {
					rinfo[STATUS] = []byte("OK")
				} else {
					rinfo = failInfo(cmd, mark, err)
				}
			} else {
				rinfo = failInfoText(cmd, mark, "Session is closed")
			}

		case "DISCONNECT":
			disconnectMark(mark)
			rinfo[STATUS] = []byte("OK")

		default:
			hello, _ := base64decode(roger_hello)
			fmt.Fprintf(w, "%s", hello)
			return
		}

		sessSettings := responseSettings(mark)
		data := blv_encode(rinfo, sessSettings.serverComp, sessSettings.serverLimit)
		fmt.Fprintf(w, "%s", base64encode(data))
	} else {
		w.WriteHeader(HTTPCODE)
		hello, _ := base64decode(roger_hello)
		fmt.Fprintf(w, "%s", hello)
	}

}

func main() {
	if len(os.Args) != 2 && len(os.Args) != 4 {
		return
	}
	zip(en_map, en, de)
	zip(de_map, de, en)
	startSessionCleaner()

	listen_addr := os.Args[1]
	if !strings.ContainsAny(listen_addr, ":") {
		listen_addr = ":" + listen_addr
	}
	http.HandleFunc("/", roger)
	if len(os.Args) == 4 {
		go func() {
			_ = http3.ListenAndServeQUIC(listen_addr, os.Args[2], os.Args[3], nil)
		}()
		http.ListenAndServeTLS(listen_addr, os.Args[2], os.Args[3], nil)
	} else {
		http.ListenAndServe(listen_addr, nil)
	}
}
