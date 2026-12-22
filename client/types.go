package main

import (
	"bufio"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const version = "1.1"

const (
	maxConfiguredReadBuffer   = 1024 * 1024
	maxConfiguredReadSize     = 1024 * 1024
	maxConfiguredUDPFragment  = 65507
	maxConfiguredUDPSize      = 1024 * 1024
	maxConfiguredUDPFragments = 4096
	minConfiguredUDPFragment  = (maxConfiguredUDPFragment + maxConfiguredUDPFragments - 1) / maxConfiguredUDPFragments
)

const (
	socksVersion  = 0x05
	socksNoAuth   = 0x00
	socksUserPass = 0x02
	socksNoMethod = 0xff
	socksOK       = 0x00
	socksRefused  = 0x05
)

const (
	hData          = 1
	hCmd           = 2
	hMark          = 3
	hStatus        = 4
	hError         = 5
	hIP            = 6
	hPort          = 7
	hRedirectURL   = 8
	hForceRedirect = 9
	hUDPFrag       = 10
	hDataComp      = 11
	hReadBuf       = 12
	hMaxReadSize   = 13
	hUDPFragSize   = 14
	hHalfClose     = 15
	hClientComp    = 16
	hServerComp    = 17
	hClientOptLim  = 18
	hServerOptLim  = 19
	hUDPTimeout    = 20
	hMode          = 21
	hModes         = 22
)

var headByName = map[string]byte{
	"DATA": hData, "CMD": hCmd, "MARK": hMark, "STATUS": hStatus, "ERROR": hError,
	"IP": hIP, "PORT": hPort, "REDIRECTURL": hRedirectURL, "FORCEREDIRECT": hForceRedirect,
	"UDPFRAG": hUDPFrag, "DATACOMP": hDataComp, "READBUF": hReadBuf, "MAXREADSIZE": hMaxReadSize,
	"UDPFRAGSIZE": hUDPFragSize, "HALFCLOSE": hHalfClose, "CLIENTCOMP": hClientComp,
	"SERVERCOMP": hServerComp, "CLIENTOPTLIMIT": hClientOptLim, "SERVEROPTLIMIT": hServerOptLim,
	"UDPTIMEOUT": hUDPTimeout, "MODE": hMode, "MODES": hModes,
}

var nameByHead = map[byte]string{}

type multiFlag []string

func (m *multiFlag) String() string { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error {
	*m = append(*m, v)
	return nil
}

type countFlag int

func (c *countFlag) String() string   { return strconv.Itoa(int(*c)) }
func (c *countFlag) IsBoolFlag() bool { return true }
func (c *countFlag) Set(string) error {
	(*c)++
	return nil
}

type config struct {
	key                string
	urls               []string
	headers            []string
	listen             string
	port               int
	target             string
	remote             bool
	tunName            string
	tunCIDR            string
	tunMTU             int
	skip               bool
	verbose            int
	localDNS           bool
	readBuf            int
	maxReadSize        int
	udpFragSize        int
	udpMaxSize         int
	udpTimeout         int
	mode               string
	halfClose          bool
	asyncConnect       bool
	phpConnectTimeout  time.Duration
	clientCompression  string
	serverCompression  string
	clientOptimalLimit int
	serverOptimalLimit int
	blacklist          []string
	httpVersion        string
	autoTune           bool
	configPath         string
	ntlmAuth           string
	ntlmUser           string
	ntlmPassword       string
	socksUser          string
	socksHash          string
	proxy              string
	effectiveProxy     bool
	skipTLSVerify      bool
	cookie             string
	forceRedirect      bool
	redirectURLs       []string
	requestTemplate    string
	phpSkipCookie      bool
	syncConnect        bool
	readInterval       time.Duration
	writeInterval      time.Duration
	maxConnections     int
	maxRetry           int
	cutLeft            int
	cutRight           int
	extract            string
}

type generateConfig struct {
	key               string
	outDir            string
	camouflageFile    string
	httpCode          int
	requestTemplate   string
	readBuf           int
	maxReadSize       int
	udpFragSize       int
	udpMaxSize        int
	tcpIdleTimeout    int
	maxServerSessions int
}

type codec struct {
	blvOffset    int32
	mappedBase64 string
	enc          [256]byte
	dec          [256]byte
	cfg          *config
}

type client struct {
	cfg             *config
	codec           *codec
	httpClient      *http.Client
	headers         http.Header
	serverVer       string
	connectionSlots chan struct{}
	lookupIP        func(string) ([]net.IP, error)
}

func (c *client) acquireConnection() {
	c.connectionSlots <- struct{}{}
}

func (c *client) releaseConnection() {
	<-c.connectionSlots
}

type session struct {
	client      *client
	local       net.Conn
	localReader *bufio.Reader
	cmd         string
	mark        string
	target      string
	port        int

	closed       chan struct{}
	closeOnce    sync.Once
	halfMu       sync.Mutex
	localEOF     bool
	remoteEOF    bool
	udpConn      *net.UDPConn
	udpClient    *net.UDPAddr
	udpControlIP net.IP
	udpMu        sync.Mutex
	udpReasm     map[uint32]*udpReasmEntry
	lastUDPUse   time.Time
	activeMode   string
	readBuf      int
	maxReadSize  int
	autoTuneMu   sync.Mutex
	tuneStart    time.Time
	tuneUp       int
	tuneDown     int
	tuneErrors   int
	tuneLastData time.Time
	requestCount int
	replyCount   int
}

type udpReasmEntry struct {
	count   int
	total   uint32
	created time.Time
	size    int
	parts   map[uint16][]byte
}

func init() {
	for k, v := range headByName {
		nameByHead[v] = k
	}
}
