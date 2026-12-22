package main

import (
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"testing"
	"time"
)

func TestConfigFileAppliesCommonAndConnectSections(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yml")
	data := []byte(`
common:
  key: from-config
  url:
    - https://one.example/tunnel
  header: ["X-One: 1", "X-Two: 2"]
  request_template: body=ROGERBODY
  max_read_size: 256
  udp_frag_size: 900
connect:
  url:
    - https://two.example/tunnel
  redirect_url:
    - https://relay.example/tunnel
  listen_port: 2080
  force_redirect: true
  verbose: 2
  php_connect_timeout: 1.5
  read_interval: 25
  write_interval: 50
  max_connections: 9
  blacklist: "*.blocked.test"
generate:
  listen_port: 9999
`)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	cfg := defaultConfig()
	if err := applyConfigFile(cfg, path, "connect"); err != nil {
		t.Fatalf("applyConfigFile: %v", err)
	}

	if cfg.key != "from-config" {
		t.Fatalf("key = %q", cfg.key)
	}
	if !reflect.DeepEqual(cfg.urls, []string{"https://two.example/tunnel"}) {
		t.Fatalf("connect URL should override the common URL, got %#v", cfg.urls)
	}
	if !reflect.DeepEqual(cfg.headers, []string{"X-One: 1", "X-Two: 2"}) {
		t.Fatalf("headers = %#v", cfg.headers)
	}
	if cfg.requestTemplate != "body=ROGERBODY" {
		t.Fatalf("request template = %q", cfg.requestTemplate)
	}
	if cfg.maxReadSize != 256*1024 || cfg.udpFragSize != 900 {
		t.Fatalf("sizes maxRead=%d udpFrag=%d", cfg.maxReadSize, cfg.udpFragSize)
	}
	if cfg.port != 2080 || !cfg.forceRedirect {
		t.Fatalf("connect options were not applied: port=%d force=%v", cfg.port, cfg.forceRedirect)
	}
	if cfg.verbose != 2 {
		t.Fatalf("verbose = %d", cfg.verbose)
	}
	if cfg.phpConnectTimeout != 1500*time.Millisecond {
		t.Fatalf("php timeout = %v", cfg.phpConnectTimeout)
	}
	if cfg.readInterval != 25*time.Millisecond || cfg.writeInterval != 50*time.Millisecond {
		t.Fatalf("intervals read=%v write=%v", cfg.readInterval, cfg.writeInterval)
	}
	if cfg.maxConnections != 9 || !reflect.DeepEqual(cfg.blacklist, []string{"*.blocked.test"}) {
		t.Fatalf("limits maxConnections=%d blacklist=%#v", cfg.maxConnections, cfg.blacklist)
	}
}

func TestConfigFileRejectsMultipleTunnelURLsInOneSection(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yml")
	data := []byte(`
connect:
  url:
    - https://one.example/tunnel
    - https://two.example/tunnel
`)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	cfg := defaultConfig()
	if err := applyConfigFile(cfg, path, "connect"); err == nil {
		t.Fatal("multiple tunnel URLs in one config section were accepted")
	}
}

func TestGenerateConfigPreservesQuotedHash(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yml")
	data := []byte(`
common:
  key: "abc#def"
generate:
  outdir: tunnels
  tcp_idle_timeout: 45
  max_server_sessions: 12
`)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	cfg := defaultGenerateConfig()
	if err := applyGenerateConfigFile(cfg, path); err != nil {
		t.Fatalf("applyGenerateConfigFile: %v", err)
	}
	if cfg.key != "abc#def" {
		t.Fatalf("generate key = %q", cfg.key)
	}
	if cfg.tcpIdleTimeout != 45 || cfg.maxServerSessions != 12 {
		t.Fatalf("generate limits timeout=%d sessions=%d", cfg.tcpIdleTimeout, cfg.maxServerSessions)
	}
}

func TestConfigHelpers(t *testing.T) {
	if path, args := parseConfigArg([]string{"--config", "cfg.yml", "-u", "x"}); path != "cfg.yml" || !reflect.DeepEqual(args, []string{"-u", "x"}) {
		t.Fatalf("parseConfigArg long = %q %#v", path, args)
	}
	if path, args := parseConfigArg([]string{"-v", "--config=cfg.yml", "-k", "key"}); path != "cfg.yml" || !reflect.DeepEqual(args, []string{"-v", "-k", "key"}) {
		t.Fatalf("parseConfigArg equals = %q %#v", path, args)
	}
	if got := parseConfigScalar(`"quoted"`); got != "quoted" {
		t.Fatalf("parse quoted scalar = %q", got)
	}
	if got := stripConfigComment(`key: "prefix#suffix" # comment`); got != `key: "prefix#suffix" ` {
		t.Fatalf("quote-aware comment strip = %q", got)
	}
	if got := parseConfigScalar("~"); got != "" {
		t.Fatalf("parse null scalar = %q", got)
	}
	if !validCompressionMode("smart") || validCompressionMode("gzip") {
		t.Fatalf("compression mode validation failed")
	}
	if !validTransportMode("h3") || validTransportMode("half") {
		t.Fatalf("transport mode validation failed")
	}
	if canonicalTransportMode("half") != "half-duplex" || protocolTransportMode("full-duplex") != "full" {
		t.Fatalf("transport canonicalization failed")
	}
	if !proxyCompatibleTransportMode("h2") || proxyCompatibleTransportMode("h3") || proxyCompatibleTransportMode("full-duplex") {
		t.Fatalf("proxy compatibility validation failed")
	}
	if user, pass, err := parseNTLMAuth(`DOMAIN\user:secret`); err != nil || user != `DOMAIN\user` || pass != "secret" {
		t.Fatalf("parse NTLM auth = user=%q pass=%q err=%v", user, pass, err)
	}
	if _, _, err := parseNTLMAuth("missing-separator"); err == nil {
		t.Fatalf("expected malformed NTLM auth to fail")
	}
	if !isMD5Hex("0123456789abcdefABCDEF0123456789") || isMD5Hex("not-md5") {
		t.Fatalf("MD5 hex validation failed")
	}
}

func TestUtilityHelpers(t *testing.T) {
	if !containsMode([]string{"classic", " h2 "}, "h2") {
		t.Fatalf("containsMode should trim entries")
	}
	if !isBlacklisted("Host.Blocked.Test.", []string{"*.blocked.test"}) {
		t.Fatalf("wildcard blacklist should match normalized host")
	}
	if isBlacklisted("allowed.test", []string{"*.blocked.test"}) {
		t.Fatalf("unexpected blacklist match")
	}
	if got := firstBytes([]byte("abcdef"), 3); string(got) != "abc" {
		t.Fatalf("firstBytes = %q", got)
	}
}

func TestMultipleTunnelURLsAreRejected(t *testing.T) {
	if err := validateTunnelURLs([]string{"https://one.example/tunnel"}); err != nil {
		t.Fatalf("single tunnel URL was rejected: %v", err)
	}
	if err := validateTunnelURLs([]string{"https://one.example/tunnel", "https://two.example/tunnel"}); err == nil {
		t.Fatal("multiple tunnel URLs were accepted")
	}
}

func TestKilobyteConversionRejectsOverflowingConfigValues(t *testing.T) {
	maxInt := int(^uint(0) >> 1)
	overflowingKB := maxInt/1024 + 1
	if got := kilobytesToBytes(overflowingKB); got != maxInt {
		t.Fatalf("overflowing KB conversion = %d, want saturation to %d", got, maxInt)
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "overflow.yml")
	value := strconv.Itoa(overflowingKB)
	data := []byte("common:\n  max_read_size: " + value + "\nconnect:\n  read_buff: " + value + "\n  udp_max_size: " + value + "\n")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg := defaultConfig()
	if err := applyConfigFile(cfg, path, "connect"); err != nil {
		t.Fatalf("applyConfigFile: %v", err)
	}
	if cfg.readBuf != maxInt || cfg.maxReadSize != maxInt || cfg.udpMaxSize != maxInt {
		t.Fatalf("overflowing config values wrapped: read=%d maxRead=%d udpMax=%d", cfg.readBuf, cfg.maxReadSize, cfg.udpMaxSize)
	}
	if err := validateClientSizes(cfg); err == nil {
		t.Fatal("overflowing config values passed size validation")
	}
}

func TestClientSizeValidationRejectsUnsafeValues(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*config)
	}{
		{"zero read buffer", func(cfg *config) { cfg.readBuf = 0 }},
		{"oversized read buffer", func(cfg *config) { cfg.readBuf = maxConfiguredReadBuffer + 1 }},
		{"oversized max read", func(cfg *config) { cfg.maxReadSize = maxConfiguredReadSize + 1 }},
		{"read buffer exceeds max read", func(cfg *config) { cfg.readBuf = 8192; cfg.maxReadSize = 4096 }},
		{"UDP fragment count exceeds reassembly limit", func(cfg *config) { cfg.udpFragSize = minConfiguredUDPFragment - 1 }},
		{"oversized UDP fragment", func(cfg *config) { cfg.udpFragSize = maxConfiguredUDPFragment + 1 }},
		{"oversized UDP max", func(cfg *config) { cfg.udpMaxSize = maxConfiguredUDPSize + 1 }},
		{"UDP fragment exceeds max", func(cfg *config) { cfg.udpFragSize = 2048; cfg.udpMaxSize = 1024 }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := defaultConfig()
			tc.mutate(cfg)
			if err := validateClientSizes(cfg); err == nil {
				t.Fatal("expected unsafe size configuration to fail")
			}
		})
	}

	if err := validateClientSizes(defaultConfig()); err != nil {
		t.Fatalf("default size configuration failed: %v", err)
	}
}

func TestEffectiveProxyConfiguredUsesEnvironment(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:8080")
	t.Setenv("NO_PROXY", "")
	cfg := defaultConfig()
	cfg.urls = []string{"http://example.test/tunnel"}

	if !effectiveProxyConfigured(cfg) {
		t.Fatalf("environment proxy should count as an effective proxy")
	}
}
