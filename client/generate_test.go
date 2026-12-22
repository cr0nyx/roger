package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWriteGeneratedKeyUsesOwnerOnlyPermissions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key.txt")
	if err := writeGeneratedKey(path, "first-secret"); err != nil {
		t.Fatalf("write new generated key: %v", err)
	}
	assertGeneratedKey(t, path, "first-secret")

	if err := os.Chmod(path, 0644); err != nil {
		t.Fatalf("make existing key permissive: %v", err)
	}
	if err := writeGeneratedKey(path, "replacement-secret"); err != nil {
		t.Fatalf("replace generated key: %v", err)
	}
	assertGeneratedKey(t, path, "replacement-secret")
}

func assertGeneratedKey(t *testing.T, path, want string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read generated key: %v", err)
	}
	if string(data) != want {
		t.Fatalf("generated key = %q, want %q", data, want)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat generated key: %v", err)
	}
	if got := info.Mode().Perm(); got != 0600 {
		t.Fatalf("generated key permissions = %04o, want 0600", got)
	}
}

func TestGenerateSizeValidationRejectsUnsafeValues(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*generateConfig)
	}{
		{"zero read buffer", func(cfg *generateConfig) { cfg.readBuf = 0 }},
		{"oversized read buffer", func(cfg *generateConfig) { cfg.readBuf = maxConfiguredReadBuffer + 1 }},
		{"zero max read", func(cfg *generateConfig) { cfg.maxReadSize = 0 }},
		{"oversized max read", func(cfg *generateConfig) { cfg.maxReadSize = maxConfiguredReadSize/1024 + 1 }},
		{"read buffer exceeds max read", func(cfg *generateConfig) { cfg.readBuf = 2048; cfg.maxReadSize = 1 }},
		{"UDP fragment count exceeds reassembly limit", func(cfg *generateConfig) { cfg.udpFragSize = minConfiguredUDPFragment - 1 }},
		{"oversized UDP fragment", func(cfg *generateConfig) { cfg.udpFragSize = maxConfiguredUDPFragment + 1 }},
		{"zero UDP max", func(cfg *generateConfig) { cfg.udpMaxSize = 0 }},
		{"oversized UDP max", func(cfg *generateConfig) { cfg.udpMaxSize = maxConfiguredUDPSize/1024 + 1 }},
		{"UDP fragment exceeds max", func(cfg *generateConfig) { cfg.udpFragSize = 2048; cfg.udpMaxSize = 1 }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := defaultGenerateConfig()
			tc.mutate(cfg)
			if err := validateGenerateSizes(cfg); err == nil {
				t.Fatal("expected unsafe generator size configuration to fail")
			}
		})
	}

	if err := validateGenerateSizes(defaultGenerateConfig()); err != nil {
		t.Fatalf("default generator size configuration failed: %v", err)
	}
}
