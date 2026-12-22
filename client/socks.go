package main

import (
	"bufio"
	"crypto/md5"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"strings"
	"time"
)

const socksHandshakeTimeout = 10 * time.Second

func (s *session) handleSocks5() error {
	_ = s.local.SetDeadline(time.Now().Add(socksHandshakeTimeout))
	defer s.local.SetDeadline(time.Time{})
	br := bufio.NewReader(s.local)
	s.localReader = br
	ver, err := br.ReadByte()
	if err != nil {
		return err
	}
	if ver != socksVersion {
		return errors.New("only SOCKS5 is supported")
	}
	nmethods, _ := br.ReadByte()
	methods := make([]byte, int(nmethods))
	if nmethods > 0 {
		if _, err := io.ReadFull(br, methods); err != nil {
			return err
		}
	}
	if s.client.cfg.socksUser != "" {
		if !hasSocksMethod(methods, socksUserPass) {
			_, _ = s.local.Write([]byte{socksVersion, socksNoMethod})
			return errors.New("SOCKS5 client does not support username/password authentication")
		}
		if _, err := s.local.Write([]byte{socksVersion, socksUserPass}); err != nil {
			return err
		}
		if err := s.handleSocksAuth(br); err != nil {
			return err
		}
		s.logf(1, "[SOCKS5] username/password authentication accepted")
	} else {
		if !hasSocksMethod(methods, socksNoAuth) {
			_, _ = s.local.Write([]byte{socksVersion, socksNoMethod})
			return errors.New("SOCKS5 client does not support no-auth method")
		}
		if _, err := s.local.Write([]byte{socksVersion, socksNoAuth}); err != nil {
			return err
		}
	}
	first, err := br.ReadByte()
	if err != nil {
		return err
	}
	h := make([]byte, 4)
	if first == 0x02 {
		if _, err := io.ReadFull(br, h); err != nil {
			return err
		}
	} else {
		h[0] = first
		if _, err := io.ReadFull(br, h[1:]); err != nil {
			return err
		}
	}
	cmd, atyp := h[1], h[3]
	host, err := readSocksAddr(br, atyp)
	if err != nil {
		return err
	}
	pb := make([]byte, 2)
	if _, err := io.ReadFull(br, pb); err != nil {
		return err
	}
	port := int(binary.BigEndian.Uint16(pb))
	if isBlacklisted(host, s.client.cfg.blacklist) {
		_ = s.socksReply(socksRefused, net.IPv4(127, 0, 0, 1), port)
		return errors.New("host is blacklisted")
	}
	resolvedHost, err := s.client.resolveTargetHost(host)
	if err != nil {
		_ = s.socksReply(socksRefused, net.IPv4(127, 0, 0, 1), port)
		return err
	}
	host = resolvedHost
	if isBlacklisted(host, s.client.cfg.blacklist) {
		_ = s.socksReply(socksRefused, net.IPv4(127, 0, 0, 1), port)
		return errors.New("resolved host is blacklisted")
	}
	s.logf(1, "[SOCKS5] CMD=%d target=%s:%d", cmd, host, port)

	switch cmd {
	case 1:
		s.cmd, s.target, s.port = "CONNECT", host, port
		if err := s.setupRemote(); err != nil {
			_ = s.socksReply(socksRefused, net.IPv4(127, 0, 0, 1), port)
			return err
		}
		if err := s.socksReply(socksOK, parseIP(host, net.IPv4(127, 0, 0, 1)), port); err != nil {
			s.closeNoLocal()
			return err
		}
		return nil
	case 2:
		s.cmd, s.target, s.port = "BIND", host, port
		ip, bindPort, err := s.setupBind()
		if err != nil {
			_ = s.socksReply(socksRefused, net.IPv4(0, 0, 0, 0), port)
			return err
		}
		if err := s.socksReply(socksOK, parseIP(ip, net.IPv4(0, 0, 0, 0)), bindPort); err != nil {
			s.closeNoLocal()
			return err
		}
		_ = s.local.SetDeadline(time.Time{})
		peerIP, peerPort, err := s.waitBindPeer(br)
		if err != nil {
			_ = s.socksReply(socksRefused, net.IPv4(0, 0, 0, 0), port)
			return err
		}
		s.target, s.port = peerIP, peerPort
		if err := s.socksReply(socksOK, parseIP(peerIP, net.IPv4(0, 0, 0, 0)), peerPort); err != nil {
			s.closeNoLocal()
			return err
		}
		return nil
	case 3:
		s.cmd, s.target, s.port = "UDP", host, port
		if err := s.setupUDP(); err != nil {
			_ = s.socksReply(socksRefused, net.IPv4(0, 0, 0, 0), port)
			return err
		}
		addr := s.udpConn.LocalAddr().(*net.UDPAddr)
		if err := s.socksReply(socksOK, addr.IP, addr.Port); err != nil {
			s.closeNoLocal()
			return err
		}
		go s.watchUDPControl()
		return nil
	default:
		return errors.New("unsupported SOCKS5 command")
	}
}

func (s *session) handleSocksAuth(br *bufio.Reader) error {
	ver, err := br.ReadByte()
	if err != nil {
		return err
	}
	if ver != 0x01 {
		_, _ = s.local.Write([]byte{0x01, 0x01})
		return errors.New("invalid SOCKS5 username/password auth version")
	}
	ulen, err := br.ReadByte()
	if err != nil {
		return err
	}
	username := make([]byte, int(ulen))
	if _, err := io.ReadFull(br, username); err != nil {
		return err
	}
	plen, err := br.ReadByte()
	if err != nil {
		return err
	}
	password := make([]byte, int(plen))
	if _, err := io.ReadFull(br, password); err != nil {
		return err
	}
	sum := md5.Sum(password)
	passwordHash := hex.EncodeToString(sum[:])
	if string(username) != s.client.cfg.socksUser || !strings.EqualFold(passwordHash, s.client.cfg.socksHash) {
		_, _ = s.local.Write([]byte{0x01, 0x01})
		return errors.New("SOCKS5 username/password authentication failed")
	}
	_, err = s.local.Write([]byte{0x01, 0x00})
	return err
}

func hasSocksMethod(methods []byte, method byte) bool {
	for _, item := range methods {
		if item == method {
			return true
		}
	}
	return false
}

func readSocksAddr(r *bufio.Reader, atyp byte) (string, error) {
	switch atyp {
	case 1:
		ip := make([]byte, 4)
		_, err := io.ReadFull(r, ip)
		return net.IP(ip).String(), err
	case 3:
		n, err := r.ReadByte()
		if err != nil {
			return "", err
		}
		name := make([]byte, int(n))
		_, err = io.ReadFull(r, name)
		return string(name), err
	case 4:
		ip := make([]byte, 16)
		_, err := io.ReadFull(r, ip)
		return net.IP(ip).String(), err
	default:
		return "", errors.New("unsupported address type")
	}
}

func (s *session) socksReply(status byte, ip net.IP, port int) error {
	if port < 0 || port > 65535 {
		return errors.New("SOCKS5 reply port is out of range")
	}

	var msg []byte
	if ip4 := ip.To4(); ip4 != nil {
		msg = []byte{socksVersion, status, 0, 1}
		msg = append(msg, ip4...)
	} else if ip16 := ip.To16(); ip16 != nil {
		msg = []byte{socksVersion, status, 0, 4}
		msg = append(msg, ip16...)
	} else {
		return errors.New("invalid SOCKS5 reply address")
	}

	p := make([]byte, 2)
	binary.BigEndian.PutUint16(p, uint16(port))
	msg = append(msg, p...)
	_, err := s.local.Write(msg)
	return err
}
