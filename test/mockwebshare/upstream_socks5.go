package mockwebshare

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
)

// SOCKS5Upstream is a minimal no-auth SOCKS5 server implementing UDP ASSOCIATE
// and BIND, the two commands PIO relays to socks5 upstreams. CONNECT is
// answered with 0x07. Like many real servers it answers UDP ASSOCIATE with
// BND.ADDR = 0.0.0.0 — and names its BIND listener the same way — so a client
// that uses BND.ADDR verbatim breaks.
type SOCKS5Upstream struct {
	listener net.Listener
	wg       sync.WaitGroup
	mu       sync.Mutex
	conns    map[net.Conn]struct{}
	closed   bool
	assocs   atomic.Int32
}

// NewSOCKS5Upstream binds the server on a random local port.
func NewSOCKS5Upstream() (*SOCKS5Upstream, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	s := &SOCKS5Upstream{listener: ln, conns: map[net.Conn]struct{}{}}
	s.wg.Add(1)
	go s.accept()
	return s, nil
}

// Host / Port of the control listener.
func (s *SOCKS5Upstream) Host() string { return "127.0.0.1" }
func (s *SOCKS5Upstream) Port() int    { return s.listener.Addr().(*net.TCPAddr).Port }

// ActiveAssociations reports how many UDP associations are currently open.
func (s *SOCKS5Upstream) ActiveAssociations() int { return int(s.assocs.Load()) }

// Close stops the server, drops every control connection and waits for all
// handlers to exit.
func (s *SOCKS5Upstream) Close() error {
	err := s.listener.Close()
	s.mu.Lock()
	s.closed = true
	for c := range s.conns {
		_ = c.Close()
	}
	s.mu.Unlock()
	s.wg.Wait()
	return err
}

func (s *SOCKS5Upstream) accept() {
	defer s.wg.Done()
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			_ = conn.Close()
			return
		}
		s.conns[conn] = struct{}{}
		s.mu.Unlock()
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer func() {
				s.mu.Lock()
				delete(s.conns, conn)
				s.mu.Unlock()
				_ = conn.Close()
			}()
			s.handle(conn)
		}()
	}
}

func (s *SOCKS5Upstream) handle(conn net.Conn) {
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(conn, hdr); err != nil || hdr[0] != 0x05 {
		return
	}
	if _, err := io.ReadFull(conn, make([]byte, hdr[1])); err != nil {
		return
	}
	if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
		return
	}
	req := make([]byte, 4)
	if _, err := io.ReadFull(conn, req); err != nil {
		return
	}
	if _, err := readAddr(conn, req[3]); err != nil {
		return
	}
	switch req[1] {
	case 0x02:
		s.serveBind(conn)
	case 0x03:
		s.serveUDP(conn)
	default:
		_, _ = conn.Write(reply(0x07, net.IPv4zero, 0))
	}
}

// serveBind listens for one peer, sends the two BIND replies, then echoes the
// peer's bytes to the client and vice versa.
func (s *SOCKS5Upstream) serveBind(conn net.Conn) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		_, _ = conn.Write(reply(0x01, net.IPv4zero, 0))
		return
	}
	defer ln.Close()
	// Like many servers, name the listener as 0.0.0.0 ("the address you
	// reached me on").
	la := ln.Addr().(*net.TCPAddr)
	if _, err := conn.Write(reply(0x00, net.IPv4zero, la.Port)); err != nil {
		return
	}
	go func() { _, _ = io.Copy(io.Discard, conn); _ = ln.Close() }() // client gone → stop waiting
	peer, err := ln.Accept()
	if err != nil {
		return
	}
	defer peer.Close()
	pa := peer.RemoteAddr().(*net.TCPAddr)
	if _, err := conn.Write(reply(0x00, pa.IP, pa.Port)); err != nil {
		return
	}
	// The discard goroutine above owns conn's read side, so only peer→client
	// flows; that is all the tests need.
	_, _ = io.Copy(conn, peer)
}

// serveUDP relays IPv4 datagrams until the control connection closes.
func (s *SOCKS5Upstream) serveUDP(conn net.Conn) {
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		_, _ = conn.Write(reply(0x01, net.IPv4zero, 0))
		return
	}
	s.assocs.Add(1)
	defer s.assocs.Add(-1)
	if _, err := conn.Write(reply(0x00, net.IPv4zero, pc.LocalAddr().(*net.UDPAddr).Port)); err != nil {
		_ = pc.Close()
		return
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		var client *net.UDPAddr
		buf := make([]byte, 65535)
		for {
			n, from, err := pc.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if from.Port != 0 && client != nil && from.String() != client.String() {
				// A reply from a destination: wrap and return to the client.
				out := append([]byte{0, 0, 0, 0x01}, from.IP.To4()...)
				out = binary.BigEndian.AppendUint16(out, uint16(from.Port))
				_, _ = pc.WriteToUDP(append(out, buf[:n]...), client)
				continue
			}
			if n < 10 || buf[3] != 0x01 {
				continue
			}
			client = from
			dst := &net.UDPAddr{IP: net.IP(buf[4:8]), Port: int(binary.BigEndian.Uint16(buf[8:10]))}
			_, _ = pc.WriteToUDP(buf[10:n], dst)
		}
	}()
	_, _ = io.Copy(io.Discard, conn)
	_ = pc.Close()
	<-done
}

func reply(rep byte, ip net.IP, port int) []byte {
	b := append([]byte{0x05, rep, 0x00, 0x01}, ip.To4()...)
	return binary.BigEndian.AppendUint16(b, uint16(port))
}

func readAddr(r io.Reader, atyp byte) (string, error) {
	var host string
	switch atyp {
	case 0x01, 0x04:
		n := 4
		if atyp == 0x04 {
			n = 16
		}
		b := make([]byte, n)
		if _, err := io.ReadFull(r, b); err != nil {
			return "", err
		}
		host = net.IP(b).String()
	case 0x03:
		l := make([]byte, 1)
		if _, err := io.ReadFull(r, l); err != nil {
			return "", err
		}
		b := make([]byte, l[0])
		if _, err := io.ReadFull(r, b); err != nil {
			return "", err
		}
		host = string(b)
	default:
		return "", errors.New("bad atyp")
	}
	p := make([]byte, 2)
	if _, err := io.ReadFull(r, p); err != nil {
		return "", err
	}
	return net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(p)))), nil
}

// UDPEcho echoes every datagram back to its sender.
type UDPEcho struct {
	pc   *net.UDPConn
	done chan struct{}
}

// NewUDPEcho binds a UDP echo server on a random local port.
func NewUDPEcho() (*UDPEcho, error) {
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return nil, err
	}
	e := &UDPEcho{pc: pc, done: make(chan struct{})}
	go func() {
		defer close(e.done)
		buf := make([]byte, 65535)
		for {
			n, from, err := pc.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteToUDP(buf[:n], from)
		}
	}()
	return e, nil
}

// Addr returns the echo server's address.
func (e *UDPEcho) Addr() *net.UDPAddr { return e.pc.LocalAddr().(*net.UDPAddr) }

// Close stops the server.
func (e *UDPEcho) Close() error {
	err := e.pc.Close()
	<-e.done
	return err
}
