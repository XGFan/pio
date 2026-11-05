package tunnel

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/guofan/pio/internal/model"
	"github.com/guofan/pio/internal/repo"
)

// ErrUnsupportedCommand is returned when the upstream cannot carry the
// requested SOCKS5 command (see repo.SupportsUDP / SupportsBind).
var ErrUnsupportedCommand = errors.New("tunnel: upstream does not support this socks5 command")

// BindUpstream issues a SOCKS5 BIND for target through a socks5 upstream and
// returns the upstream conn together with the upstream's first reply, raw. That
// reply names the address the upstream listens on — the address the client must
// hand to its peer — so the caller relays it to the client verbatim. The second
// reply (sent once the peer connects) and the data after it are ordinary bytes
// on the returned conn, so the caller just bridges it.
func (m *Manager) BindUpstream(ctx context.Context, upstream *model.UpstreamProxy, upstreamPassword, target string) (net.Conn, []byte, error) {
	if !repo.SupportsBind(upstream) {
		return nil, nil, ErrUnsupportedCommand
	}
	addr, err := socks5BindAddr(target)
	if err != nil {
		return nil, nil, err
	}
	conn, err := m.socks5Open(ctx, upstream, upstreamPassword)
	if err != nil {
		return nil, nil, err
	}
	if _, err := conn.Write(append([]byte{0x05, socks5CmdBind, 0x00}, addr...)); err != nil {
		_ = conn.Close()
		return nil, nil, fmt.Errorf("%w: socks5 bind write: %v", ErrUpstreamDial, err)
	}
	r, err := readSOCKS5Reply(conn, "bind")
	if err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	// Servers often answer 0.0.0.0 / their private address, meaning "the
	// address you reached me on". Relayed verbatim, the client would read that
	// as PIO's own host and send its peer there; name the upstream instead.
	first := r.Raw
	if net.ParseIP(r.Host) != nil {
		fixed, err := fixRelayAddr(r.Host, r.Port, conn.RemoteAddr())
		if err != nil {
			_ = conn.Close()
			return nil, nil, fmt.Errorf("%w: socks5 bind: %v", ErrUpstreamDial, err)
		}
		host, port, _ := net.SplitHostPort(fixed)
		p, _ := strconv.Atoi(port)
		first = append([]byte{0x05, 0x00, 0x00}, socks5IPAddr(net.ParseIP(host), p)...)
	}
	// The peer may take arbitrarily long to connect; the second reply must not
	// race the handshake deadline.
	_ = conn.SetDeadline(time.Time{})
	return conn, first, nil
}

// socks5BindAddr encodes a BIND request's DST — only a hint naming the
// expected peer — so unlike CONNECT it allows port 0 and sends IP literals
// (commonly 0.0.0.0) in IP form rather than as a "domain".
func socks5BindAddr(target string) ([]byte, error) {
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return nil, fmt.Errorf("%w: socks5 target %q: %v", ErrUpstreamDial, target, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return nil, fmt.Errorf("%w: socks5 bad port %q", ErrUpstreamDial, portStr)
	}
	if ip := net.ParseIP(host); ip != nil {
		return socks5IPAddr(ip, port), nil
	}
	return socks5DomainAddr(target)
}

// socks5IPAddr encodes ATYP + an IP address + port.
func socks5IPAddr(ip net.IP, port int) []byte {
	var b []byte
	if v4 := ip.To4(); v4 != nil {
		b = append([]byte{0x01}, v4...)
	} else {
		b = append([]byte{0x04}, ip.To16()...)
	}
	return binary.BigEndian.AppendUint16(b, uint16(port))
}

// UDPUpstream is the upstream half of one SOCKS5 UDP association. Datagrams in
// both directions use the RFC 1928 §7 UDP request framing
// (RSV RSV FRAG ATYP DST.ADDR DST.PORT DATA); on replies the address is the
// datagram's source.
type UDPUpstream interface {
	// WriteDatagram relays one client datagram, already validated with
	// ParseUDPHeader. A datagram that cannot be delivered is dropped, as UDP
	// would; an error means the association is unusable.
	WriteDatagram(b []byte) error
	// ReadDatagram blocks for the next reply. An error ends the association.
	ReadDatagram(b []byte) (int, error)
	// Close releases the association and unblocks ReadDatagram.
	Close() error
}

// MaxUDPDatagram bounds one framed datagram: the largest UDP payload plus the
// longest SOCKS5 UDP header (domain form).
const MaxUDPDatagram = 65535 + 262

// AssociateUDP opens the upstream half of a UDP association: a SOCKS5 UDP
// ASSOCIATE on a socks5 upstream, or, for the built-in default upstream, a UDP
// socket on the daemon's own host.
func (m *Manager) AssociateUDP(ctx context.Context, upstream *model.UpstreamProxy, upstreamPassword string) (UDPUpstream, error) {
	if !repo.SupportsUDP(upstream) {
		return nil, ErrUnsupportedCommand
	}
	if upstream.Source == repo.SourceDefault {
		pc, err := net.ListenUDP("udp", nil)
		if err != nil {
			return nil, fmt.Errorf("%w: direct udp socket: %v", ErrUpstreamDial, err)
		}
		return &directUDP{ctx: ctx, pc: pc, resolved: map[string]resolvedHost{}, rbuf: make([]byte, MaxUDPDatagram)}, nil
	}

	ctrl, err := m.socks5Open(ctx, upstream, upstreamPassword)
	if err != nil {
		return nil, err
	}
	// DST.ADDR/PORT is where we will send from. Behind NAT we cannot know it,
	// and 0.0.0.0:0 is the RFC's "not known yet".
	if _, err := ctrl.Write([]byte{0x05, socks5CmdUDP, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		_ = ctrl.Close()
		return nil, fmt.Errorf("%w: socks5 udp associate write: %v", ErrUpstreamDial, err)
	}
	r, err := readSOCKS5Reply(ctrl, "udp associate")
	if err != nil {
		_ = ctrl.Close()
		return nil, err
	}
	relay, err := fixRelayAddr(r.Host, r.Port, ctrl.RemoteAddr())
	if err != nil {
		_ = ctrl.Close()
		return nil, fmt.Errorf("%w: socks5 udp associate: %v", ErrUpstreamDial, err)
	}
	// A connected socket: the kernel then accepts replies only from the relay.
	pc, err := m.dialer.DialContext(ctx, "udp", relay)
	if err != nil {
		_ = ctrl.Close()
		return nil, fmt.Errorf("%w: dial udp relay %s: %v", ErrUpstreamDial, relay, err)
	}
	_ = ctrl.SetDeadline(time.Time{})
	u := &socks5UDP{ctrl: ctrl, pc: pc, watchDone: make(chan struct{})}
	go u.watchControl()
	return u, nil
}

// fixRelayAddr turns the BND.ADDR of a UDP ASSOCIATE reply into an address we
// can actually reach. Many servers answer 0.0.0.0, ::, loopback, or their own
// private address, meaning "the address you reached me on, this port"; dialling
// that verbatim fails or hits the wrong host, and UDP then just goes silent.
func fixRelayAddr(host string, port int, server net.Addr) (string, error) {
	if port == 0 {
		return "", errors.New("reply carries no relay port")
	}
	ip := net.ParseIP(host)
	if ip == nil { // a domain name: use as given
		return net.JoinHostPort(host, strconv.Itoa(port)), nil
	}
	var serverIP net.IP
	if ta, ok := server.(*net.TCPAddr); ok {
		serverIP = ta.IP
	}
	useServer := ip.IsUnspecified() || ip.IsLoopback() ||
		(isPrivateIP(ip) && serverIP != nil && !isPrivateIP(serverIP))
	if useServer {
		if serverIP == nil {
			return "", fmt.Errorf("relay address %s unusable and server address unknown", host)
		}
		ip = serverIP
	}
	return net.JoinHostPort(ip.String(), strconv.Itoa(port)), nil
}

func isPrivateIP(ip net.IP) bool { return ip.IsPrivate() || ip.IsLinkLocalUnicast() }

// socks5UDP relays through a socks5 upstream's UDP relay. Both sides speak the
// same framing, so datagrams pass through unchanged — including domain-form
// destinations, which the upstream resolves.
type socks5UDP struct {
	ctrl      net.Conn
	pc        net.Conn
	watchDone chan struct{}
	closeOnce sync.Once
}

// watchControl keeps the association honest: per RFC 1928 the upstream drops
// it when the TCP control connection closes, after which datagrams vanish
// without any error. Closing pc on control EOF turns that into a visible end.
func (u *socks5UDP) watchControl() {
	defer close(u.watchDone)
	_, _ = io.Copy(io.Discard, u.ctrl)
	_ = u.pc.Close()
}

func (u *socks5UDP) WriteDatagram(b []byte) error {
	_, err := u.pc.Write(b)
	if errors.Is(err, net.ErrClosed) {
		return err
	}
	return nil // a transient send failure drops this datagram only
}

func (u *socks5UDP) ReadDatagram(b []byte) (int, error) { return u.pc.Read(b) }

func (u *socks5UDP) Close() error {
	u.closeOnce.Do(func() {
		_ = u.ctrl.Close()
		_ = u.pc.Close()
	})
	<-u.watchDone
	return nil
}

// directUDP relays from the daemon's own host for the default upstream: it
// unwraps each datagram, sends the payload to its destination, and wraps
// replies with their source address.
type directUDP struct {
	ctx      context.Context // the association's; ends lookups on teardown
	pc       *net.UDPConn
	resolved map[string]resolvedHost // touched only by the writer
	rbuf     []byte
}

// resolvedHost caches one lookup. A failure is cached too (addr invalid), so a
// dead name costs one lookup per resolveTTL instead of stalling every datagram
// sent to it — lookups run inline and hold up the whole association.
type resolvedHost struct {
	addr netip.Addr
	at   time.Time
}

const (
	maxResolvedCache = 256 // past it the cache restarts
	resolveTTL       = 30 * time.Second
	resolveTimeout   = 2 * time.Second
)

func (d *directUDP) WriteDatagram(b []byte) error {
	hdrLen, host, port, err := ParseUDPHeader(b)
	if err != nil {
		return nil
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		if addr, err = d.resolve(host); err != nil {
			return nil // unresolvable destination: drop, as an unroutable packet would be
		}
	}
	_, err = d.pc.WriteToUDPAddrPort(b[hdrLen:], netip.AddrPortFrom(addr, uint16(port)))
	if errors.Is(err, net.ErrClosed) {
		return err
	}
	return nil
}

func (d *directUDP) resolve(host string) (netip.Addr, error) {
	if r, ok := d.resolved[host]; ok && time.Since(r.at) < resolveTTL {
		if !r.addr.IsValid() {
			return netip.Addr{}, fmt.Errorf("lookup %s failed recently", host)
		}
		return r.addr, nil
	}
	ctx, cancel := context.WithTimeout(d.ctx, resolveTimeout)
	defer cancel()
	var a netip.Addr
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err == nil && len(addrs) > 0 {
		a = addrs[0].Unmap()
	}
	if len(d.resolved) >= maxResolvedCache {
		clear(d.resolved)
	}
	d.resolved[host] = resolvedHost{addr: a, at: time.Now()}
	if !a.IsValid() {
		return netip.Addr{}, fmt.Errorf("lookup %s: %v", host, err)
	}
	return a, nil
}

func (d *directUDP) ReadDatagram(b []byte) (int, error) {
	for {
		n, from, err := d.pc.ReadFromUDPAddrPort(d.rbuf)
		if err != nil {
			return 0, err
		}
		ip := from.Addr().Unmap()
		hdr := []byte{0, 0, 0, 0x01}
		if ip.Is6() {
			hdr[3] = 0x04
		}
		hdr = append(hdr, ip.AsSlice()...)
		hdr = binary.BigEndian.AppendUint16(hdr, from.Port())
		if len(hdr)+n > len(b) {
			continue // cannot happen with MaxUDPDatagram buffers; drop rather than truncate
		}
		copy(b, hdr)
		copy(b[len(hdr):], d.rbuf[:n])
		return len(hdr) + n, nil
	}
}

func (d *directUDP) Close() error { return d.pc.Close() }

// ErrUDPFragment marks a datagram with FRAG != 0. Fragmentation is optional in
// RFC 1928 and not implemented; such datagrams are dropped.
var ErrUDPFragment = errors.New("socks5 udp: fragmented datagram")

// ParseUDPHeader validates the RFC 1928 §7 header at the start of b and returns
// its length and destination. host is an IP literal (unbracketed) or a domain.
func ParseUDPHeader(b []byte) (hdrLen int, host string, port int, err error) {
	if len(b) < 4 {
		return 0, "", 0, errors.New("socks5 udp: short datagram")
	}
	if b[2] != 0 {
		return 0, "", 0, ErrUDPFragment
	}
	switch b[3] {
	case 0x01:
		hdrLen = 4 + 4 + 2
		if len(b) < hdrLen {
			return 0, "", 0, errors.New("socks5 udp: short ipv4 header")
		}
		host = net.IP(b[4:8]).String()
	case 0x04:
		hdrLen = 4 + 16 + 2
		if len(b) < hdrLen {
			return 0, "", 0, errors.New("socks5 udp: short ipv6 header")
		}
		host = net.IP(b[4:20]).String()
	case 0x03:
		if len(b) < 5 {
			return 0, "", 0, errors.New("socks5 udp: short domain header")
		}
		hdrLen = 4 + 1 + int(b[4]) + 2
		if b[4] == 0 || len(b) < hdrLen {
			return 0, "", 0, errors.New("socks5 udp: bad domain header")
		}
		host = string(b[5 : 5+int(b[4])])
	default:
		return 0, "", 0, fmt.Errorf("socks5 udp: unknown atyp %#x", b[3])
	}
	port = int(binary.BigEndian.Uint16(b[hdrLen-2 : hdrLen]))
	return hdrLen, host, port, nil
}
