//go:build linux

// Ethernet frame construction for raw AF_PACKET SYN probes.
// Discovers the gateway MAC via ARP at startup, then builds complete
// Ethernet+IP+TCP frames with MSS option entirely in userspace.

package portmap

import (
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"net"
	"time"
)

// Frame layout (74 bytes with MSS option):
//   0-13   Ethernet header (14 bytes)
//  14-33   IPv4 header (20 bytes)
//  34-73   TCP header + MSS option (40 bytes)
const frameLen = 74

// EtherType for IPv4
const etherTypeIPv4 = 0x0800

// IP protocol for TCP
const ipProtoTCP = 6

// IP flags: DF=0 (allow fragmentation; ZMap paper shows DF=1 reduces hit rate on some paths)
const ipFlagsDF = 0

// Builder holds the fixed parts of the frame and fills in per-probe fields.
type FrameBuilder struct {
	srcMAC net.HardwareAddr
	dstMAC net.HardwareAddr // gateway MAC
	srcIP  uint32
	buf    [frameLen]byte // template written once at init, reused per probe
}

// NewFrameBuilder discovers the gateway MAC and returns a ready builder.
// iface is the outbound interface name (e.g. "eth0").
func NewFrameBuilder(iface string) (*FrameBuilder, error) {
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return nil, fmt.Errorf("portmap: interface %q not found: %w", iface, err)
	}
	addrs, err := ifi.Addrs()
	if err != nil || len(addrs) == 0 {
		return nil, fmt.Errorf("portmap: no address on interface %q", iface)
	}
	var srcIP net.IP
	for _, a := range addrs {
		if ip, _, err := net.ParseCIDR(a.String()); err == nil && ip.To4() != nil {
			srcIP = ip.To4()
			break
		}
	}
	if srcIP == nil {
		return nil, fmt.Errorf("portmap: no IPv4 address on interface %q", iface)
	}

	gwMAC, err := gatewayMAC(iface, srcIP)
	if err != nil {
		return nil, fmt.Errorf("portmap: cannot determine gateway MAC: %w", err)
	}

	fb := &FrameBuilder{
		srcMAC: ifi.HardwareAddr,
		dstMAC: gwMAC,
		srcIP:  binary.BigEndian.Uint32(srcIP),
	}

	// Write the fixed Ethernet header into the template.
	copy(fb.buf[0:6], gwMAC)
	copy(fb.buf[6:12], ifi.HardwareAddr)
	binary.BigEndian.PutUint16(fb.buf[12:14], etherTypeIPv4)

	// IPv4 header: version/IHL, DSCP, total length (later), ID (per-probe), flags,
	// TTL, protocol, checksum (later), src, dst.
	fb.buf[14] = 0x45 // version 4, IHL 5 (20 bytes)
	fb.buf[15] = 0    // DSCP / ECN
	// [16:18] total length — set per probe (40 IP + 40 TCP = 60 bytes data after ETH header? no: 20 IP + 40 TCP = 60; packet = 14+60=74)
	binary.BigEndian.PutUint16(fb.buf[16:18], 60) // 20 IP + 40 TCP
	// [18:20] IP ID — randomised per probe
	binary.BigEndian.PutUint16(fb.buf[20:22], ipFlagsDF<<13) // flags (3 bits) + fragment offset (13 bits)
	fb.buf[22] = 64            // TTL
	fb.buf[23] = ipProtoTCP
	// [24:26] IP checksum — computed per probe
	binary.BigEndian.PutUint32(fb.buf[26:30], fb.srcIP)
	// [30:34] dst IP — set per probe

	// TCP header template: sport (per-probe), dport (per-probe), seq (cookie),
	// ack=0, data offset=10 (40 bytes = 10 × 4 for MSS option),
	// flags=SYN (0x02), window=65535, checksum (computed), urgent=0,
	// MSS option (0x02 0x04 0x05 0xb4 = 1460), NOP, NOP, NOP, (pad to 20 bytes of options)
	// Offset 34: sport (2), 36: dport (2), 38: seq (4), 42: ack (4)=0, 46: offset+reserved
	fb.buf[46] = 0xA0 // data offset = 10 (40 bytes), reserved = 0
	fb.buf[47] = 0x02 // SYN flag
	binary.BigEndian.PutUint16(fb.buf[48:50], 65535) // window
	// [50:52] TCP checksum
	// [52:54] urgent pointer = 0
	// Options: MSS(1460), NOOP x4
	fb.buf[54] = 0x02 // option kind: MSS
	fb.buf[55] = 0x04 // option length: 4
	binary.BigEndian.PutUint16(fb.buf[56:58], 1460) // MSS value
	fb.buf[58] = 0x01 // NOOP
	fb.buf[59] = 0x01 // NOOP
	fb.buf[60] = 0x01 // NOOP
	fb.buf[61] = 0x01 // NOOP
	// bytes 62-73 are zero (unused option space makes the header 40 bytes)
	// data offset 10 means 10*4=40 TCP header bytes, 20 of which are options
	// that is 20 option bytes: MSS(4) + 4×NOOP(4) = 8 bytes; pad remaining 12 with zeros (EOL)
	// Actually: data offset 0xA0 = 10 → 40 bytes total TCP. 20 fixed + 20 options.
	// MSS(4) + 4×NOP(4) = 8 bytes options. Remaining 12 bytes = 0 (EOL padding).

	return fb, nil
}

// SrcIP returns the source IP as a uint32.
func (fb *FrameBuilder) SrcIP() uint32 { return fb.srcIP }

// Build fills dst (must be frameLen bytes) with a complete SYN frame for the
// given target (ip, port) and source port. Returns the cookie so the caller
// can validate the returning SYN-ACK.
func (fb *FrameBuilder) Build(dst []byte, dstIP uint32, dstPort, srcPort uint16, key [16]byte) uint32 {
	copy(dst, fb.buf[:])

	// IP ID: random 16-bit value
	binary.BigEndian.PutUint16(dst[18:20], uint16(rand.Uint32()))
	// Destination IP
	binary.BigEndian.PutUint32(dst[30:34], dstIP)

	// TCP source port and destination port
	binary.BigEndian.PutUint16(dst[34:36], srcPort)
	binary.BigEndian.PutUint16(dst[36:38], dstPort)

	// SYN cookie in TCP sequence number
	cookie := siphash32(fb.srcIP, dstIP, srcPort, dstPort, key)
	binary.BigEndian.PutUint32(dst[38:42], cookie)

	// IP checksum (over 20-byte IP header at dst[14:34])
	binary.BigEndian.PutUint16(dst[24:26], 0) // clear first
	binary.BigEndian.PutUint16(dst[24:26], ipChecksum(dst[14:34]))

	// TCP pseudo-header checksum (over pseudo-header + TCP segment)
	binary.BigEndian.PutUint16(dst[50:52], 0) // clear first
	binary.BigEndian.PutUint16(dst[50:52], tcpChecksum(dst[26:30], dst[30:34], dst[34:]))

	return cookie
}

// ipChecksum computes the standard Internet checksum over header bytes.
func ipChecksum(hdr []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(hdr); i += 2 {
		sum += uint32(hdr[i])<<8 | uint32(hdr[i+1])
	}
	if len(hdr)%2 == 1 {
		sum += uint32(hdr[len(hdr)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

// tcpChecksum computes the TCP checksum with the IPv4 pseudo-header.
// srcIP and dstIP are 4-byte slices; seg is the TCP segment.
func tcpChecksum(srcIP, dstIP, seg []byte) uint16 {
	// pseudo-header: srcIP(4) dstIP(4) zero(1) proto(1) tcpLen(2)
	tcpLen := uint16(len(seg))
	var sum uint32
	sum += uint32(srcIP[0])<<8 | uint32(srcIP[1])
	sum += uint32(srcIP[2])<<8 | uint32(srcIP[3])
	sum += uint32(dstIP[0])<<8 | uint32(dstIP[1])
	sum += uint32(dstIP[2])<<8 | uint32(dstIP[3])
	sum += uint32(ipProtoTCP)
	sum += uint32(tcpLen)
	for i := 0; i+1 < len(seg); i += 2 {
		sum += uint32(seg[i])<<8 | uint32(seg[i+1])
	}
	if len(seg)%2 == 1 {
		sum += uint32(seg[len(seg)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

// gatewayMAC discovers the default gateway's MAC address by looking at the
// system ARP cache for the gateway IP, then sending an ARP request if needed.
func gatewayMAC(iface string, srcIP net.IP) (net.HardwareAddr, error) {
	gwIP, err := defaultGateway()
	if err != nil {
		return nil, err
	}
	// Try the ARP cache first (fastest path, no packets needed).
	if mac, err := arpLookup(gwIP); err == nil {
		return mac, nil
	}
	// Not in cache: send a real ARP request.
	return arpRequest(iface, srcIP, gwIP, 2*time.Second)
}
