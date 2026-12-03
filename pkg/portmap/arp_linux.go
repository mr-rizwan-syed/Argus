//go:build linux

// ARP utilities for Linux: read the kernel ARP cache and send ARP requests
// to find the gateway MAC address.

package portmap

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

// defaultGateway reads the default IPv4 gateway from /proc/net/route.
func defaultGateway() (net.IP, error) {
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Scan() // skip header
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 3 {
			continue
		}
		// Destination == 00000000 means default route
		if fields[1] == "00000000" {
			b, err := hex.DecodeString(fields[2])
			if err != nil || len(b) != 4 {
				continue
			}
			// /proc/net/route stores addresses in little-endian hex
			ip := net.IP([]byte{b[3], b[2], b[1], b[0]})
			return ip, nil
		}
	}
	return nil, fmt.Errorf("portmap: default gateway not found in /proc/net/route")
}

// arpLookup checks the kernel ARP cache (/proc/net/arp) for a known MAC.
func arpLookup(ip net.IP) (net.HardwareAddr, error) {
	f, err := os.Open("/proc/net/arp")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	target := ip.String()
	sc := bufio.NewScanner(f)
	sc.Scan() // skip header
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 4 {
			continue
		}
		if fields[0] == target && fields[2] != "00:00:00:00:00:00" {
			mac, err := net.ParseMAC(fields[3])
			if err != nil {
				continue
			}
			return mac, nil
		}
	}
	return nil, fmt.Errorf("portmap: %s not in ARP cache", target)
}

// arphdr mirrors the Linux arphdr structure used in raw ARP packets.
type arphdr struct {
	HardwareType uint16
	ProtocolType uint16
	HardwareSize uint8
	ProtocolSize uint8
	Opcode       uint16
	SenderMAC    [6]byte
	SenderIP     [4]byte
	TargetMAC    [6]byte
	TargetIP     [4]byte
}

// arpRequest sends an ARP request on iface for targetIP and waits up to
// timeout for a reply, returning the sender's MAC.
func arpRequest(iface string, srcIP, targetIP net.IP, timeout time.Duration) (net.HardwareAddr, error) {
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return nil, err
	}

	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, int(htons(syscall.ETH_P_ARP)))
	if err != nil {
		return nil, fmt.Errorf("portmap: ARP socket: %w", err)
	}
	defer syscall.Close(fd)

	// Bind to the interface
	ll := syscall.SockaddrLinklayer{
		Protocol: htons(syscall.ETH_P_ARP),
		Ifindex:  ifi.Index,
	}
	if err := syscall.Bind(fd, &ll); err != nil {
		return nil, fmt.Errorf("portmap: ARP bind: %w", err)
	}

	// Build ARP request
	var req arphdr
	req.HardwareType = htons(1)                 // Ethernet
	req.ProtocolType = htons(0x0800)             // IPv4
	req.HardwareSize = 6
	req.ProtocolSize = 4
	req.Opcode = htons(1) // request
	copy(req.SenderMAC[:], ifi.HardwareAddr)
	copy(req.SenderIP[:], srcIP.To4())
	copy(req.TargetIP[:], targetIP.To4())
	// TargetMAC = broadcast (zeros for ARP request)

	// Ethernet frame: broadcast dst, our src, type=ARP
	var frame [42]byte
	for i := 0; i < 6; i++ {
		frame[i] = 0xff // broadcast
	}
	copy(frame[6:12], ifi.HardwareAddr)
	binary.BigEndian.PutUint16(frame[12:14], 0x0806) // ARP EtherType
	// Copy ARP header
	arpBytes := (*[28]byte)(unsafe.Pointer(&req))[:]
	copy(frame[14:], arpBytes)

	// Send
	dst := syscall.SockaddrLinklayer{
		Protocol: htons(syscall.ETH_P_ARP),
		Ifindex:  ifi.Index,
		Halen:    6,
	}
	for i := 0; i < 6; i++ {
		dst.Addr[i] = 0xff
	}
	if err := syscall.Sendto(fd, frame[:], 0, &dst); err != nil {
		return nil, fmt.Errorf("portmap: ARP send: %w", err)
	}

	// Wait for the reply
	deadline := time.Now().Add(timeout)
	buf := make([]byte, 42)
	for time.Now().Before(deadline) {
		tv := syscall.Timeval{Sec: 0, Usec: 100_000} // 100 ms poll
		syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)
		n, _, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil || n < 42 {
			continue
		}
		if binary.BigEndian.Uint16(buf[12:14]) != 0x0806 {
			continue // not ARP
		}
		var rep arphdr
		copy((*[28]byte)(unsafe.Pointer(&rep))[:], buf[14:42])
		if ntohs(rep.Opcode) != 2 { // ARP reply
			continue
		}
		if net.IP(rep.SenderIP[:]).Equal(targetIP) {
			mac := make(net.HardwareAddr, 6)
			copy(mac, rep.SenderMAC[:])
			return mac, nil
		}
	}
	return nil, fmt.Errorf("portmap: ARP timeout waiting for %s", targetIP)
}

func htons(v uint16) uint16 { return (v>>8) | (v<<8) }
func ntohs(v uint16) uint16 { return htons(v) }
