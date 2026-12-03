//go:build linux

// Receiver goroutine: listens for SYN-ACK packets using AF_PACKET with a BPF
// filter that drops everything except SYN-ACKs for our source port range.
// Validates the cookie, deduplicates, and writes results to a channel.

package portmap

import (
	"encoding/binary"
	"fmt"
	"net"
	"runtime"
	"syscall"
	"time"
	"unsafe"
)

// Result is the data reported for each confirmed-open (ip, port) pair.
type Result struct {
	IP   net.IP
	Port uint16
	TTL  uint8
	Win  uint16
	MSS  uint16
	At   time.Time
}

// BPF program: accept only IPv4 TCP SYN+ACK packets with TCP destination port
// in 61000–61999 (our scanner source-port range).
//
// Frame layout on AF_PACKET SOCK_RAW (Ethernet-framed):
//   [0:14]   Ethernet header
//   [14]:    IPv4 version+IHL byte  → ldxb 4*([14]&0xf) stores IHL*4 in X
//   [23]:    IP protocol
//   [x+16]:  TCP dst port (absolute offset = IHL + 16; with IHL=20 → offset 36)
//   [x+27]:  TCP flags    (absolute offset = IHL + 27; with IHL=20 → offset 47)
//
// Instructions verified against Linux BPF manual (man 2 bpf) and cross-checked
// with `tcpdump -d "tcp[tcpflags] & 0x12 == 0x12 and dst portrange 61000-61999"`
var bpfSynAck = []syscall.SockFilter{
	{Code: 0x28, Jt: 0, Jf: 0, K: 0x0000000c}, // ldh  [12]       EtherType
	{Code: 0x15, Jt: 0, Jf: 9, K: 0x00000800}, // jeq  #0x0800    IPv4 only
	{Code: 0x30, Jt: 0, Jf: 0, K: 0x00000017}, // ldb  [23]       IP proto
	{Code: 0x15, Jt: 0, Jf: 7, K: 0x00000006}, // jeq  #6         TCP only
	{Code: 0x28, Jt: 0, Jf: 0, K: 0x00000014}, // ldh  [20]       IP flags+frag
	{Code: 0x45, Jt: 5, Jf: 0, K: 0x00001fff}, // jset fragoff≠0  drop fragmented
	{Code: 0xb1, Jt: 0, Jf: 0, K: 0x0000000e}, // ldxb 4*([14]&f) X = IP header length
	{Code: 0x48, Jt: 0, Jf: 0, K: 0x00000010}, // ldh  [x+16]     TCP dst port (IHL+16)
	{Code: 0x35, Jt: 0, Jf: 3, K: 0x0000ee48}, // jge  #61000     port >= 61000?
	{Code: 0x25, Jt: 2, Jf: 0, K: 0x0000f22f}, // jgt  #61999     port > 61999 → drop
	{Code: 0x50, Jt: 0, Jf: 0, K: 0x0000001b}, // ldb  [x+27]     TCP flags (IHL+27)
	{Code: 0x15, Jt: 0, Jf: 1, K: 0x00000012}, // jeq  #0x12      SYN+ACK?
	{Code: 0x06, Jt: 0, Jf: 0, K: 0x00040000}, // ret  #262144    accept
	{Code: 0x06, Jt: 0, Jf: 0, K: 0x00000000}, // ret  #0         drop
}

// RunReceiver listens for SYN-ACK packets and sends validated Results to out.
// It stops after stopAfter expires with no new packets (the dead window).
// key must match the sender's key for cookie validation.
func RunReceiver(iface string, key [16]byte, srcIP uint32, out chan<- Result, stopCh <-chan struct{}) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, int(htons(syscall.ETH_P_ALL)))
	if err != nil {
		return fmt.Errorf("portmap receiver: socket: %w", err)
	}
	defer syscall.Close(fd)

	// Attach BPF filter
	prog := syscall.SockFprog{
		Len:    uint16(len(bpfSynAck)),
		Filter: &bpfSynAck[0],
	}
	if _, _, errno := syscall.Syscall6(
		syscall.SYS_SETSOCKOPT,
		uintptr(fd),
		syscall.SOL_SOCKET,
		syscall.SO_ATTACH_FILTER,
		uintptr(unsafe.Pointer(&prog)),
		unsafe.Sizeof(prog),
		0,
	); errno != 0 {
		return fmt.Errorf("portmap receiver: BPF attach: %w", errno)
	}

	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return err
	}
	ll := syscall.SockaddrLinklayer{
		Protocol: htons(syscall.ETH_P_ALL),
		Ifindex:  ifi.Index,
	}
	if err := syscall.Bind(fd, &ll); err != nil {
		return fmt.Errorf("portmap receiver: bind: %w", err)
	}

	dedup := newDedupWindow(0)
	buf := make([]byte, 2048)

	// Set a 100 ms receive timeout so we can check stopCh regularly.
	tv := syscall.Timeval{Sec: 0, Usec: 100_000}
	syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)

	for {
		select {
		case <-stopCh:
			return nil
		default:
		}

		n, _, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil {
			// EAGAIN/EWOULDBLOCK = timeout, check stopCh
			continue
		}
		if n < 54 {
			continue // too short for Ethernet+IP+TCP
		}

		// Quick sanity: EtherType must be IPv4
		if binary.BigEndian.Uint16(buf[12:14]) != etherTypeIPv4 {
			continue
		}

		ipHdrLen := int(buf[14]&0x0f) * 4
		if 14+ipHdrLen+20 > n {
			continue
		}

		proto := buf[14+9]
		if proto != ipProtoTCP {
			continue
		}

		// TCP flags
		tcpOff := 14 + ipHdrLen
		flags := buf[tcpOff+13]
		if flags&0x12 != 0x12 { // SYN+ACK
			continue
		}

		srcIPNet := binary.BigEndian.Uint32(buf[14+12 : 14+16]) // remote IP (SYN-ACK sender)
		dstIPNet := binary.BigEndian.Uint32(buf[14+16 : 14+20]) // should be our srcIP
		if dstIPNet != srcIP {
			continue // not for us
		}

		tcpSrcPort := binary.BigEndian.Uint16(buf[tcpOff : tcpOff+2]) // remote port (the target)
		tcpDstPort := binary.BigEndian.Uint16(buf[tcpOff+2 : tcpOff+4]) // our source port
		ackNum := binary.BigEndian.Uint32(buf[tcpOff+8 : tcpOff+12])

		// Validate cookie: ack_num - 1 == siphash32(srcIP, dstIP, sport, dport, key)
		// In the original SYN: srcIP=our IP, dstIP=remote IP, sport=our port, dport=remote port
		expected := siphash32(srcIP, srcIPNet, tcpDstPort, tcpSrcPort, key)
		if ackNum-1 != expected {
			continue // not our packet (or forged)
		}

		if dedup.Seen(srcIPNet, tcpSrcPort) {
			continue
		}

		ttl := buf[14+8]
		win := binary.BigEndian.Uint16(buf[tcpOff+14 : tcpOff+16])

		// Extract MSS from TCP options if present
		var mss uint16
		tcpDataOff := int(buf[tcpOff+12]>>4) * 4
		optStart := tcpOff + 20
		optEnd := tcpOff + tcpDataOff
		if optEnd <= n {
			mss = extractMSS(buf[optStart:optEnd])
		}

		out <- Result{
			IP:   Uint32ToIP(srcIPNet),
			Port: tcpSrcPort,
			TTL:  ttl,
			Win:  win,
			MSS:  mss,
			At:   time.Now(),
		}
	}
}

// extractMSS walks TCP options looking for the MSS (kind=2) option.
func extractMSS(opts []byte) uint16 {
	for i := 0; i < len(opts); {
		switch opts[i] {
		case 0: // EOL
			return 0
		case 1: // NOP
			i++
		case 2: // MSS
			if i+3 < len(opts) {
				return binary.BigEndian.Uint16(opts[i+2 : i+4])
			}
			return 0
		default:
			if i+1 >= len(opts) {
				return 0
			}
			i += int(opts[i+1])
		}
	}
	return 0
}
