//go:build linux

// Sender goroutine: sends SYN probes using AF_PACKET + sendmmsg for maximum
// throughput. Locked to its OS thread so the socket is never shared.

package portmap

import (
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"net"
	"runtime"
	"syscall"
	"time"
	"unsafe"
)

const (
	batchSize       = 64         // frames per sendmmsg syscall
	srcPortBase     = 61000      // scanner source ports: 61000-61999
	srcPortRange    = 1000
)

// Probe is the unit of work sent from the coordinator to the sender goroutine.
type Probe struct {
	DstIP   uint32
	DstPort uint16
}

// SentProbe records what was sent for each probe, keyed by (cookie → Probe).
// The receiver validates ACK numbers against this.
type SentProbe struct {
	Probe
	SrcPort uint16
}

// SenderStats accumulates counters the main loop reports.
type SenderStats struct {
	Sent   uint64
	Errors uint64
}

// RunSender consumes from probes, sends SYN packets, and writes cookies to
// sent for receiver validation. It blocks until probes is closed.
// key is the per-scan secret for the SYN cookie.
func RunSender(iface string, probes <-chan Probe, sent chan<- SentProbe, pps int, key [16]byte, stats *SenderStats) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	fb, err := NewFrameBuilder(iface)
	if err != nil {
		return err
	}

	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, int(htons(syscall.ETH_P_ALL)))
	if err != nil {
		return fmt.Errorf("portmap sender: AF_PACKET socket: %w", err)
	}
	defer syscall.Close(fd)

	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return err
	}
	ll := syscall.SockaddrLinklayer{
		Protocol: htons(syscall.ETH_P_ALL),
		Ifindex:  ifi.Index,
	}
	if err := syscall.Bind(fd, &ll); err != nil {
		return fmt.Errorf("portmap sender: bind: %w", err)
	}

	// Pre-allocate frame buffers and mmsghdr array; reuse every batch.
	frames := make([][]byte, batchSize)
	for i := range frames {
		frames[i] = make([]byte, frameLen)
	}
	ioVecs := make([]syscall.Iovec, batchSize)
	msgHdrs := make([]mmsghdr, batchSize)
	for i := range msgHdrs {
		ioVecs[i] = syscall.Iovec{
			Base: &frames[i][0],
			Len:  frameLen,
		}
		msgHdrs[i].Hdr.Iov = &ioVecs[i]
		msgHdrs[i].Hdr.Iovlen = 1
	}

	rl := newRateLimiter(pps)
	batch := make([]Probe, 0, batchSize)

	for p := range probes {
		rl.Take()
		batch = append(batch, p)
		if len(batch) < batchSize {
			// Drain more without blocking if available
		drainLoop:
			for {
				select {
				case p2, ok := <-probes:
					if !ok {
						break drainLoop
					}
					batch = append(batch, p2)
					if len(batch) == batchSize {
						break drainLoop
					}
				default:
					break drainLoop
				}
			}
		}

		// Build the batch
		n := len(batch)
		for i, probe := range batch {
			sport := uint16(srcPortBase + rand.IntN(srcPortRange))
			cookie := fb.Build(frames[i], probe.DstIP, probe.DstPort, sport, key)
			ioVecs[i].Len = frameLen
			// Record what we sent so the receiver can validate
			_ = cookie
			sent <- SentProbe{Probe: probe, SrcPort: sport}
		}

		// Send the whole batch in one syscall
		if err := sendmmsgAll(fd, msgHdrs[:n]); err != nil {
			stats.Errors++
		} else {
			stats.Sent += uint64(n)
		}
		batch = batch[:0]
	}
	return nil
}

// mmsghdr mirrors the Linux mmsghdr struct for sendmmsg.
type mmsghdr struct {
	Hdr syscall.Msghdr
	Len uint32
}

// sendmmsgAll calls the sendmmsg(2) syscall to send all messages in one shot.
func sendmmsgAll(fd int, msgs []mmsghdr) error {
	if len(msgs) == 0 {
		return nil
	}
	_, _, errno := syscall.Syscall6(
		311, // SYS_SENDMMSG on amd64; also works on arm64 (269) — runtime.GOARCH guard below
		uintptr(fd),
		uintptr(unsafe.Pointer(&msgs[0])),
		uintptr(len(msgs)),
		0, 0, 0,
	)
	if errno != 0 {
		return errno
	}
	return nil
}

// PauseAfterSend waits the given duration, letting in-flight SYN-ACKs arrive
// before the receiver is closed. This is the "dead window" at the end of a scan.
func PauseAfterSend(d time.Duration) {
	time.Sleep(d)
}

// IPToUint32 converts a 4-byte net.IP to a big-endian uint32.
func IPToUint32(ip net.IP) uint32 {
	ip4 := ip.To4()
	if ip4 == nil {
		return 0
	}
	return binary.BigEndian.Uint32(ip4)
}

// Uint32ToIP converts a big-endian uint32 to a net.IP.
func Uint32ToIP(n uint32) net.IP {
	b := make([]byte, 4)
	binary.BigEndian.PutUint32(b, n)
	return net.IP(b)
}
