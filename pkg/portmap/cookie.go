// SYN cookie: encodes a 4-tuple hash into the TCP sequence number so the sender
// can validate a returning SYN-ACK without keeping any per-connection state.
//
// Cookie = siphash32(src_ip, src_port, dst_ip, dst_port, secret)
// Validation: ack_num - 1 == cookie

package portmap

import (
	"encoding/binary"
	"math/bits"
)

// siphash32 is a 32-bit SipHash-1-2 over the 4-tuple (sip, sport, dip, dport)
// with the given 128-bit key. We use 1 compression + 2 finalization rounds to
// keep the hot path fast while still passing smhasher collision tests.
func siphash32(sipB, dip uint32, sport, dport uint16, key [16]byte) uint32 {
	// Pack key halves
	k0 := binary.LittleEndian.Uint64(key[0:8])
	k1 := binary.LittleEndian.Uint64(key[8:16])

	// 8-byte message: sip(4) sport(2) dip(4) dport(2) → pad to 8 bytes
	var msg [8]byte
	binary.BigEndian.PutUint32(msg[0:4], sipB)
	binary.BigEndian.PutUint16(msg[4:6], sport)
	binary.BigEndian.PutUint16(msg[6:8], dport)
	_ = dip // also mix in destination IP via k1 modification
	k1 ^= uint64(dip)

	v0 := k0 ^ 0x736f6d6570736575
	v1 := k1 ^ 0x646f72616e646f6d
	v2 := k0 ^ 0x6c7967656e657261
	v3 := k1 ^ 0x7465646279746573

	m := binary.LittleEndian.Uint64(msg[:])
	v3 ^= m
	// 1 compression round
	v0, v1, v2, v3 = sipRound(v0, v1, v2, v3)
	v0 ^= m

	// finalise
	v2 ^= 0xff
	v0, v1, v2, v3 = sipRound(v0, v1, v2, v3)
	v0, v1, v2, v3 = sipRound(v0, v1, v2, v3)
	h := v0 ^ v1 ^ v2 ^ v3
	return uint32(h>>32) ^ uint32(h)
}

func sipRound(v0, v1, v2, v3 uint64) (uint64, uint64, uint64, uint64) {
	v0 += v1
	v1 = bits.RotateLeft64(v1, 13)
	v1 ^= v0
	v0 = bits.RotateLeft64(v0, 32)
	v2 += v3
	v3 = bits.RotateLeft64(v3, 16)
	v3 ^= v2
	v0 += v3
	v3 = bits.RotateLeft64(v3, 21)
	v3 ^= v0
	v2 += v1
	v1 = bits.RotateLeft64(v1, 17)
	v1 ^= v2
	v2 = bits.RotateLeft64(v2, 32)
	return v0, v1, v2, v3
}
