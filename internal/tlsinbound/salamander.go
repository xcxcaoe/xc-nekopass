package tlsinbound

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"sync/atomic"

	"golang.org/x/crypto/blake2b"
)

const (
	SalamanderSaltLen = 8
	salamanderKeyLen  = 32
)

// SalamanderObfuscator implements the standard BLAKE2b-256 + 8-byte salted XOR
// UDP datagram obfuscation compatible with Hysteria2 Salamander clients.
//
// Wire format:
//   salt (8 random bytes) || (payload XOR repeat(BLAKE2b-256(psk || salt)))
type SalamanderObfuscator struct {
	psk         []byte
	saltSeed    [16]byte
	saltCounter atomic.Uint64
}

func NewSalamanderObfuscator(psk []byte) (*SalamanderObfuscator, error) {
	if len(psk) < 4 {
		return nil, errors.New("salamander key must be at least 4 bytes")
	}
	o := &SalamanderObfuscator{psk: append([]byte(nil), psk...)}
	_, _ = rand.Read(o.saltSeed[:])
	return o, nil
}

func (o *SalamanderObfuscator) nextSalt(dst []byte) {
	// Derive high-entropy unique 8-byte salts without invoking a syscall on every UDP packet.
	seq := o.saltCounter.Add(1)
	var in [24]byte
	copy(in[:16], o.saltSeed[:])
	binary.LittleEndian.PutUint64(in[16:], seq)
	sum := blake2b.Sum256(in[:])
	copy(dst[:SalamanderSaltLen], sum[:SalamanderSaltLen])
}

func (o *SalamanderObfuscator) deriveMask(salt []byte) [salamanderKeyLen]byte {
	h, _ := blake2b.New256(nil)
	_, _ = h.Write(o.psk)
	_, _ = h.Write(salt[:SalamanderSaltLen])
	var sum [salamanderKeyLen]byte
	h.Sum(sum[:0])
	return sum
}

// ObfuscateTo writes an obfuscated copy of in into out and returns the output length.
// Returns 0 if out is too small. Never mutates in.
func (o *SalamanderObfuscator) ObfuscateTo(in, out []byte) int {
	if o == nil || len(in) == 0 || len(out) < len(in)+SalamanderSaltLen {
		return 0
	}
	o.nextSalt(out[:SalamanderSaltLen])
	mask := o.deriveMask(out[:SalamanderSaltLen])
	dst := out[SalamanderSaltLen : SalamanderSaltLen+len(in)]
	for i, b := range in {
		dst[i] = b ^ mask[i%salamanderKeyLen]
	}
	return len(in) + SalamanderSaltLen
}

// DeobfuscateTo writes the deobfuscated payload from in into out and returns the payload length.
// Returns 0 if in is shorter than or equal to SalamanderSaltLen or out is too small.
// Never mutates in.
func (o *SalamanderObfuscator) DeobfuscateTo(in, out []byte) int {
	if o == nil || len(in) <= SalamanderSaltLen {
		return 0
	}
	payloadLen := len(in) - SalamanderSaltLen
	if len(out) < payloadLen {
		return 0
	}
	mask := o.deriveMask(in[:SalamanderSaltLen])
	src := in[SalamanderSaltLen:]
	for i, b := range src {
		out[i] = b ^ mask[i%salamanderKeyLen]
	}
	return payloadLen
}
