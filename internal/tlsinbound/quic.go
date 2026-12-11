package tlsinbound

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
)

var (
	// RFC 9001 Section 5.2 (QUIC v1) and RFC 9369 Section 3.3.1 (QUIC v2).
	quicV1Salt = []byte{0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a}
	quicV2Salt = []byte{0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9}

	errNotQUICInitial = errors.New("not a valid QUIC Initial packet")
)

const (
	quicVersion1 uint32 = 0x00000001
	quicVersion2 uint32 = 0x6b3343cf
)

// QUICCryptoChunk represents a single CRYPTO frame extracted from a decrypted QUIC Initial packet.
type QUICCryptoChunk struct {
	Offset uint64
	Data   []byte
}

func hkdfExtractSHA256(salt, ikm []byte) []byte {
	mac := hmac.New(sha256.New, salt)
	mac.Write(ikm)
	return mac.Sum(nil)
}

func hkdfExpandLabelSHA256(secret []byte, label string, length int) []byte {
	fullLabel := "tls13 " + label
	info := make([]byte, 2+1+len(fullLabel)+1+1)
	binary.BigEndian.PutUint16(info[0:2], uint16(length))
	info[2] = byte(len(fullLabel))
	copy(info[3:], fullLabel)
	info[3+len(fullLabel)] = 0 // empty context
	info[4+len(fullLabel)] = 1 // HKDF block counter 1 (length <= 32)
	mac := hmac.New(sha256.New, secret)
	mac.Write(info)
	return mac.Sum(nil)[:length]
}

func readQUICVarint(b []byte) (uint64, int, bool) {
	if len(b) == 0 {
		return 0, 0, false
	}
	prefix := b[0] >> 6
	n := 1 << prefix
	if len(b) < n {
		return 0, 0, false
	}
	v := uint64(b[0] & 0x3f)
	for i := 1; i < n; i++ {
		v = (v << 8) | uint64(b[i])
	}
	return v, n, true
}

// ExtractQUICInitialCrypto decrypts a QUIC v1/v2 Initial packet using the public RFC initial salt
// and returns the DCID and any CRYPTO frames contained inside. No server private key is needed.
func ExtractQUICInitialCrypto(datagram []byte) (dcid []byte, chunks []QUICCryptoChunk, err error) {
	// Long header minimum: 1 (flags) + 4 (version) + 1 (dcid len) + 1 (scid len) + 1 (token len) + 1 (len) + 4 (pn) + 16 (sample/tag)
	if len(datagram) < 32 {
		return nil, nil, errNotQUICInitial
	}
	first := datagram[0]
	// Must have Long Header bit (0x80) and Fixed Bit (0x40).
	if first&0xc0 != 0xc0 {
		return nil, nil, errNotQUICInitial
	}
	version := binary.BigEndian.Uint32(datagram[1:5])
	pktType := (first >> 4) & 0x03
	var salt []byte
	var keyLabel, ivLabel, hpLabel string
	switch version {
	case quicVersion1:
		if pktType != 0x00 {
			return nil, nil, errNotQUICInitial
		}
		salt = quicV1Salt
		keyLabel, ivLabel, hpLabel = "quic key", "quic iv", "quic hp"
	case quicVersion2:
		if pktType != 0x01 {
			return nil, nil, errNotQUICInitial
		}
		salt = quicV2Salt
		keyLabel, ivLabel, hpLabel = "quicv2 key", "quicv2 iv", "quicv2 hp"
	default:
		return nil, nil, errNotQUICInitial
	}

	pos := 5
	dcidLen := int(datagram[pos])
	pos++
	if dcidLen > 20 || pos+dcidLen+1 > len(datagram) {
		return nil, nil, errNotQUICInitial
	}
	dcid = append([]byte(nil), datagram[pos:pos+dcidLen]...)
	pos += dcidLen

	scidLen := int(datagram[pos])
	pos++
	if scidLen > 20 || pos+scidLen >= len(datagram) {
		return nil, nil, errNotQUICInitial
	}
	pos += scidLen

	tokenLen, n, ok := readQUICVarint(datagram[pos:])
	if !ok || tokenLen > uint64(len(datagram)-pos-n) {
		return nil, nil, errNotQUICInitial
	}
	pos += n + int(tokenLen)

	payloadLen, n, ok := readQUICVarint(datagram[pos:])
	if !ok || payloadLen < 20 || payloadLen > uint64(len(datagram)-pos-n) {
		return nil, nil, errNotQUICInitial
	}
	pos += n
	pnOffset := pos
	packetEnd := pnOffset + int(payloadLen)
	if pnOffset+4+16 > packetEnd {
		return nil, nil, errNotQUICInitial
	}

	initialSecret := hkdfExtractSHA256(salt, dcid)
	clientSecret := hkdfExpandLabelSHA256(initialSecret, "client in", 32)
	key := hkdfExpandLabelSHA256(clientSecret, keyLabel, 16)
	iv := hkdfExpandLabelSHA256(clientSecret, ivLabel, 12)
	hp := hkdfExpandLabelSHA256(clientSecret, hpLabel, 16)

	hpBlock, err := aes.NewCipher(hp)
	if err != nil {
		return nil, nil, errNotQUICInitial
	}
	var mask [16]byte
	hpBlock.Encrypt(mask[:], datagram[pnOffset+4:pnOffset+20])

	unprotectedFirst := first ^ (mask[0] & 0x0f)
	pnLen := int(unprotectedFirst&0x03) + 1
	if pnOffset+pnLen+16 > packetEnd {
		return nil, nil, errNotQUICInitial
	}

	aad := make([]byte, pnOffset+pnLen)
	copy(aad, datagram[:pnOffset+pnLen])
	aad[0] = unprotectedFirst
	var pn uint64
	for i := 0; i < pnLen; i++ {
		b := datagram[pnOffset+i] ^ mask[1+i]
		aad[pnOffset+i] = b
		pn = (pn << 8) | uint64(b)
	}

	nonce := make([]byte, 12)
	copy(nonce, iv)
	for i := 0; i < 8; i++ {
		nonce[11-i] ^= byte(pn >> (8 * i))
	}

	aesBlock, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, errNotQUICInitial
	}
	gcm, err := cipher.NewGCM(aesBlock)
	if err != nil {
		return nil, nil, errNotQUICInitial
	}
	plaintext, err := gcm.Open(nil, nonce, datagram[pnOffset+pnLen:packetEnd], aad)
	if err != nil {
		return nil, nil, errNotQUICInitial
	}

	chunks, err = parseQUICInitialFrames(plaintext)
	if err != nil {
		return nil, nil, err
	}
	return dcid, chunks, nil
}

func parseQUICInitialFrames(b []byte) ([]QUICCryptoChunk, error) {
	var chunks []QUICCryptoChunk
	pos := 0
	for pos < len(b) {
		frameType, n, ok := readQUICVarint(b[pos:])
		if !ok {
			return nil, errNotQUICInitial
		}
		pos += n
		switch frameType {
		case 0x00, 0x01: // PADDING, PING
			continue
		case 0x02, 0x03: // ACK / ACK_ECN
			// Largest Ack, Ack Delay, Ack Range Count, First Ack Range
			var rangeCount uint64
			for i := 0; i < 4; i++ {
				v, vn, vok := readQUICVarint(b[pos:])
				if !vok {
					return nil, errNotQUICInitial
				}
				if i == 2 {
					rangeCount = v
				}
				pos += vn
			}
			for i := uint64(0); i < rangeCount; i++ {
				for j := 0; j < 2; j++ {
					_, vn, vok := readQUICVarint(b[pos:])
					if !vok {
						return nil, errNotQUICInitial
					}
					pos += vn
				}
			}
			if frameType == 0x03 {
				for i := 0; i < 3; i++ {
					_, vn, vok := readQUICVarint(b[pos:])
					if !vok {
						return nil, errNotQUICInitial
					}
					pos += vn
				}
			}
		case 0x06: // CRYPTO
			offset, on, ok1 := readQUICVarint(b[pos:])
			if !ok1 {
				return nil, errNotQUICInitial
			}
			pos += on
			length, ln, ok2 := readQUICVarint(b[pos:])
			if !ok2 || length > uint64(len(b)-pos-ln) || offset > maxClientHello || length > maxClientHello {
				return nil, errNotQUICInitial
			}
			pos += ln
			data := make([]byte, int(length))
			copy(data, b[pos:pos+int(length)])
			pos += int(length)
			chunks = append(chunks, QUICCryptoChunk{Offset: offset, Data: data})
		case 0x1c: // CONNECTION_CLOSE (transport)
			return chunks, nil
		default:
			// Initial packets may only contain PADDING, PING, ACK, CRYPTO, CONNECTION_CLOSE.
			return chunks, nil
		}
	}
	return chunks, nil
}

// ParseQUICClientHelloSNI parses a TLS 1.3 Handshake ClientHello reassembled from QUIC CRYPTO frames.
// When complete is false and err is nil, more CRYPTO frames are needed (e.g. post-quantum key shares).
func ParseQUICClientHelloSNI(handshake []byte) (name string, complete bool, err error) {
	if len(handshake) < 4 {
		return "", false, nil
	}
	if handshake[0] != 1 {
		return "", false, errClientHello
	}
	size := int(handshake[1])<<16 | int(handshake[2])<<8 | int(handshake[3])
	if size > maxClientHello-4 {
		return "", false, errClientHello
	}
	if len(handshake) < size+4 {
		return "", false, nil
	}
	name, err = parseClientHello(handshake[4 : size+4])
	if err != nil {
		return "", false, err
	}
	return name, true, nil
}

// QUICCryptoBuffer reassembles contiguous CRYPTO stream bytes starting at offset 0.
type QUICCryptoBuffer struct {
	data   []byte
	filled []bool
}

func (b *QUICCryptoBuffer) Add(offset uint64, chunk []byte) error {
	if len(chunk) == 0 {
		return nil
	}
	end := offset + uint64(len(chunk))
	if offset > maxClientHello || end > maxClientHello {
		return errClientHello
	}
	need := int(end)
	if need > len(b.data) {
		nd := make([]byte, need)
		copy(nd, b.data)
		b.data = nd
		nf := make([]bool, need)
		copy(nf, b.filled)
		b.filled = nf
	}
	for i, v := range chunk {
		idx := int(offset) + i
		b.data[idx] = v
		b.filled[idx] = true
	}
	return nil
}

func (b *QUICCryptoBuffer) ContiguousPrefix() []byte {
	n := 0
	for n < len(b.filled) && b.filled[n] {
		n++
	}
	return b.data[:n]
}

// ReadQUICInitialSNI extracts the SNI from a single-datagram QUIC v1/v2 Initial packet.
func ReadQUICInitialSNI(datagram []byte) (string, error) {
	_, chunks, err := ExtractQUICInitialCrypto(datagram)
	if err != nil {
		return "", err
	}
	var buf QUICCryptoBuffer
	for _, c := range chunks {
		if err := buf.Add(c.Offset, c.Data); err != nil {
			return "", err
		}
	}
	name, complete, err := ParseQUICClientHelloSNI(buf.ContiguousPrefix())
	if err != nil || !complete {
		return "", errClientHello
	}
	return name, nil
}

// ExtractQUICLongHeaderSCID extracts the plaintext Source Connection ID from a
// QUIC v1/v2 Long Header packet (e.g. Server Initial or Handshake).
// Returns ok=false if the packet is not a valid QUIC v1/v2 Long Header or the
// SCID length is outside [4, 20] bytes.
func ExtractQUICLongHeaderSCID(datagram []byte) ([]byte, bool) {
	if len(datagram) < 11 {
		return nil, false
	}
	if datagram[0]&0xc0 != 0xc0 {
		return nil, false
	}
	version := binary.BigEndian.Uint32(datagram[1:5])
	if version != quicVersion1 && version != quicVersion2 {
		return nil, false
	}
	dcidLen := int(datagram[5])
	if dcidLen > 20 || 6+dcidLen >= len(datagram) {
		return nil, false
	}
	scidOffset := 6 + dcidLen
	scidLen := int(datagram[scidOffset])
	if scidLen < 4 || scidLen > 20 || scidOffset+1+scidLen > len(datagram) {
		return nil, false
	}
	out := make([]byte, scidLen)
	copy(out, datagram[scidOffset+1:scidOffset+1+scidLen])
	return out, true
}
