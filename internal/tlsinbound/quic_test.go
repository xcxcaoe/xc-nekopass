package tlsinbound

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"testing"
)

func buildTestTLSClientHello(sni string) []byte {
	var exts []byte
	if sni != "" {
		host := []byte(sni)
		sniExt := make([]byte, 9+len(host))
		binary.BigEndian.PutUint16(sniExt[0:2], 0)
		binary.BigEndian.PutUint16(sniExt[2:4], uint16(5+len(host)))
		binary.BigEndian.PutUint16(sniExt[4:6], uint16(3+len(host)))
		sniExt[6] = 0
		binary.BigEndian.PutUint16(sniExt[7:9], uint16(len(host)))
		copy(sniExt[9:], host)
		exts = append(exts, sniExt...)
	}
	// supported_versions (TLS 1.3)
	exts = append(exts, 0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04)

	body := make([]byte, 0, 128+len(exts))
	body = append(body, 0x03, 0x03)
	rnd := make([]byte, 32)
	_, _ = rand.Read(rnd)
	body = append(body, rnd...)
	body = append(body, 0x00)
	body = append(body, 0x00, 0x02, 0x13, 0x01)
	body = append(body, 0x01, 0x00)
	body = append(body, byte(len(exts)>>8), byte(len(exts)))
	body = append(body, exts...)

	hs := make([]byte, 4+len(body))
	hs[0] = 1
	hs[1] = byte(len(body) >> 16)
	hs[2] = byte(len(body) >> 8)
	hs[3] = byte(len(body))
	copy(hs[4:], body)
	return hs
}

func buildTestQUICInitialPacket(t *testing.T, version uint32, dcid []byte, offset uint64, cryptoChunk []byte) []byte {
	t.Helper()
	var salt []byte
	var firstByte byte
	var keyLabel, ivLabel, hpLabel string
	if version == quicVersion2 {
		salt = quicV2Salt
		firstByte = 0xd1 // long header, fixed bit, type=1 (Initial v2), 2-byte pn
		keyLabel, ivLabel, hpLabel = "quicv2 key", "quicv2 iv", "quicv2 hp"
	} else {
		salt = quicV1Salt
		firstByte = 0xc1 // long header, fixed bit, type=0 (Initial v1), 2-byte pn
		keyLabel, ivLabel, hpLabel = "quic key", "quic iv", "quic hp"
	}

	scid := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	// CRYPTO frame: type=0x06, offset (2-byte varint), len (2-byte varint), data
	frame := make([]byte, 0, 5+len(cryptoChunk))
	frame = append(frame, 0x06)
	frame = append(frame, byte(0x40|(offset>>8)), byte(offset))
	frame = append(frame, byte(0x40|(len(cryptoChunk)>>8)), byte(len(cryptoChunk)))
	frame = append(frame, cryptoChunk...)

	pn := []byte{0x00, 0x00}
	headerLen := 1 + 4 + 1 + len(dcid) + 1 + len(scid) + 1 + 2 + len(pn)
	padLen := 0
	if headerLen+len(frame)+16 < 1200 {
		padLen = 1200 - headerLen - len(frame) - 16
	}
	payload := append(frame, make([]byte, padLen)...)
	payloadAndTagLen := len(pn) + len(payload) + 16

	header := make([]byte, 0, headerLen)
	header = append(header, firstByte)
	ver := make([]byte, 4)
	binary.BigEndian.PutUint32(ver, version)
	header = append(header, ver...)
	header = append(header, byte(len(dcid)))
	header = append(header, dcid...)
	header = append(header, byte(len(scid)))
	header = append(header, scid...)
	header = append(header, 0x00) // token len
	header = append(header, byte(0x40|(payloadAndTagLen>>8)), byte(payloadAndTagLen))
	header = append(header, pn...)

	initialSecret := hkdfExtractSHA256(salt, dcid)
	clientSecret := hkdfExpandLabelSHA256(initialSecret, "client in", 32)
	key := hkdfExpandLabelSHA256(clientSecret, keyLabel, 16)
	iv := hkdfExpandLabelSHA256(clientSecret, ivLabel, 12)
	hp := hkdfExpandLabelSHA256(clientSecret, hpLabel, 16)

	aesBlock, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(aesBlock)
	if err != nil {
		t.Fatal(err)
	}
	ct := gcm.Seal(nil, iv, payload, header)

	hpBlock, err := aes.NewCipher(hp)
	if err != nil {
		t.Fatal(err)
	}
	var mask [16]byte
	hpBlock.Encrypt(mask[:], ct[4-len(pn):4-len(pn)+16])

	out := append(append([]byte(nil), header...), ct...)
	out[0] ^= mask[0] & 0x0f
	pnOff := len(header) - len(pn)
	out[pnOff] ^= mask[1]
	out[pnOff+1] ^= mask[2]
	return out
}

func TestReadQUICInitialSNI(t *testing.T) {
	dcid := []byte{0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08}
	hello := buildTestTLSClientHello("Updates.CDN-Apple.com")

	pktV1 := buildTestQUICInitialPacket(t, quicVersion1, dcid, 0, hello)
	got, err := ReadQUICInitialSNI(pktV1)
	if err != nil || got != "updates.cdn-apple.com" {
		t.Fatalf("QUIC v1 SNI mismatch: got=%q err=%v", got, err)
	}

	pktV2 := buildTestQUICInitialPacket(t, quicVersion2, dcid, 0, hello)
	got, err = ReadQUICInitialSNI(pktV2)
	if err != nil || got != "updates.cdn-apple.com" {
		t.Fatalf("QUIC v2 SNI mismatch: got=%q err=%v", got, err)
	}

	emptyHello := buildTestTLSClientHello("")
	pktEmpty := buildTestQUICInitialPacket(t, quicVersion1, dcid, 0, emptyHello)
	got, err = ReadQUICInitialSNI(pktEmpty)
	if err != nil || got != "" {
		t.Fatalf("expected empty SNI, got=%q err=%v", got, err)
	}

	// Multi-packet reassembly (e.g. post-quantum large ClientHello split across 2 Initial packets)
	split := len(hello) / 2
	p1 := buildTestQUICInitialPacket(t, quicVersion1, dcid, 0, hello[:split])
	p2 := buildTestQUICInitialPacket(t, quicVersion1, dcid, uint64(split), hello[split:])
	var buf QUICCryptoBuffer
	_, chunks1, err := ExtractQUICInitialCrypto(p1)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range chunks1 {
		if err := buf.Add(c.Offset, c.Data); err != nil {
			t.Fatal(err)
		}
	}
	if _, complete, err := ParseQUICClientHelloSNI(buf.ContiguousPrefix()); err != nil || complete {
		t.Fatalf("expected incomplete after first fragment, complete=%v err=%v", complete, err)
	}
	_, chunks2, err := ExtractQUICInitialCrypto(p2)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range chunks2 {
		if err := buf.Add(c.Offset, c.Data); err != nil {
			t.Fatal(err)
		}
	}
	got, complete, err := ParseQUICClientHelloSNI(buf.ContiguousPrefix())
	if err != nil || !complete || got != "updates.cdn-apple.com" {
		t.Fatalf("reassembled SNI mismatch: got=%q complete=%v err=%v", got, complete, err)
	}

	// Random garbage UDP packet must fail cleanly.
	if _, err := ReadQUICInitialSNI([]byte("not a quic packet at all")); err == nil {
		t.Fatal("expected error for garbage UDP packet")
	}
}
