package agent

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"net"
	"path/filepath"
	"testing"
	"time"

	pb "github.com/nekopass/nekopass/internal/protocol"
	"google.golang.org/protobuf/proto"
)

func buildTestQUICInitialForAgent(t *testing.T, sni string) []byte {
	t.Helper()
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

	dcid := []byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}
	scid := []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x01}
	frame := make([]byte, 0, 4+len(hs))
	frame = append(frame, 0x06, 0x00, byte(0x40|(len(hs)>>8)), byte(len(hs)))
	frame = append(frame, hs...)

	pn := []byte{0x00, 0x00}
	headerLen := 1 + 4 + 1 + len(dcid) + 1 + len(scid) + 1 + 2 + len(pn)
	padLen := max(0, 1200-headerLen-len(frame)-16)
	payload := append(frame, make([]byte, padLen)...)
	payloadAndTagLen := len(pn) + len(payload) + 16

	header := make([]byte, 0, headerLen)
	header = append(header, 0xc1, 0x00, 0x00, 0x00, 0x01)
	header = append(header, byte(len(dcid)))
	header = append(header, dcid...)
	header = append(header, byte(len(scid)))
	header = append(header, scid...)
	header = append(header, 0x00, byte(0x40|(payloadAndTagLen>>8)), byte(payloadAndTagLen))
	header = append(header, pn...)

	salt := []byte{0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a}
	hkdfExtract := func(s, ikm []byte) []byte {
		m := hmac.New(sha256.New, s)
		m.Write(ikm)
		return m.Sum(nil)
	}
	hkdfExpand := func(sec []byte, label string, n int) []byte {
		fl := "tls13 " + label
		info := make([]byte, 2+1+len(fl)+2)
		binary.BigEndian.PutUint16(info[:2], uint16(n))
		info[2] = byte(len(fl))
		copy(info[3:], fl)
		info[3+len(fl)+1] = 1
		m := hmac.New(sha256.New, sec)
		m.Write(info)
		return m.Sum(nil)[:n]
	}
	initSec := hkdfExtract(salt, dcid)
	cliSec := hkdfExpand(initSec, "client in", 32)
	key := hkdfExpand(cliSec, "quic key", 16)
	iv := hkdfExpand(cliSec, "quic iv", 12)
	hp := hkdfExpand(cliSec, "quic hp", 16)

	aesBlk, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(aesBlk)
	ct := gcm.Seal(nil, iv, payload, header)

	hpBlk, _ := aes.NewCipher(hp)
	var mask [16]byte
	hpBlk.Encrypt(mask[:], ct[4-len(pn):4-len(pn)+16])

	out := append(append([]byte(nil), header...), ct...)
	out[0] ^= mask[0] & 0x0f
	pnOff := len(header) - len(pn)
	out[pnOff] ^= mask[1]
	out[pnOff+1] ^= mask[2]
	return out
}

func TestQUICSharedInboundSNIRoutingAndAntiScanning(t *testing.T) {
	// Start two local UDP echo backends representing two distinct Hysteria2/TUIC targets.
	startTaggedEcho := func(tag string) string {
		pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { pc.Close() })
		go func() {
			buf := make([]byte, 65535)
			for {
				n, addr, err := pc.ReadFromUDP(buf)
				if err != nil {
					return
				}
				reply := append([]byte(tag+":"), buf[:n]...)
				_, _ = pc.WriteToUDP(reply, addr)
			}
		}()
		return pc.LocalAddr().String()
	}

	targetA := startTaggedEcho("BACKEND-A")
	targetB := startTaggedEcho("BACKEND-B")

	// Reserve a free UDP port for the shared QUIC inbound.
	probeSock, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	sharedPort := probeSock.LocalAddr().(*net.UDPAddr).Port
	probeSock.Close()

	st, err := OpenState(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	e, err := NewEngine(st, 100)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(e.Close)

	msg := &pb.ControlMessage{
		Revision: 1,
		Node: &pb.NodeConfig{
			NodeId:                1,
			Enabled:               true,
			ListenHost:            "127.0.0.1",
			DialTimeoutSeconds:    5,
			IdleTimeoutSeconds:    60,
			UdpIdleTimeoutSeconds: 30,
			MaxConnections:        100,
			TlsInboundOnly:        true,
			TlsInbounds: []*pb.SharedTLSInbound{
				{
					Id:                      10,
					Port:                    int32(sharedPort),
					Enabled:                 true,
					RejectEmptySni:          true,
					Passthrough:             true,
					MaxHandshakes:           64,
					HandshakeTimeoutSeconds: 5,
				},
			},
		},
		Users: []*pb.UserPolicy{
			{Id: 1, Enabled: true, QuotaUnlimited: true, QuotaEpoch: 1},
		},
		Rules: []*pb.Rule{
			{Id: 101, UserId: 1, Protocol: "udp", TlsInboundId: 10, SniNames: []string{"updates.cdn-apple.com"}, Targets: []string{targetA}, Enabled: true},
			{Id: 102, UserId: 1, Protocol: "udp", TlsInboundId: 10, SniNames: []string{"swdist.apple.com"}, Targets: []string{targetB}, Enabled: true},
		},
	}
	if err := e.Apply(msg); err != nil {
		t.Fatal(err)
	}
	if e.syncError != "" {
		t.Fatalf("unexpected sync error: %s", e.syncError)
	}

	sharedAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: sharedPort}

	// 1. Authorized SNI A routes to BACKEND-A and subsequent non-Initial UDP packets reuse the session.
	cliA, err := net.DialUDP("udp", nil, sharedAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer cliA.Close()
	initA := buildTestQUICInitialForAgent(t, "updates.cdn-apple.com")
	if _, err := cliA.Write(initA); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4096)
	_ = cliA.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := cliA.Read(buf)
	if err != nil || !bytes.HasPrefix(buf[:n], []byte("BACKEND-A:")) {
		t.Fatalf("expected BACKEND-A echo for updates.cdn-apple.com, got err=%v prefix=%q", err, string(buf[:min(n, 20)]))
	}
	// Follow-up 1-RTT short header packet must bypass SNI inspection and route directly to BACKEND-A.
	if _, err := cliA.Write([]byte("short-header-app-data")); err != nil {
		t.Fatal(err)
	}
	_ = cliA.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err = cliA.Read(buf)
	if err != nil || string(buf[:n]) != "BACKEND-A:short-header-app-data" {
		t.Fatalf("expected follow-up packet on BACKEND-A, got err=%v data=%q", err, string(buf[:n]))
	}

	// 2. Authorized SNI B routes to BACKEND-B on the exact same UDP port.
	cliB, err := net.DialUDP("udp", nil, sharedAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer cliB.Close()
	if _, err := cliB.Write(buildTestQUICInitialForAgent(t, "swdist.apple.com")); err != nil {
		t.Fatal(err)
	}
	_ = cliB.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err = cliB.Read(buf)
	if err != nil || !bytes.HasPrefix(buf[:n], []byte("BACKEND-B:")) {
		t.Fatalf("expected BACKEND-B echo for swdist.apple.com, got err=%v", err)
	}

	// 3. Anti-scanning probes (unknown SNI, empty SNI, garbage UDP probe) must be silently dropped (0 reply).
	for _, probe := range [][]byte{
		buildTestQUICInitialForAgent(t, "probe.gfw.test"),
		buildTestQUICInitialForAgent(t, ""),
		[]byte("random-udp-scanner-probe-bytes"),
	} {
		probeCli, err := net.DialUDP("udp", nil, sharedAddr)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = probeCli.Write(probe)
		_ = probeCli.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
		n, err := probeCli.Read(buf)
		probeCli.Close()
		if err == nil {
			t.Fatalf("anti-scanning probe should be silently dropped, got %d bytes", n)
		}
	}
}

func TestQUICPortHoppingAndDCIDMigration(t *testing.T) {
	// Verify protobuf wire round-trip for SharedTLSInbound.QuicHopPorts.
	pbOrig := &pb.SharedTLSInbound{Id: 7, Port: 20530, Enabled: true, Passthrough: true, QuicHopPorts: "20531-20580"}
	wire, err := proto.Marshal(pbOrig)
	if err != nil {
		t.Fatalf("proto marshal failed: %v", err)
	}
	var pbDecoded pb.SharedTLSInbound
	if err := proto.Unmarshal(wire, &pbDecoded); err != nil {
		t.Fatalf("proto unmarshal failed: %v", err)
	}
	if pbDecoded.GetQuicHopPorts() != "20531-20580" {
		t.Fatalf("expected QuicHopPorts=20531-20580 after round-trip, got %q", pbDecoded.GetQuicHopPorts())
	}

	serverSCID := []byte{0x91, 0x82, 0x73, 0x64, 0x55, 0x46, 0x37, 0x28}
	// Mock Hysteria2/QUIC backend: replies with a QUIC v1 Long Header Server Initial
	// carrying serverSCID on first packet, and echoes subsequent 1-RTT packets.
	backendPC, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { backendPC.Close() })
	go func() {
		buf := make([]byte, 65535)
		for {
			n, addr, err := backendPC.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if n >= 5 && buf[0]&0xc0 == 0xc0 {
				// Reply with QUIC v1 Server Initial Long Header containing serverSCID.
				resp := make([]byte, 0, 64)
				resp = append(resp, 0xc0, 0x00, 0x00, 0x00, 0x01)
				resp = append(resp, 0x08, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x01) // DCID = client SCID
				resp = append(resp, byte(len(serverSCID)))
				resp = append(resp, serverSCID...)
				resp = append(resp, 0x00, 0x10)
				resp = append(resp, []byte("SERVER-INITIAL-OK")...)
				_, _ = backendPC.WriteToUDP(resp, addr)
			} else {
				reply := append([]byte("HOP-ECHO:"), buf[:n]...)
				_, _ = backendPC.WriteToUDP(reply, addr)
			}
		}
	}()

	// Reserve two free UDP ports: primaryPort and hopPort.
	reservePort := func() int {
		pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			t.Fatal(err)
		}
		p := pc.LocalAddr().(*net.UDPAddr).Port
		pc.Close()
		return p
	}
	primaryPort := reservePort()
	hopPort := reservePort()
	for hopPort == primaryPort {
		hopPort = reservePort()
	}

	st, err := OpenState(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	e, err := NewEngine(st, 100)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(e.Close)

	msg := &pb.ControlMessage{
		Revision: 1,
		Node: &pb.NodeConfig{
			NodeId:                1,
			Enabled:               true,
			ListenHost:            "127.0.0.1",
			DialTimeoutSeconds:    5,
			IdleTimeoutSeconds:    60,
			UdpIdleTimeoutSeconds: 30,
			MaxConnections:        100,
			TlsInbounds: []*pb.SharedTLSInbound{
				{
					Id:                      20,
					Port:                    int32(primaryPort),
					QuicHopPorts:            fmt.Sprintf("%d", hopPort),
					Enabled:                 true,
					RejectEmptySni:          true,
					Passthrough:             true,
					MaxHandshakes:           64,
					HandshakeTimeoutSeconds: 5,
				},
			},
		},
		Users: []*pb.UserPolicy{{Id: 1, Enabled: true, QuotaUnlimited: true, QuotaEpoch: 1}},
		Rules: []*pb.Rule{
			{Id: 201, UserId: 1, Protocol: "udp", TlsInboundId: 20, SniNames: []string{"updates.cdn-apple.com"}, Targets: []string{backendPC.LocalAddr().String()}, Enabled: true},
		},
	}
	if err := e.Apply(msg); err != nil {
		t.Fatal(err)
	}
	if e.syncError != "" {
		t.Fatalf("unexpected sync error: %s", e.syncError)
	}

	buf := make([]byte, 4096)

	// 1. Perform initial QUIC handshake on primaryPort.
	cli1, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: primaryPort})
	if err != nil {
		t.Fatal(err)
	}
	defer cli1.Close()
	if _, err := cli1.Write(buildTestQUICInitialForAgent(t, "updates.cdn-apple.com")); err != nil {
		t.Fatal(err)
	}
	_ = cli1.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := cli1.Read(buf)
	if err != nil || !bytes.Contains(buf[:n], []byte("SERVER-INITIAL-OK")) {
		t.Fatalf("expected SERVER-INITIAL-OK on primaryPort, got err=%v n=%d", err, n)
	}

	// 2. Simulate Hysteria2 port hopping: open a brand-new local UDP socket (new source port!)
	// aimed at hopPort, and send a 1-RTT Short Header packet carrying serverSCID as DCID.
	cliHop, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: hopPort})
	if err != nil {
		t.Fatal(err)
	}
	defer cliHop.Close()
	shortHdrPkt := make([]byte, 0, 32)
	shortHdrPkt = append(shortHdrPkt, 0x43) // Short Header (0x40 fixed bit set, 0x80 clear)
	shortHdrPkt = append(shortHdrPkt, serverSCID...)
	shortHdrPkt = append(shortHdrPkt, []byte("MIGRATED-1RTT-PAYLOAD")...)
	if _, err := cliHop.Write(shortHdrPkt); err != nil {
		t.Fatal(err)
	}
	_ = cliHop.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err = cliHop.Read(buf)
	if err != nil || !bytes.HasPrefix(buf[:n], []byte("HOP-ECHO:")) || !bytes.Contains(buf[:n], []byte("MIGRATED-1RTT-PAYLOAD")) {
		t.Fatalf("expected seamless migrated echo on hopPort, got err=%v data=%q", err, string(buf[:n]))
	}

	// 3. Anti-scanning on hopPort: forged 1-RTT packet with unknown DCID, unknown SNI,
	// and random garbage must all be silently dropped (0 reply).
	forged1RTT := append([]byte{0x43, 0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04}, []byte("forged")...)
	for _, probe := range [][]byte{
		forged1RTT,
		buildTestQUICInitialForAgent(t, "probe.gfw.test"),
		[]byte("scanner-probe-on-hop-port"),
	} {
		probeCli, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: hopPort})
		if err != nil {
			t.Fatal(err)
		}
		_, _ = probeCli.Write(probe)
		_ = probeCli.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
		n, err := probeCli.Read(buf)
		probeCli.Close()
		if err == nil {
			t.Fatalf("hopPort anti-scanning probe should be silently dropped, got %d bytes", n)
		}
	}
}

func TestUDPBudgetExactAccountingAndSmallGrantFallback(t *testing.T) {
	st, err := OpenState(filepath.Join(t.TempDir(), "budget.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	// Grant only 4096 bytes (< udpBudgetBatch=60KiB) to verify fallback reservation and exact refund.
	a := newAccount(9, DiskUser{Epoch: 1, Issued: 4096, Metered: true}, st)
	if err := a.configure(&pb.UserPolicy{
		Id:                 9,
		Enabled:            true,
		QuotaEpoch:         1,
		Issued:             4096,
		MeteringConfigured: true,
	}); err != nil {
		t.Fatal(err)
	}

	b := newUDPBudget(a, nil, 10000) // 1.0x rate
	for i := 0; i < 3; i++ {
		ok, fatal := b.consume(1200)
		if !ok || fatal {
			t.Fatalf("packet %d should fit within 4096 grant, got ok=%v fatal=%v", i, ok, fatal)
		}
	}
	// 4th 1200B packet exceeds remaining 496B grant -> must fail fatally.
	if ok, fatal := b.consume(1200); ok || !fatal {
		t.Fatalf("expected 4th packet to exhaust grant, got ok=%v fatal=%v", ok, fatal)
	}
	b.flush()

	a.mu.Lock()
	gotTraffic := a.disk.Traffic
	gotCharged := a.disk.Charged
	a.mu.Unlock()
	if gotTraffic != 3600 || gotCharged != 3600 {
		t.Fatalf("expected exact accounting 3600/3600, got traffic=%d charged=%d", gotTraffic, gotCharged)
	}
}
