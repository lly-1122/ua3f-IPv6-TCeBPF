//go:build linux

package tc

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

const (
	tcxNext = ^uint32(0) // TCX_NEXT = -1
	tcxDrop = uint32(2)  // TCX_DROP = 2
)

func TestDefaultRouteMatchers(t *testing.T) {
	_, v4Zero, _ := net.ParseCIDR("0.0.0.0/0")
	_, v4Sub, _ := net.ParseCIDR("198.51.100.0/24")
	_, v6Zero, _ := net.ParseCIDR("::/0")
	_, v6Sub, _ := net.ParseCIDR("2001:db8::/32")

	if !isIPv4DefaultRoute(nil) || !isIPv4DefaultRoute(v4Zero) {
		t.Fatalf("expected nil and 0.0.0.0/0 to match IPv4 default route")
	}
	if isIPv4DefaultRoute(v4Sub) || isIPv4DefaultRoute(v6Zero) {
		t.Fatalf("unexpected IPv4 default route match")
	}

	if !isIPv6DefaultRoute(nil) || !isIPv6DefaultRoute(v6Zero) {
		t.Fatalf("expected nil and ::/0 to match IPv6 default route")
	}
	if isIPv6DefaultRoute(v6Sub) || isIPv6DefaultRoute(v4Zero) {
		t.Fatalf("unexpected IPv6 default route match")
	}
}

func TestCollectDefaultRouteInterfaces(t *testing.T) {
	_, v4Zero, _ := net.ParseCIDR("0.0.0.0/0")
	_, v4Sub, _ := net.ParseCIDR("198.51.100.0/24")
	_, v6Zero, _ := net.ParseCIDR("::/0")
	_, v6Src, _ := net.ParseCIDR("2001:db8:100::/60")

	v4Routes := []netlink.Route{
		{Dst: v4Zero, LinkIndex: 2, Type: unix.RTN_UNICAST},
		{Dst: v4Sub, LinkIndex: 3, Type: unix.RTN_UNICAST},
		{Dst: v4Zero, LinkIndex: 4, Type: unix.RTN_UNREACHABLE},
		{Dst: v4Zero, LinkIndex: 5, Type: unix.RTN_BLACKHOLE},
	}
	v6Routes := []netlink.Route{
		// Source-specific unicast default route (OpenWrt odhcp6c style)
		{Dst: v6Zero, Src: v6Src.IP, LinkIndex: 6, Type: unix.RTN_UNICAST},
		// Multipath unicast default route
		{Dst: nil, Type: unix.RTN_UNICAST, MultiPath: []*netlink.NexthopInfo{{LinkIndex: 7}, {LinkIndex: 8}}},
		// Non-unicast default routes (e.g. unreachable default on lo/other) must be ignored
		{Dst: v6Zero, LinkIndex: 9, Type: unix.RTN_UNREACHABLE},
		{Dst: v6Zero, LinkIndex: 10, Type: unix.RTN_PROHIBIT},
	}

	got := collectDefaultRouteInterfaces(v4Routes, v6Routes)
	for _, wantIdx := range []int{2, 6, 7, 8} {
		if !got[wantIdx] {
			t.Fatalf("expected ifindex %d in default route interfaces, got %v", wantIdx, got)
		}
	}
	for _, rejectIdx := range []int{3, 4, 5, 9, 10} {
		if got[rejectIdx] {
			t.Fatalf("unexpected ifindex %d in default route interfaces, got %v", rejectIdx, got)
		}
	}
}

func TestLoadTcSpec(t *testing.T) {
	spec, err := loadTc()
	if err != nil {
		t.Fatalf("loadTc failed: %v", err)
	}
	wantProgs := []string{
		"clear_tcp_syn_ts",
		"set_tcp_syn_window",
		"set_ip_id_zero",
		"set_ip_ttl",
		"block_quic",
	}
	for _, name := range wantProgs {
		if _, ok := spec.Programs[name]; !ok {
			t.Fatalf("missing BPF program %q in embedded tc spec", name)
		}
	}
	v, ok := spec.Variables["target_ttl"]
	if !ok || !v.Constant() {
		t.Fatalf("expected constant variable target_ttl in embedded tc spec")
	}
}

// --- Packet builders & RFC 1071 checksum helpers ---

func onesComplementChecksum(data []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(data); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(data[i : i+2]))
	}
	if len(data)%2 == 1 {
		sum += uint32(data[len(data)-1]) << 8
	}
	for (sum >> 16) != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func ipv4HeaderChecksum(hdr []byte) uint16 {
	cp := append([]byte(nil), hdr...)
	cp[10], cp[11] = 0, 0
	return onesComplementChecksum(cp)
}

func tcpChecksumIPv4(src, dst net.IP, tcpSeg []byte) uint16 {
	var buf []byte
	buf = append(buf, src.To4()...)
	buf = append(buf, dst.To4()...)
	buf = append(buf, 0, unix.IPPROTO_TCP)
	lenBuf := make([]byte, 2)
	binary.BigEndian.PutUint16(lenBuf, uint16(len(tcpSeg)))
	buf = append(buf, lenBuf...)

	cp := append([]byte(nil), tcpSeg...)
	cp[16], cp[17] = 0, 0
	buf = append(buf, cp...)
	return onesComplementChecksum(buf)
}

func tcpChecksumIPv6(src, dst net.IP, tcpSeg []byte) uint16 {
	var buf []byte
	buf = append(buf, src.To16()...)
	buf = append(buf, dst.To16()...)
	lenBuf := make([]byte, 4)
	binary.BigEndian.PutUint32(lenBuf, uint32(len(tcpSeg)))
	buf = append(buf, lenBuf...)
	buf = append(buf, 0, 0, 0, unix.IPPROTO_TCP)

	cp := append([]byte(nil), tcpSeg...)
	cp[16], cp[17] = 0, 0
	buf = append(buf, cp...)
	return onesComplementChecksum(buf)
}

func buildEthHdr(dstMAC []byte, etherType uint16) []byte {
	hdr := make([]byte, 14)
	copy(hdr[0:6], dstMAC)
	copy(hdr[6:12], []byte{0x02, 0x00, 0x00, 0x17, 0x3c, 0x72})
	binary.BigEndian.PutUint16(hdr[12:14], etherType)
	return hdr
}

func buildTCPHdr(sport, dport uint16, flags byte, win uint16, opts []byte) []byte {
	// Pad options to 4-byte boundary.
	padded := append([]byte(nil), opts...)
	for len(padded)%4 != 0 {
		padded = append(padded, 0x00)
	}
	hlen := 20 + len(padded)
	tcp := make([]byte, hlen)
	binary.BigEndian.PutUint16(tcp[0:2], sport)
	binary.BigEndian.PutUint16(tcp[2:4], dport)
	binary.BigEndian.PutUint32(tcp[4:8], 0x12345678)
	tcp[12] = byte((hlen / 4) << 4)
	tcp[13] = flags
	binary.BigEndian.PutUint16(tcp[14:16], win)
	copy(tcp[20:], padded)
	return tcp
}

func buildIPv4TCPPacket(dstMAC []byte, id uint16, ttl byte, flags byte, win uint16, opts []byte) (pkt []byte, ipOff, tcpOff int) {
	src := net.ParseIP("192.0.2.1").To4()
	dst := net.ParseIP("198.51.100.1").To4()
	tcp := buildTCPHdr(54321, 443, flags, win, opts)
	csum := tcpChecksumIPv4(src, dst, tcp)
	binary.BigEndian.PutUint16(tcp[16:18], csum)

	ip := make([]byte, 20)
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(len(ip)+len(tcp)))
	binary.BigEndian.PutUint16(ip[4:6], id)
	ip[8] = ttl
	ip[9] = unix.IPPROTO_TCP
	copy(ip[12:16], src)
	copy(ip[16:20], dst)
	binary.BigEndian.PutUint16(ip[10:12], ipv4HeaderChecksum(ip))

	eth := buildEthHdr(dstMAC, unix.ETH_P_IP)
	pkt = append(append(eth, ip...), tcp...)
	return pkt, len(eth), len(eth) + len(ip)
}

func buildIPv6Packet(dstMAC []byte, src, dst net.IP, hopLimit byte, extHdrs []byte, firstNextHdr byte, l4 []byte) (pkt []byte, ip6Off, l4Off int) {
	ip6 := make([]byte, 40)
	ip6[0] = 0x60 // version 6
	binary.BigEndian.PutUint16(ip6[4:6], uint16(len(extHdrs)+len(l4)))
	ip6[6] = firstNextHdr
	ip6[7] = hopLimit
	copy(ip6[8:24], src.To16())
	copy(ip6[24:40], dst.To16())

	eth := buildEthHdr(dstMAC, unix.ETH_P_IPV6)
	pkt = append(append(append(eth, ip6...), extHdrs...), l4...)
	return pkt, len(eth), len(eth) + len(ip6) + len(extHdrs)
}

func buildIPv6TCPPacket(dstMAC []byte, src, dst net.IP, hopLimit byte, extHdrs []byte, firstNextHdr byte, flags byte, win uint16, opts []byte) (pkt []byte, ip6Off, tcpOff int) {
	tcp := buildTCPHdr(54321, 443, flags, win, opts)
	csum := tcpChecksumIPv6(src, dst, tcp)
	binary.BigEndian.PutUint16(tcp[16:18], csum)
	return buildIPv6Packet(dstMAC, src, dst, hopLimit, extHdrs, firstNextHdr, tcp)
}

func buildUDPHdr(sport, dport uint16, payload []byte) []byte {
	udp := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint16(udp[0:2], sport)
	binary.BigEndian.PutUint16(udp[2:4], dport)
	binary.BigEndian.PutUint16(udp[4:6], uint16(len(udp)))
	copy(udp[8:], payload)
	return udp
}

func loadTestObjects(t *testing.T, ttl uint8) *tcObjects {
	t.Helper()
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Skipf("skipping kernel BPF test (rlimit): %v", err)
	}
	spec, err := loadTc()
	if err != nil {
		t.Fatalf("loadTc: %v", err)
	}
	if err := spec.Variables["target_ttl"].Set(ttl); err != nil {
		t.Fatalf("set target_ttl: %v", err)
	}
	var objs tcObjects
	if err := spec.LoadAndAssign(&objs, nil); err != nil {
		if errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) {
			t.Skipf("skipping kernel BPF test (insufficient privileges): %v", err)
		}
		t.Fatalf("BPF verifier / LoadAndAssign FAILED: %v", err)
	}
	t.Cleanup(func() { _ = objs.Close() })
	return &objs
}

func runProg(t *testing.T, prog *ebpf.Program, pkt []byte) (uint32, []byte) {
	t.Helper()
	out := make([]byte, len(pkt)+64)
	opts := &ebpf.RunOptions{
		Data:    pkt,
		DataOut: out,
	}
	ret, err := prog.Run(opts)
	if err != nil {
		t.Fatalf("prog.Run failed: %v", err)
	}
	return ret, opts.DataOut
}

func TestKernelBPFAllPrograms(t *testing.T) {
	objs := loadTestObjects(t, 128)

	normalMAC := []byte{0x02, 0x00, 0x00, 0x33, 0x44, 0x55}
	mac60 := []byte{0x62, 0x00, 0x00, 0x11, 0x22, 0x33} // upper nibble == 6, locally administered!
	v6Src := net.ParseIP("2001:db8:2000:1::10")
	v6Dst := net.ParseIP("2001:db8:1000:22::2")
	v6LinkLocal := net.ParseIP("fe80::1")
	v6Multicast := net.ParseIP("ff02::1")

	// Options with TS at EVEN offset (i=6: MSS(4) + SACK_PERM(2) + TS(10))
	optsEvenTS := []byte{
		2, 4, 0x05, 0xb4, // MSS
		4, 2, // SACK Permitted
		8, 10, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, // TS at i=6 (even)
	}
	// Options with TS at ODD offset (i=9: MSS(4) + NOP(1) + WScale(3) + NOP(1) + TS(10))
	optsOddTS := []byte{
		2, 4, 0x05, 0xb4, // MSS (0..3)
		1,          // NOP (4)
		3, 3, 0x07, // WScale (5..7)
		1,                                                     // NOP (8)
		8, 10, 0xaa, 0xbb, 0xcc, 0xdd, 0x11, 0x22, 0x33, 0x44, // TS at i=9 (ODD!)
		0, // EOL (19)
	}
	nops10 := bytes.Repeat([]byte{1}, 10)

	t.Run("IPv4_TCP_SYN_OddOffsetTS_And_Window", func(t *testing.T) {
		pkt, ipOff, tcpOff := buildIPv4TCPPacket(normalMAC, 0x4321, 64, 0x02, 29200, optsOddTS)

		// Chain: set_ip_id_zero -> set_ip_ttl -> set_tcp_syn_window -> clear_tcp_syn_ts -> block_quic
		ret, cur := runProg(t, objs.SetIpIdZero, pkt)
		if ret != tcxNext {
			t.Fatalf("set_ip_id_zero ret=%d, want TCX_NEXT", ret)
		}
		if binary.BigEndian.Uint16(cur[ipOff+4:ipOff+6]) != 0 {
			t.Fatalf("IPv4 ID not zeroed")
		}
		if got, want := binary.BigEndian.Uint16(cur[ipOff+10:ipOff+12]), ipv4HeaderChecksum(cur[ipOff:ipOff+20]); got != want {
			t.Fatalf("IPv4 checksum after set_ip_id_zero = 0x%04x, want 0x%04x", got, want)
		}

		ret, cur = runProg(t, objs.SetIpTtl, cur)
		if ret != tcxNext {
			t.Fatalf("set_ip_ttl ret=%d, want TCX_NEXT", ret)
		}
		if cur[ipOff+8] != 128 {
			t.Fatalf("IPv4 TTL = %d, want 128", cur[ipOff+8])
		}
		if got, want := binary.BigEndian.Uint16(cur[ipOff+10:ipOff+12]), ipv4HeaderChecksum(cur[ipOff:ipOff+20]); got != want {
			t.Fatalf("IPv4 checksum after set_ip_ttl = 0x%04x, want 0x%04x", got, want)
		}

		ret, cur = runProg(t, objs.SetTcpSynWindow, cur)
		if ret != tcxNext {
			t.Fatalf("set_tcp_syn_window ret=%d, want TCX_NEXT", ret)
		}
		if got := binary.BigEndian.Uint16(cur[tcpOff+14 : tcpOff+16]); got != 65535 {
			t.Fatalf("IPv4 TCP SYN window = %d, want 65535", got)
		}

		ret, cur = runProg(t, objs.ClearTcpSynTs, cur)
		if ret != tcxNext {
			t.Fatalf("clear_tcp_syn_ts ret=%d, want TCX_NEXT", ret)
		}
		if !bytes.Equal(cur[tcpOff+20+9:tcpOff+20+19], nops10) {
			t.Fatalf("IPv4 odd-offset TS not replaced with 10 NOPs: %x", cur[tcpOff+20+9:tcpOff+20+19])
		}

		// Verify exact TCP checksum after BOTH window rewrite AND odd-offset TS removal!
		src := net.IP(cur[ipOff+12 : ipOff+16])
		dst := net.IP(cur[ipOff+16 : ipOff+20])
		if got, want := binary.BigEndian.Uint16(cur[tcpOff+16:tcpOff+18]), tcpChecksumIPv4(src, dst, cur[tcpOff:]); got != want {
			t.Fatalf("IPv4 TCP checksum mismatch after odd-offset TS clear: got 0x%04x, want 0x%04x", got, want)
		}

		ret, _ = runProg(t, objs.BlockQuic, cur)
		if ret != tcxNext {
			t.Fatalf("block_quic on TCP ret=%d, want TCX_NEXT", ret)
		}
	})

	t.Run("IPv6_TCP_SYN_FullChain_OddOffsetTS_MAC60", func(t *testing.T) {
		// Use dst MAC 62:00:00:... to prove Ethernet is NOT misclassified as raw L3 IPv6!
		pkt, ip6Off, tcpOff := buildIPv6TCPPacket(mac60, v6Src, v6Dst, 64, nil, unix.IPPROTO_TCP, 0x02, 28800, optsOddTS)

		// 1. set_ip_id_zero MUST return TCX_NEXT (NOT TC_ACT_OK!) on IPv6 so chain continues
		ret, cur := runProg(t, objs.SetIpIdZero, pkt)
		if ret != tcxNext {
			t.Fatalf("set_ip_id_zero on IPv6 ret=%d, want TCX_NEXT (0xffffffff)", ret)
		}
		if !bytes.Equal(cur, pkt) {
			t.Fatalf("set_ip_id_zero mutated IPv6 packet")
		}

		// 2. set_ip_ttl rewrites global unicast IPv6 Hop Limit to 128
		ret, cur = runProg(t, objs.SetIpTtl, cur)
		if ret != tcxNext {
			t.Fatalf("set_ip_ttl on IPv6 ret=%d, want TCX_NEXT", ret)
		}
		if cur[ip6Off+7] != 128 {
			t.Fatalf("IPv6 hop_limit = %d, want 128", cur[ip6Off+7])
		}

		// 3. set_tcp_syn_window rewrites IPv6 TCP SYN window to 65535
		ret, cur = runProg(t, objs.SetTcpSynWindow, cur)
		if ret != tcxNext {
			t.Fatalf("set_tcp_syn_window on IPv6 ret=%d, want TCX_NEXT", ret)
		}
		if got := binary.BigEndian.Uint16(cur[tcpOff+14 : tcpOff+16]); got != 65535 {
			t.Fatalf("IPv6 TCP SYN window = %d, want 65535", got)
		}

		// 4. clear_tcp_syn_ts removes odd-offset TS and preserves exact IPv6 TCP checksum
		ret, cur = runProg(t, objs.ClearTcpSynTs, cur)
		if ret != tcxNext {
			t.Fatalf("clear_tcp_syn_ts on IPv6 ret=%d, want TCX_NEXT", ret)
		}
		if !bytes.Equal(cur[tcpOff+20+9:tcpOff+20+19], nops10) {
			t.Fatalf("IPv6 odd-offset TS not cleared: %x", cur[tcpOff+20+9:tcpOff+20+19])
		}
		if got, want := binary.BigEndian.Uint16(cur[tcpOff+16:tcpOff+18]), tcpChecksumIPv6(v6Src, v6Dst, cur[tcpOff:]); got != want {
			t.Fatalf("IPv6 TCP checksum mismatch after odd-offset TS clear: got 0x%04x, want 0x%04x", got, want)
		}

		// 5. block_quic leaves IPv6 TCP/443 alone
		ret, _ = runProg(t, objs.BlockQuic, cur)
		if ret != tcxNext {
			t.Fatalf("block_quic on IPv6 TCP/443 ret=%d, want TCX_NEXT", ret)
		}
	})

	t.Run("IPv6_TCP_SYN_EvenOffsetTS", func(t *testing.T) {
		pkt, _, tcpOff := buildIPv6TCPPacket(normalMAC, v6Src, v6Dst, 64, nil, unix.IPPROTO_TCP, 0x02, 64240, optsEvenTS)
		ret, cur := runProg(t, objs.ClearTcpSynTs, pkt)
		if ret != tcxNext {
			t.Fatalf("ret=%d, want TCX_NEXT", ret)
		}
		if !bytes.Equal(cur[tcpOff+20+6:tcpOff+20+16], nops10) {
			t.Fatalf("IPv6 even-offset TS not cleared: %x", cur[tcpOff+20+6:tcpOff+20+16])
		}
		if got, want := binary.BigEndian.Uint16(cur[tcpOff+16:tcpOff+18]), tcpChecksumIPv6(v6Src, v6Dst, cur[tcpOff:]); got != want {
			t.Fatalf("IPv6 even-offset TCP checksum mismatch: got 0x%04x, want 0x%04x", got, want)
		}
	})

	t.Run("IPv6_WithExtensionHeaders_HopOpts_DstOpts_AtomicFrag", func(t *testing.T) {
		// Hop-by-Hop (8B, next=DstOpts) + DstOpts (16B, next=Fragment) + Atomic Fragment (8B, frag_off=0, next=TCP)
		ext := make([]byte, 0, 32)
		hop := make([]byte, 8)
		hop[0] = unix.IPPROTO_DSTOPTS
		hop[1] = 0 // (0+1)*8 = 8
		ext = append(ext, hop...)

		dstOpt := make([]byte, 16)
		dstOpt[0] = unix.IPPROTO_FRAGMENT
		dstOpt[1] = 1 // (1+1)*8 = 16
		ext = append(ext, dstOpt...)

		frag := make([]byte, 8)
		frag[0] = unix.IPPROTO_TCP
		// frag_off = 0 (offset=0, M=0 -> atomic fragment)
		ext = append(ext, frag...)

		pkt, _, tcpOff := buildIPv6TCPPacket(normalMAC, v6Src, v6Dst, 64, ext, unix.IPPROTO_HOPOPTS, 0x02, 32000, optsOddTS)

		ret, cur := runProg(t, objs.SetTcpSynWindow, pkt)
		if ret != tcxNext {
			t.Fatalf("set_tcp_syn_window ret=%d, want TCX_NEXT", ret)
		}
		if got := binary.BigEndian.Uint16(cur[tcpOff+14 : tcpOff+16]); got != 65535 {
			t.Fatalf("window = %d, want 65535", got)
		}

		ret, cur = runProg(t, objs.ClearTcpSynTs, cur)
		if ret != tcxNext {
			t.Fatalf("clear_tcp_syn_ts ret=%d, want TCX_NEXT", ret)
		}
		if !bytes.Equal(cur[tcpOff+20+9:tcpOff+20+19], nops10) {
			t.Fatalf("TS not cleared behind IPv6 ext hdrs")
		}
		if got, want := binary.BigEndian.Uint16(cur[tcpOff+16:tcpOff+18]), tcpChecksumIPv6(v6Src, v6Dst, cur[tcpOff:]); got != want {
			t.Fatalf("checksum mismatch with ext hdrs: got 0x%04x, want 0x%04x", got, want)
		}
	})

	t.Run("IPv6_Fragmented_Skipped", func(t *testing.T) {
		for _, tcCase := range []struct {
			name    string
			fragOff uint16
		}{
			{"more_fragments_M1", 0x0001},
			{"nonzero_offset", 0x0008},
		} {
			t.Run(tcCase.name, func(t *testing.T) {
				frag := make([]byte, 8)
				frag[0] = unix.IPPROTO_TCP
				binary.BigEndian.PutUint16(frag[2:4], tcCase.fragOff)
				pkt, _, _ := buildIPv6TCPPacket(normalMAC, v6Src, v6Dst, 64, frag, unix.IPPROTO_FRAGMENT, 0x02, 32000, optsOddTS)

				ret, cur := runProg(t, objs.SetTcpSynWindow, pkt)
				if ret != tcxNext || !bytes.Equal(cur, pkt) {
					t.Fatalf("fragmented IPv6 packet should be untouched with TCX_NEXT, ret=%d", ret)
				}
				ret, cur = runProg(t, objs.ClearTcpSynTs, pkt)
				if ret != tcxNext || !bytes.Equal(cur, pkt) {
					t.Fatalf("fragmented IPv6 packet should be untouched with TCX_NEXT, ret=%d", ret)
				}
			})
		}
	})

	t.Run("IPv6_TooManyExtHdrs_And_ESP_Skipped", func(t *testing.T) {
		// 7 Destination Options headers (> MAX_IPV6_EXT_HDRS=6)
		var ext []byte
		for i := 0; i < 7; i++ {
			h := make([]byte, 8)
			if i == 6 {
				h[0] = unix.IPPROTO_TCP
			} else {
				h[0] = unix.IPPROTO_DSTOPTS
			}
			ext = append(ext, h...)
		}
		pkt, _, _ := buildIPv6TCPPacket(normalMAC, v6Src, v6Dst, 64, ext, unix.IPPROTO_DSTOPTS, 0x02, 32000, optsEvenTS)
		ret, cur := runProg(t, objs.SetTcpSynWindow, pkt)
		if ret != tcxNext || !bytes.Equal(cur, pkt) {
			t.Fatalf("excessive ext hdrs should be skipped with TCX_NEXT")
		}

		// ESP header -> skipped
		esp := make([]byte, 16)
		pktESP, _, _ := buildIPv6Packet(normalMAC, v6Src, v6Dst, 64, nil, unix.IPPROTO_ESP, esp)
		ret, cur = runProg(t, objs.SetTcpSynWindow, pktESP)
		if ret != tcxNext || !bytes.Equal(cur, pktESP) {
			t.Fatalf("ESP packet should be skipped with TCX_NEXT")
		}
	})

	t.Run("IPv6_NonSYN_Untouched", func(t *testing.T) {
		// SYN+ACK (0x12) and ACK (0x10) must NOT be modified
		for _, flags := range []byte{0x12, 0x10} {
			pkt, _, _ := buildIPv6TCPPacket(normalMAC, v6Src, v6Dst, 64, nil, unix.IPPROTO_TCP, flags, 29200, optsOddTS)
			ret, cur := runProg(t, objs.SetTcpSynWindow, pkt)
			if ret != tcxNext || !bytes.Equal(cur, pkt) {
				t.Fatalf("non-first-SYN flags=0x%02x mutated by set_tcp_syn_window", flags)
			}
			ret, cur = runProg(t, objs.ClearTcpSynTs, pkt)
			if ret != tcxNext || !bytes.Equal(cur, pkt) {
				t.Fatalf("non-first-SYN flags=0x%02x mutated by clear_tcp_syn_ts", flags)
			}
		}
	})

	t.Run("Ethernet_VLAN_And_PPPoE_IPv6", func(t *testing.T) {
		// 802.1Q VLAN + IPv6 TCP SYN
		tcp := buildTCPHdr(50000, 443, 0x02, 24000, optsOddTS)
		binary.BigEndian.PutUint16(tcp[16:18], tcpChecksumIPv6(v6Src, v6Dst, tcp))
		ip6 := make([]byte, 40)
		ip6[0] = 0x60
		binary.BigEndian.PutUint16(ip6[4:6], uint16(len(tcp)))
		ip6[6] = unix.IPPROTO_TCP
		ip6[7] = 64
		copy(ip6[8:24], v6Src.To16())
		copy(ip6[24:40], v6Dst.To16())

		ethVLAN := buildEthHdr(mac60, unix.ETH_P_8021Q)
		vlan := []byte{0x00, 0x64, 0x86, 0xdd} // VID 100, inner IPv6
		pktVLAN := append(append(append(ethVLAN, vlan...), ip6...), tcp...)
		tcpOffVLAN := len(ethVLAN) + len(vlan) + len(ip6)

		ret, cur := runProg(t, objs.SetTcpSynWindow, pktVLAN)
		if ret != tcxNext || binary.BigEndian.Uint16(cur[tcpOffVLAN+14:tcpOffVLAN+16]) != 65535 {
			t.Fatalf("VLAN IPv6 SYN window not rewritten")
		}
		ret, cur = runProg(t, objs.ClearTcpSynTs, cur)
		if ret != tcxNext || !bytes.Equal(cur[tcpOffVLAN+20+9:tcpOffVLAN+20+19], nops10) {
			t.Fatalf("VLAN IPv6 odd-offset TS not cleared")
		}
		if got, want := binary.BigEndian.Uint16(cur[tcpOffVLAN+16:tcpOffVLAN+18]), tcpChecksumIPv6(v6Src, v6Dst, cur[tcpOffVLAN:]); got != want {
			t.Fatalf("VLAN IPv6 checksum mismatch: got 0x%04x, want 0x%04x", got, want)
		}

		// PPPoE Session + 2-byte PPP_IPV6 (0x0057) + IPv6 TCP SYN
		ethPPPoE := buildEthHdr(normalMAC, unix.ETH_P_PPP_SES)
		pppoe := []byte{0x11, 0x00, 0x00, 0x01, 0x00, byte(2 + len(ip6) + len(tcp))}
		pppProto := []byte{0x00, 0x57}
		pktPPPoE := append(append(append(append(ethPPPoE, pppoe...), pppProto...), ip6...), tcp...)
		tcpOffPPPoE := len(ethPPPoE) + len(pppoe) + len(pppProto) + len(ip6)

		ret, cur = runProg(t, objs.SetTcpSynWindow, pktPPPoE)
		if ret != tcxNext || binary.BigEndian.Uint16(cur[tcpOffPPPoE+14:tcpOffPPPoE+16]) != 65535 {
			t.Fatalf("PPPoE IPv6 SYN window not rewritten")
		}
		ret, cur = runProg(t, objs.ClearTcpSynTs, cur)
		if ret != tcxNext || !bytes.Equal(cur[tcpOffPPPoE+20+9:tcpOffPPPoE+20+19], nops10) {
			t.Fatalf("PPPoE IPv6 odd-offset TS not cleared")
		}
		if got, want := binary.BigEndian.Uint16(cur[tcpOffPPPoE+16:tcpOffPPPoE+18]), tcpChecksumIPv6(v6Src, v6Dst, cur[tcpOffPPPoE:]); got != want {
			t.Fatalf("PPPoE IPv6 checksum mismatch: got 0x%04x, want 0x%04x", got, want)
		}
	})

	t.Run("IPv6_TTL_NDP_And_Scope_Protection", func(t *testing.T) {
		// 1. hop_limit == 255 (NDP) -> untouched
		pkt255, ip6Off, _ := buildIPv6TCPPacket(normalMAC, v6Src, v6Dst, 255, nil, unix.IPPROTO_TCP, 0x02, 29200, nil)
		ret, cur := runProg(t, objs.SetIpTtl, pkt255)
		if ret != tcxNext || cur[ip6Off+7] != 255 {
			t.Fatalf("hop_limit=255 must be protected, got %d", cur[ip6Off+7])
		}

		// 2. ICMPv6 -> untouched
		icmp := make([]byte, 16)
		pktICMP, ip6Off, _ := buildIPv6Packet(normalMAC, v6Src, v6Dst, 64, nil, unix.IPPROTO_ICMPV6, icmp)
		ret, cur = runProg(t, objs.SetIpTtl, pktICMP)
		if ret != tcxNext || cur[ip6Off+7] != 64 {
			t.Fatalf("ICMPv6 hop_limit must be protected, got %d", cur[ip6Off+7])
		}

		// 3. Link-local fe80::/10 -> untouched
		pktLL, ip6Off, _ := buildIPv6TCPPacket(normalMAC, v6LinkLocal, v6Dst, 64, nil, unix.IPPROTO_TCP, 0x02, 29200, nil)
		ret, cur = runProg(t, objs.SetIpTtl, pktLL)
		if ret != tcxNext || cur[ip6Off+7] != 64 {
			t.Fatalf("link-local hop_limit must be protected, got %d", cur[ip6Off+7])
		}

		// 4. Multicast ff00::/8 -> untouched
		pktMC, ip6Off, _ := buildIPv6TCPPacket(normalMAC, v6Src, v6Multicast, 64, nil, unix.IPPROTO_TCP, 0x02, 29200, nil)
		ret, cur = runProg(t, objs.SetIpTtl, pktMC)
		if ret != tcxNext || cur[ip6Off+7] != 64 {
			t.Fatalf("multicast hop_limit must be protected, got %d", cur[ip6Off+7])
		}

		// 5. Desync low hop_limit (< 10) -> untouched
		pktLow, ip6Off, _ := buildIPv6TCPPacket(normalMAC, v6Src, v6Dst, 3, nil, unix.IPPROTO_TCP, 0x02, 29200, nil)
		ret, cur = runProg(t, objs.SetIpTtl, pktLow)
		if ret != tcxNext || cur[ip6Off+7] != 3 {
			t.Fatalf("low hop_limit=3 must be protected, got %d", cur[ip6Off+7])
		}
	})

	t.Run("BlockQUIC_IPv4_And_IPv6", func(t *testing.T) {
		udp443 := buildUDPHdr(51234, 443, []byte("quic"))
		udp53 := buildUDPHdr(51234, 53, []byte("dns"))

		// IPv6 UDP/443 -> TCX_DROP
		pktV6Quic, _, _ := buildIPv6Packet(normalMAC, v6Src, v6Dst, 64, nil, unix.IPPROTO_UDP, udp443)
		if ret, _ := runProg(t, objs.BlockQuic, pktV6Quic); ret != tcxDrop {
			t.Fatalf("IPv6 UDP/443 ret=%d, want TCX_DROP", ret)
		}

		// IPv6 + DstOpts + UDP/443 -> TCX_DROP
		dstOpt := make([]byte, 8)
		dstOpt[0] = unix.IPPROTO_UDP
		pktV6ExtQuic, _, _ := buildIPv6Packet(normalMAC, v6Src, v6Dst, 64, dstOpt, unix.IPPROTO_DSTOPTS, udp443)
		if ret, _ := runProg(t, objs.BlockQuic, pktV6ExtQuic); ret != tcxDrop {
			t.Fatalf("IPv6+ExtHdr UDP/443 ret=%d, want TCX_DROP", ret)
		}

		// IPv6 UDP/53 -> TCX_NEXT
		pktV6DNS, _, _ := buildIPv6Packet(normalMAC, v6Src, v6Dst, 64, nil, unix.IPPROTO_UDP, udp53)
		if ret, _ := runProg(t, objs.BlockQuic, pktV6DNS); ret != tcxNext {
			t.Fatalf("IPv6 UDP/53 ret=%d, want TCX_NEXT", ret)
		}

		// ARP with dst MAC 60:... -> TCX_NEXT across all 5 programs
		arp := append(buildEthHdr(mac60, unix.ETH_P_ARP), make([]byte, 28)...)
		for _, p := range []*ebpf.Program{objs.SetIpIdZero, objs.SetIpTtl, objs.SetTcpSynWindow, objs.ClearTcpSynTs, objs.BlockQuic} {
			if ret, cur := runProg(t, p, arp); ret != tcxNext || !bytes.Equal(cur, arp) {
				t.Fatalf("ARP packet should return TCX_NEXT untouched, ret=%d", ret)
			}
		}
	})

	t.Run("TCP_TS_BoundaryOffsets_And_ChecksumCarry_And_Malformed", func(t *testing.T) {
		// 1. i = 0 (first option), i = 1 (NOP + TS), i = 29 (odd, max 40B opts), i = 30 (even, max 40B opts)
		tsCases := []struct {
			name   string
			prefix []byte
			tsData []byte
		}{
			{"offset_0_even", nil, []byte{0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0}},
			{"offset_1_odd", []byte{1}, []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}},
			{"offset_1_odd_zeros", []byte{1}, []byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}},
			{"offset_29_odd_max40", bytes.Repeat([]byte{1}, 29), []byte{0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10}},
			{"offset_30_even_max40", bytes.Repeat([]byte{1}, 30), []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08}},
		}
		for _, tcCase := range tsCases {
			t.Run(tcCase.name, func(t *testing.T) {
				opts := append(append([]byte(nil), tcCase.prefix...), 8, 10)
				opts = append(opts, tcCase.tsData...)
				tsStart := len(tcCase.prefix)
				pkt, _, tcpOff := buildIPv6TCPPacket(normalMAC, v6Src, v6Dst, 64, nil, unix.IPPROTO_TCP, 0x02, 65535, opts)

				// Window already 65535 -> untouched, TCX_NEXT
				ret, cur := runProg(t, objs.SetTcpSynWindow, pkt)
				if ret != tcxNext || !bytes.Equal(cur, pkt) {
					t.Fatalf("already-65535 window should remain untouched, ret=%d", ret)
				}

				// Clear TS -> 10 NOPs + exact RFC1071 checksum
				ret, cur = runProg(t, objs.ClearTcpSynTs, cur)
				if ret != tcxNext {
					t.Fatalf("clear_tcp_syn_ts ret=%d, want TCX_NEXT", ret)
				}
				if !bytes.Equal(cur[tcpOff+20+tsStart:tcpOff+20+tsStart+10], nops10) {
					t.Fatalf("TS at offset %d not replaced with NOPs: %x", tsStart, cur[tcpOff+20+tsStart:tcpOff+20+tsStart+10])
				}
				if got, want := binary.BigEndian.Uint16(cur[tcpOff+16:tcpOff+18]), tcpChecksumIPv6(v6Src, v6Dst, cur[tcpOff:]); got != want {
					t.Fatalf("IPv6 checksum mismatch at offset %d: got 0x%04x, want 0x%04x", tsStart, got, want)
				}
			})
		}

		// 2. No options (doff=5) -> untouched
		pktNoOpt, _, _ := buildIPv6TCPPacket(normalMAC, v6Src, v6Dst, 64, nil, unix.IPPROTO_TCP, 0x02, 29200, nil)
		if ret, cur := runProg(t, objs.ClearTcpSynTs, pktNoOpt); ret != tcxNext || !bytes.Equal(cur, pktNoOpt) {
			t.Fatalf("doff=5 SYN mutated by clear_tcp_syn_ts")
		}

		// 3. Malformed option (len=0 and len=1) before TS -> safely breaks without hanging or corrupting
		for _, badLen := range []byte{0, 1} {
			badOpts := []byte{2, badLen, 8, 10, 1, 2, 3, 4, 5, 6, 7, 8}
			pktBad, _, _ := buildIPv6TCPPacket(normalMAC, v6Src, v6Dst, 64, nil, unix.IPPROTO_TCP, 0x02, 29200, badOpts)
			if ret, cur := runProg(t, objs.ClearTcpSynTs, pktBad); ret != tcxNext || !bytes.Equal(cur, pktBad) {
				t.Fatalf("malformed TCP opt len=%d should be skipped untouched", badLen)
			}
		}
	})

	t.Run("PPPoE_1BytePFC_IPv6_OddOffsetTS", func(t *testing.T) {
		// 1-byte PPP PFC (0x57) makes IPv6/TCP start at an ODD skb offset (14+6+1=21).
		tcp := buildTCPHdr(50001, 443, 0x02, 24000, optsOddTS)
		binary.BigEndian.PutUint16(tcp[16:18], tcpChecksumIPv6(v6Src, v6Dst, tcp))
		ip6 := make([]byte, 40)
		ip6[0] = 0x60
		binary.BigEndian.PutUint16(ip6[4:6], uint16(len(tcp)))
		ip6[6] = unix.IPPROTO_TCP
		ip6[7] = 64
		copy(ip6[8:24], v6Src.To16())
		copy(ip6[24:40], v6Dst.To16())

		ethPPPoE := buildEthHdr(normalMAC, unix.ETH_P_PPP_SES)
		pppoe := []byte{0x11, 0x00, 0x00, 0x01, 0x00, byte(1 + len(ip6) + len(tcp))}
		pppPFC := []byte{0x57} // 1-byte compressed PPP_IPV6
		pkt := append(append(append(append(ethPPPoE, pppoe...), pppPFC...), ip6...), tcp...)
		tcpOff := len(ethPPPoE) + len(pppoe) + len(pppPFC) + len(ip6)

		// Linux bpf_l4_csum_replace rejects odd checksum offsets with -EFAULT;
		// verify we safely skip rewriting rather than corrupting the TCP checksum.
		ret, cur := runProg(t, objs.SetTcpSynWindow, pkt)
		if ret != tcxNext || !bytes.Equal(cur, pkt) {
			t.Fatalf("PPPoE 1B PFC IPv6 should skip window rewrite cleanly, ret=%d", ret)
		}
		ret, cur = runProg(t, objs.ClearTcpSynTs, cur)
		if ret != tcxNext || !bytes.Equal(cur, pkt) {
			t.Fatalf("PPPoE 1B PFC IPv6 should skip TS clear cleanly, ret=%d", ret)
		}
		if got, want := binary.BigEndian.Uint16(cur[tcpOff+16:tcpOff+18]), tcpChecksumIPv6(v6Src, v6Dst, cur[tcpOff:]); got != want {
			t.Fatalf("PPPoE 1B PFC IPv6 checksum corrupted: got 0x%04x, want 0x%04x", got, want)
		}
		// IPv6 Hop Limit rewrite (no L3 checksum) still works at odd offset!
		ip6Off := len(ethPPPoE) + len(pppoe) + len(pppPFC)
		ret, cur = runProg(t, objs.SetIpTtl, pkt)
		if ret != tcxNext || cur[ip6Off+7] != 128 {
			t.Fatalf("PPPoE 1B PFC IPv6 hop_limit = %d, want 128", cur[ip6Off+7])
		}
	})

	t.Run("RawL3_IPv6_With86DD60_SourceAddr", func(t *testing.T) {
		// Raw L3 IPv6 packet (ARPHRD_PPP / pppoe-wan, no Ethernet header) whose
		// saddr bytes [4..6] are 0x86 0xdd 0x60 (mimicking eth->h_proto=ETH_P_IPV6
		// + version=6 at offset 14). Must still be parsed as raw L3 at offset 0.
		trickySrc := net.ParseIP("2001:db8:86dd:6001::4040:1").To16()
		tcp := buildTCPHdr(50000, 443, 0x02, 29200, optsOddTS)
		binary.BigEndian.PutUint16(tcp[16:18], tcpChecksumIPv6(trickySrc, v6Dst, tcp))

		ip6 := make([]byte, 40)
		ip6[0] = 0x60
		binary.BigEndian.PutUint16(ip6[4:6], uint16(len(tcp)))
		ip6[6] = unix.IPPROTO_TCP
		ip6[7] = 64
		copy(ip6[8:24], trickySrc)
		copy(ip6[24:40], v6Dst.To16())
		rawPkt := append(ip6, tcp...)

		ret, cur := runProg(t, objs.SetIpIdZero, rawPkt)
		if ret != tcxNext || !bytes.Equal(cur, rawPkt) {
			t.Fatalf("set_ip_id_zero mutated raw L3 IPv6, ret=%d", ret)
		}
		ret, cur = runProg(t, objs.SetIpTtl, cur)
		if ret != tcxNext || cur[7] != 128 {
			t.Fatalf("raw L3 IPv6 hop_limit = %d, want 128 (ret=%d)", cur[7], ret)
		}
		if !bytes.Equal(cur[8:24], trickySrc) {
			t.Fatalf("raw L3 IPv6 saddr corrupted: got %v, want %v", net.IP(cur[8:24]), net.IP(trickySrc))
		}
		ret, cur = runProg(t, objs.SetTcpSynWindow, cur)
		if ret != tcxNext || binary.BigEndian.Uint16(cur[40+14:40+16]) != 65535 {
			t.Fatalf("raw L3 IPv6 TCP SYN window = %d, want 65535", binary.BigEndian.Uint16(cur[40+14:40+16]))
		}
		ret, cur = runProg(t, objs.ClearTcpSynTs, cur)
		if ret != tcxNext || !bytes.Equal(cur[40+20+9:40+20+19], nops10) {
			t.Fatalf("raw L3 IPv6 odd-offset TS not cleared")
		}
		if got, want := binary.BigEndian.Uint16(cur[40+16:40+18]), tcpChecksumIPv6(trickySrc, v6Dst, cur[40:]); got != want {
			t.Fatalf("raw L3 IPv6 TCP checksum mismatch: got 0x%04x, want 0x%04x", got, want)
		}
	})

	t.Run("RawL3_IPv4_With080045_SourceAddr", func(t *testing.T) {
		// Raw L3 IPv4 packet whose saddr bytes [0..2] are 0x08 0x00 0x45
		// (mimicking eth->h_proto=ETH_P_IP + version=4,ihl=5 at offset 14).
		src := net.IPv4(8, 0, 69, 1).To4()
		dst := net.IPv4(1, 1, 1, 1).To4()
		tcp := buildTCPHdr(50000, 8080, 0x02, 29200, optsOddTS)
		binary.BigEndian.PutUint16(tcp[16:18], tcpChecksumIPv4(src, dst, tcp))

		ip := make([]byte, 20)
		ip[0] = 0x45
		binary.BigEndian.PutUint16(ip[2:4], uint16(len(ip)+len(tcp)))
		binary.BigEndian.PutUint16(ip[4:6], 0x1234)
		ip[8] = 64
		ip[9] = unix.IPPROTO_TCP
		copy(ip[12:16], src)
		copy(ip[16:20], dst)
		binary.BigEndian.PutUint16(ip[10:12], ipv4HeaderChecksum(ip))
		rawPkt := append(ip, tcp...)

		ret, cur := runProg(t, objs.SetIpIdZero, rawPkt)
		if ret != tcxNext || binary.BigEndian.Uint16(cur[4:6]) != 0 {
			t.Fatalf("raw L3 IPv4 id not zeroed, ret=%d", ret)
		}
		ret, cur = runProg(t, objs.SetIpTtl, cur)
		if ret != tcxNext || cur[8] != 128 {
			t.Fatalf("raw L3 IPv4 ttl = %d, want 128", cur[8])
		}
		if !bytes.Equal(cur[16:20], dst) || binary.BigEndian.Uint16(cur[22:24]) != 8080 {
			t.Fatalf("raw L3 IPv4 daddr/dport corrupted: daddr=%v dport=%d", net.IP(cur[16:20]), binary.BigEndian.Uint16(cur[22:24]))
		}
		if got, want := binary.BigEndian.Uint16(cur[10:12]), ipv4HeaderChecksum(cur[:20]); got != want {
			t.Fatalf("raw L3 IPv4 hdr csum mismatch: got 0x%04x, want 0x%04x", got, want)
		}
		ret, cur = runProg(t, objs.SetTcpSynWindow, cur)
		if ret != tcxNext || binary.BigEndian.Uint16(cur[20+14:20+16]) != 65535 {
			t.Fatalf("raw L3 IPv4 window not rewritten")
		}
		ret, cur = runProg(t, objs.ClearTcpSynTs, cur)
		if ret != tcxNext || !bytes.Equal(cur[20+20+9:20+20+19], nops10) {
			t.Fatalf("raw L3 IPv4 odd-offset TS not cleared")
		}
		if got, want := binary.BigEndian.Uint16(cur[20+16:20+18]), tcpChecksumIPv4(src, dst, cur[20:]); got != want {
			t.Fatalf("raw L3 IPv4 TCP checksum mismatch: got 0x%04x, want 0x%04x", got, want)
		}
	})

	t.Run("TruncatedEth_MAC60_NotCorrupted", func(t *testing.T) {
		// 45-byte truncated Ethernet frame with dst MAC 62:00:00:... must NOT fall
		// through to raw L3 IPv6 parsing and corrupt src MAC.
		pkt := make([]byte, 45)
		copy(pkt[0:6], mac60)
		copy(pkt[6:12], []byte{0x02, 0x00, 0x00, 0x17, 0x3c, 0x72})
		binary.BigEndian.PutUint16(pkt[12:14], unix.ETH_P_IPV6)
		pkt[14] = 0x60

		for _, tcProg := range []struct {
			name string
			prog *ebpf.Program
		}{
			{"set_ip_id_zero", objs.SetIpIdZero},
			{"set_ip_ttl", objs.SetIpTtl},
			{"set_tcp_syn_window", objs.SetTcpSynWindow},
			{"clear_tcp_syn_ts", objs.ClearTcpSynTs},
			{"block_quic", objs.BlockQuic},
		} {
			ret, cur := runProg(t, tcProg.prog, pkt)
			if ret != tcxNext || !bytes.Equal(cur, pkt) {
				t.Fatalf("%s mutated truncated Eth frame: ret=%d got=%x want=%x", tcProg.name, ret, cur, pkt)
			}
		}
	})

	t.Run("IPv4_Fragmented_SetIpIdZero_Skipped", func(t *testing.T) {
		for _, frag := range []struct {
			name    string
			fragOff uint16
		}{
			{"MF_set", 0x2000},
			{"nonzero_offset", 0x0010},
		} {
			t.Run(frag.name, func(t *testing.T) {
				pkt, ipOff, _ := buildIPv4TCPPacket(normalMAC, 0x55aa, 64, 0x02, 29200, nil)
				binary.BigEndian.PutUint16(pkt[ipOff+6:ipOff+8], frag.fragOff)
				binary.BigEndian.PutUint16(pkt[ipOff+10:ipOff+12], ipv4HeaderChecksum(pkt[ipOff:ipOff+20]))

				ret, cur := runProg(t, objs.SetIpIdZero, pkt)
				if ret != tcxNext || !bytes.Equal(cur, pkt) {
					t.Fatalf("fragmented IPv4 (%s) must skip set_ip_id_zero: ret=%d id=0x%04x",
						frag.name, ret, binary.BigEndian.Uint16(cur[ipOff+4:ipOff+6]))
				}
			})
		}
	})

	t.Run("Ethernet_Padded60B_IPv4_Supported", func(t *testing.T) {
		// 14B Eth + 20B IPv4 + 20B TCP (no opts) = 54B, padded to 60B minimum Eth frame.
		pkt, ipOff, tcpOff := buildIPv4TCPPacket(normalMAC, 0x7788, 64, 0x02, 29200, nil)
		padded := append(append([]byte(nil), pkt...), make([]byte, 60-len(pkt))...)

		ret, cur := runProg(t, objs.SetIpIdZero, padded)
		if ret != tcxNext || binary.BigEndian.Uint16(cur[ipOff+4:ipOff+6]) != 0 {
			t.Fatalf("padded 60B Eth IPv4 id not zeroed, ret=%d", ret)
		}
		ret, cur = runProg(t, objs.SetIpTtl, cur)
		if ret != tcxNext || cur[ipOff+8] != 128 {
			t.Fatalf("padded 60B Eth IPv4 ttl = %d, want 128", cur[ipOff+8])
		}
		ret, cur = runProg(t, objs.SetTcpSynWindow, cur)
		if ret != tcxNext || binary.BigEndian.Uint16(cur[tcpOff+14:tcpOff+16]) != 65535 {
			t.Fatalf("padded 60B Eth IPv4 window = %d, want 65535", binary.BigEndian.Uint16(cur[tcpOff+14:tcpOff+16]))
		}
	})
}
