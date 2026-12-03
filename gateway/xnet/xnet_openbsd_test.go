// Copyright 2026 SCION Association
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//   http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//go:build openbsd

package xnet_test

import (
	"context"
	"net"
	"os"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/scionproto/scion/gateway/control"
	"github.com/scionproto/scion/gateway/xnet"
)

// The tests below create tun devices and routes, and therefore need to run as
// root. They use the documentation prefixes and the tun devices from the
// environment variable XNET_TEST_TUN (default tun3).

func requireRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("test requires root")
	}
}

func testTun() string {
	if n := os.Getenv("XNET_TEST_TUN"); n != "" {
		return n
	}
	return "tun3"
}

func mustCIDR(t *testing.T, s string) *net.IPNet {
	_, n, err := net.ParseCIDR(s)
	require.NoError(t, err)
	return n
}

func TestOpenInvalidName(t *testing.T) {
	_, err := xnet.Open(context.Background(), "sig")
	assert.ErrorContains(t, err, "tunN")
}

func TestIPv4RequiresSource(t *testing.T) {
	requireRoot(t)
	ctx := context.Background()
	dev, err := xnet.Open(ctx, testTun())
	require.NoError(t, err)
	defer dev.Close()

	err = dev.AddRoute(ctx, &control.Route{Prefix: mustCIDR(t, "198.51.100.0/24")})
	assert.ErrorContains(t, err, "tunnel.src_ipv4")

	// IPv6 works without a source hint (link-local address).
	r := &control.Route{Prefix: mustCIDR(t, "2001:db8:1::/48")}
	require.NoError(t, dev.AddRoute(ctx, r))
	require.NoError(t, dev.DeleteRoute(ctx, r))
	assert.Error(t, dev.DeleteRoute(ctx, r), "deleting a missing route fails")
}

func TestEcho(t *testing.T) {
	requireRoot(t)
	testCases := map[string]struct {
		prefix  string
		prefix2 string // second, distinct prefix with the same source
		src     net.IP // source hint configured on the tun device
		peer    net.IP // remote address within prefix
	}{
		"ipv4": {
			prefix:  "198.51.100.0/24",
			prefix2: "203.0.113.0/24",
			src:     net.ParseIP("192.0.2.1").To4(),
			peer:    net.ParseIP("198.51.100.7").To4(),
		},
		"ipv4 host route": {
			prefix:  "198.51.100.9/32",
			prefix2: "203.0.113.9/32",
			src:     net.ParseIP("192.0.2.1").To4(),
			peer:    net.ParseIP("198.51.100.9").To4(),
		},
		"ipv6": {
			prefix:  "2001:db8:1::/48",
			prefix2: "2001:db8:2::/48",
			src:     net.ParseIP("2001:db8:ffff::1"),
			peer:    net.ParseIP("2001:db8:1::7"),
		},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			dev, err := xnet.Open(ctx, testTun())
			require.NoError(t, err)
			defer dev.Close()

			r := &control.Route{Prefix: mustCIDR(t, tc.prefix), Source: tc.src}
			require.NoError(t, dev.AddRoute(ctx, r))
			// Adding a second route with the same source must not fail.
			r2 := &control.Route{Prefix: mustCIDR(t, tc.prefix2), Source: tc.src}
			require.NoError(t, dev.AddRoute(ctx, r2))

			// Inject echo requests from peer to src; the kernel answers with an
			// echo reply routed back into the tun device. Requests are repeated,
			// as a new IPv6 address is tentative until DAD completes.
			request := echoRequest(t, tc.peer, tc.src)
			readEchoReply(t, dev, tc.src, tc.peer, func() {
				_, err := dev.Write(request)
				require.NoError(t, err)
			})

			require.NoError(t, dev.DeleteRoute(ctx, r))
			require.NoError(t, dev.DeleteRoute(ctx, r2))
		})
	}
}

func echoRequest(t *testing.T, src, dst net.IP) []byte {
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	payload := gopacket.Payload("xnet-openbsd-test")
	var err error
	if src.To4() != nil {
		ip := &layers.IPv4{
			Version: 4, TTL: 64, Protocol: layers.IPProtocolICMPv4,
			SrcIP: src, DstIP: dst,
		}
		icmp := &layers.ICMPv4{
			TypeCode: layers.CreateICMPv4TypeCode(layers.ICMPv4TypeEchoRequest, 0),
			Id:       42, Seq: 1,
		}
		err = gopacket.SerializeLayers(buf, opts, ip, icmp, payload)
	} else {
		ip := &layers.IPv6{
			Version: 6, HopLimit: 64, NextHeader: layers.IPProtocolICMPv6,
			SrcIP: src, DstIP: dst,
		}
		icmp := &layers.ICMPv6{
			TypeCode: layers.CreateICMPv6TypeCode(layers.ICMPv6TypeEchoRequest, 0),
		}
		require.NoError(t, icmp.SetNetworkLayerForChecksum(ip))
		echo := &layers.ICMPv6Echo{Identifier: 42, SeqNumber: 1}
		err = gopacket.SerializeLayers(buf, opts, ip, icmp, echo, payload)
	}
	require.NoError(t, err)
	return buf.Bytes()
}

// readEchoReply reads packets from the device until it finds the echo reply
// from src to dst, calling send periodically. Other packets (e.g. IPv6 neighbor
// solicitations) are skipped.
func readEchoReply(t *testing.T, dev control.Device, src, dst net.IP, send func()) {
	type result struct {
		pkt gopacket.Packet
		err error
	}
	ch := make(chan result, 1)
	go func() {
		buf := make([]byte, 9000)
		for {
			n, err := dev.Read(buf)
			if err != nil {
				ch <- result{err: err}
				return
			}
			if n == 0 {
				continue
			}
			var pkt gopacket.Packet
			if buf[0]>>4 == 4 {
				pkt = gopacket.NewPacket(buf[:n], layers.LayerTypeIPv4, gopacket.Default)
			} else {
				pkt = gopacket.NewPacket(buf[:n], layers.LayerTypeIPv6, gopacket.Default)
			}
			t.Logf("read packet: %s -> %s",
				pkt.NetworkLayer().NetworkFlow().Src(), pkt.NetworkLayer().NetworkFlow().Dst())
			if l, ok := pkt.Layer(layers.LayerTypeICMPv4).(*layers.ICMPv4); ok &&
				l.TypeCode.Type() == layers.ICMPv4TypeEchoReply {
				ch <- result{pkt: pkt}
				return
			}
			if l, ok := pkt.Layer(layers.LayerTypeICMPv6).(*layers.ICMPv6); ok &&
				l.TypeCode.Type() == layers.ICMPv6TypeEchoReply {
				ch <- result{pkt: pkt}
				return
			}
		}
	}()
	send()
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	timeout := time.After(5 * time.Second)
	for {
		select {
		case r := <-ch:
			require.NoError(t, r.err)
			flow := r.pkt.NetworkLayer().NetworkFlow()
			assert.Equal(t, src.String(), flow.Src().String())
			assert.Equal(t, dst.String(), flow.Dst().String())
			return
		case <-ticker.C:
			send()
		case <-timeout:
			t.Fatal("timeout waiting for echo reply")
		}
	}
}
