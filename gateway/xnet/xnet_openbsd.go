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

package xnet

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"os"
	"regexp"
	"sync"

	"golang.org/x/sys/unix"

	"github.com/scionproto/scion/gateway/control"
	"github.com/scionproto/scion/pkg/log"
	"github.com/scionproto/scion/pkg/private/serrors"
)

// On OpenBSD the gateway uses a tun(4) device. Opening /dev/tunN creates the
// interface tunN (already up), and closing it destroys the interface together
// with all its addresses and routes.
//
// Unlike Linux, OpenBSD only attaches routes to an interface that has an
// address of the route's address family. Before the first route of a family is
// added, the route's source hint (tunnel.src_ipv4 / tunnel.src_ipv6) is
// therefore configured on the tun interface, which also makes it the preferred
// source address for traffic using the route. IPv6 falls back to a link-local
// address if no source hint is given; IPv4 routes require a source hint.
//
// Routes are added with the default static route priority (RTP_STATIC, 8),
// which is preferred over routes installed by routing daemons such as bgpd(8)
// (48) or ospfd(8) (32), matching the intent of SIGRPriority on Linux.

var tunNameRE = regexp.MustCompile(`^tun[0-9]+$`)

func open(ctx context.Context, name string, options ...DeviceOption) (control.Device, error) {
	logger := log.FromCtx(ctx)
	o := applyDeviceOptions(options)

	if !tunNameRE.MatchString(name) {
		return nil, serrors.New("on OpenBSD the tunnel device name must be of the form tunN "+
			"(e.g. tun0), configure it with tunnel.name", "name", name)
	}

	if o.routingOnlyNoCreate {
		iface, err := net.InterfaceByName(name)
		if err != nil {
			logger.Debug("Failed to open tun device", "name", name, "err", err)
			return nil, err
		}
		logger.Debug("Successfully opened tun device", "name", name)
		return &deviceHandle{
			name:            name,
			index:           iface.Index,
			ReadWriteCloser: &errorReadWriteCloser{},
		}, nil
	}

	f, err := os.OpenFile("/dev/"+name, os.O_RDWR, 0)
	if err != nil {
		logger.Debug("Failed to open tun device", "name", name, "err", err)
		return nil, serrors.Wrap("opening tun device", err, "name", name)
	}
	iface, err := net.InterfaceByName(name)
	if err != nil {
		_ = f.Close()
		return nil, serrors.Wrap("unable to find new TUN device", err, "name", name)
	}
	// Opening the device creates the interface in the up state, but it might
	// have existed (and been down) before.
	if err := setIfUp(name); err != nil {
		_ = f.Close()
		return nil, serrors.Wrap("unable to set new TUN device Up", err, "name", name)
	}
	logger.Debug("Successfully opened tun device", "name", name)
	return &deviceHandle{
		name:            name,
		index:           iface.Index,
		ReadWriteCloser: &tunIO{f: f},
	}, nil
}

type deviceHandle struct {
	name  string
	index int
	io.ReadWriteCloser

	// mu protects the address configuration and the routing socket.
	mu     sync.Mutex
	rtSock int
	rtSeq  int
}

func (h *deviceHandle) AddRoute(ctx context.Context, r *control.Route) error {
	logger := log.FromCtx(ctx)
	h.mu.Lock()
	defer h.mu.Unlock()

	err := h.ensureAddress(ctx, r.Prefix, r.Source)
	if err == nil {
		err = h.route(unix.RTM_ADD, r.Prefix)
	}
	if err != nil {
		logger.Debug("Failed to add route", "tun", h.name, "route", r, "err", err)
		return serrors.Wrap("unable to add SIG route", err, "route", r)
	}
	logger.Debug("Successfully added route", "tun", h.name, "route", r)
	return nil
}

func (h *deviceHandle) DeleteRoute(ctx context.Context, r *control.Route) error {
	logger := log.FromCtx(ctx)
	h.mu.Lock()
	defer h.mu.Unlock()

	if err := h.route(unix.RTM_DELETE, r.Prefix); err != nil {
		logger.Debug("Failed to delete route", "tun", h.name, "route", r, "err", err)
		return serrors.Wrap("unable to delete SIG route", err, "route", r)
	}
	logger.Debug("Successfully deleted route", "tun", h.name, "route", r)
	return nil
}

func (h *deviceHandle) Close() error {
	h.mu.Lock()
	if h.rtSock > 0 {
		_ = unix.Close(h.rtSock)
		h.rtSock = 0
	}
	h.mu.Unlock()
	return h.ReadWriteCloser.Close()
}

// ensureAddress makes sure that the tun interface has an address of the
// prefix's family, so that the kernel accepts routes over it. If src is set,
// it is configured on the interface (if it is not already).
func (h *deviceHandle) ensureAddress(ctx context.Context, prefix *net.IPNet, src net.IP) error {
	is4 := prefix.IP.To4() != nil
	var source netip.Addr
	if len(src) > 0 {
		var ok bool
		if source, ok = netip.AddrFromSlice(src); !ok {
			return serrors.New("invalid source address", "source", src)
		}
		source = source.Unmap()
		if source.Is4() != is4 {
			return serrors.New("source address family does not match prefix",
				"source", src, "prefix", prefix)
		}
	}

	iface, err := net.InterfaceByIndex(h.index)
	if err != nil {
		return serrors.Wrap("looking up tun interface", err, "name", h.name)
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return serrors.Wrap("listing tun interface addresses", err, "name", h.name)
	}
	hasFamily := false
	for _, a := range addrs {
		ipNet, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip, ok := netip.AddrFromSlice(ipNet.IP)
		if !ok {
			continue
		}
		ip = ip.Unmap()
		if ip.Is4() != is4 {
			continue
		}
		hasFamily = true
		if source.IsValid() && ip.WithZone("") == source {
			return nil
		}
	}

	logger := log.FromCtx(ctx)
	switch {
	case source.IsValid():
		if hasFamily {
			logger.Info("Adding additional source address to tun device",
				"tun", h.name, "source", source)
		}
		if is4 {
			err = addAddr4(h.name, source)
		} else {
			err = addAddr6(h.name, source)
		}
		if err != nil {
			return serrors.Wrap("configuring source address on tun device", err,
				"tun", h.name, "source", source)
		}
		logger.Debug("Configured source address on tun device", "tun", h.name, "source", source)
	case hasFamily:
	case is4:
		return serrors.New("IPv4 routes on OpenBSD require a source address for the tun "+
			"device, configure it with tunnel.src_ipv4", "tun", h.name, "prefix", prefix)
	default:
		if err := attachInet6(h.name); err != nil {
			return serrors.Wrap("enabling IPv6 on tun device", err, "tun", h.name)
		}
		logger.Debug("Enabled IPv6 link-local address on tun device", "tun", h.name)
	}
	return nil
}

// tunIO reads and writes IP packets from a tun(4) device. On OpenBSD every
// packet is prefixed with the address family as a 4 byte integer in network
// byte order.
type tunIO struct {
	f *os.File
}

const tunHdrLen = 4

var tunBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, tunHdrLen+64*1024)
		return &b
	},
}

func getTunBuf(size int) (*[]byte, []byte) {
	bp := tunBufPool.Get().(*[]byte)
	if cap(*bp) < size {
		*bp = make([]byte, size)
	}
	return bp, (*bp)[:size]
}

func (t *tunIO) Read(b []byte) (int, error) {
	bp, buf := getTunBuf(tunHdrLen + len(b))
	defer tunBufPool.Put(bp)
	n, err := t.f.Read(buf)
	if err != nil {
		return 0, err
	}
	if n < tunHdrLen {
		// Return an empty packet, which the caller discards.
		return 0, nil
	}
	return copy(b, buf[tunHdrLen:n]), nil
}

func (t *tunIO) Write(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	var af uint32
	switch b[0] >> 4 {
	case 4:
		af = unix.AF_INET
	case 6:
		af = unix.AF_INET6
	default:
		return 0, serrors.New("unknown IP version", "version", b[0]>>4)
	}
	bp, buf := getTunBuf(tunHdrLen + len(b))
	defer tunBufPool.Put(bp)
	binary.BigEndian.PutUint32(buf, af)
	copy(buf[tunHdrLen:], b)
	if _, err := t.f.Write(buf); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (t *tunIO) Close() error {
	return t.f.Close()
}
