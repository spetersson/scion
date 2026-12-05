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
	"net"
	"net/netip"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/scionproto/scion/pkg/private/serrors"
)

// route adds (RTM_ADD) or deletes (RTM_DELETE) an interface route for prefix
// over the tun device. The message is built like route(8) does for
// `route add -link -iface tunN prefix`.
func (h *deviceHandle) route(typ uint8, prefix *net.IPNet) error {
	if h.rtSock == 0 {
		fd, err := unix.Socket(unix.AF_ROUTE, unix.SOCK_RAW, unix.AF_UNSPEC)
		if err != nil {
			return serrors.Wrap("opening routing socket", err)
		}
		// We only write to the socket; don't queue routing messages for us.
		if err := unix.Shutdown(fd, unix.SHUT_RD); err != nil {
			_ = unix.Close(fd)
			return serrors.Wrap("shutting down routing socket for reading", err)
		}
		h.rtSock = fd
	}

	ones, bits := prefix.Mask.Size()
	var dst, mask []byte
	switch ip4 := prefix.IP.To4(); {
	case bits == 8*net.IPv4len && ip4 != nil:
		dst = sockaddrInet4([4]byte(ip4.Mask(prefix.Mask)))
		mask = sockaddrInet4([4]byte(net.CIDRMask(ones, bits)))
	case bits == 8*net.IPv6len && len(prefix.IP) == net.IPv6len:
		dst = sockaddrInet6([16]byte(prefix.IP.Mask(prefix.Mask)))
		mask = sockaddrInet6([16]byte(net.CIDRMask(ones, bits)))
	default:
		return serrors.New("invalid prefix", "prefix", prefix)
	}
	gw := unix.RawSockaddrDatalink{
		Len:    unix.SizeofSockaddrDatalink,
		Family: unix.AF_LINK,
		Index:  uint16(h.index),
	}

	// The kernel takes the routing table from the message, not from the socket.
	rtable, err := unix.Getrtable()
	if err != nil {
		return serrors.Wrap("getting routing table", err)
	}
	hdr := unix.RtMsghdr{
		Version: unix.RTM_VERSION,
		Tableid: uint16(rtable),
		Type:    typ,
		Hdrlen:  unix.SizeofRtMsghdr,
		Addrs:   unix.RTA_DST | unix.RTA_GATEWAY,
		Flags:   unix.RTF_UP | unix.RTF_STATIC,
	}
	sockaddrs := [][]byte{dst, asBytes(&gw)}
	if ones == bits {
		hdr.Flags |= unix.RTF_HOST
	} else {
		hdr.Addrs |= unix.RTA_NETMASK
		sockaddrs = append(sockaddrs, mask)
	}
	h.rtSeq++
	hdr.Seq = int32(h.rtSeq)

	msg := make([]byte, unix.SizeofRtMsghdr, 256)
	for _, sa := range sockaddrs {
		msg = append(msg, sa...)
		// Sockaddrs are aligned to sizeof(long).
		for len(msg)%8 != 0 {
			msg = append(msg, 0)
		}
	}
	hdr.Msglen = uint16(len(msg))
	copy(msg, asBytes(&hdr))

	// The kernel reports errors (e.g. EEXIST, ESRCH) as the write's result.
	if _, err := unix.Write(h.rtSock, msg); err != nil {
		return err
	}
	return nil
}

// asBytes returns the memory of *v as a byte slice.
func asBytes[T any](v *T) []byte {
	return unsafe.Slice((*byte)(unsafe.Pointer(v)), unsafe.Sizeof(*v))
}

func sockaddrInet4(ip [4]byte) []byte {
	return asBytes(&unix.RawSockaddrInet4{
		Len:    unix.SizeofSockaddrInet4,
		Family: unix.AF_INET,
		Addr:   ip,
	})
}

func sockaddrInet6(ip [16]byte) []byte {
	return asBytes(&unix.RawSockaddrInet6{
		Len:    unix.SizeofSockaddrInet6,
		Family: unix.AF_INET6,
		Addr:   ip,
	})
}

// Structures and ioctls from <net/if.h>, <netinet/in_var.h> and
// <netinet6/in6_var.h>.

type ifreqFlags struct {
	Name  [unix.IFNAMSIZ]byte
	Flags int16
	_     [14]byte
}

type inAliasReq struct {
	Name [unix.IFNAMSIZ]byte
	Addr unix.RawSockaddrInet4
	Dst  unix.RawSockaddrInet4
	Mask unix.RawSockaddrInet4
}

type in6AddrLifetime struct {
	Expire    int64
	Preferred int64
	Vltime    uint32
	Pltime    uint32
}

type in6AliasReq struct {
	Name     [unix.IFNAMSIZ]byte
	Addr     unix.RawSockaddrInet6
	Dst      unix.RawSockaddrInet6
	Mask     unix.RawSockaddrInet6
	Flags    int32
	Lifetime in6AddrLifetime
}

type ifAfReq struct {
	Name [unix.IFNAMSIZ]byte
	Af   uint8
}

const (
	// SIOCAIFADDR_IN6 is _IOW('i', 26, struct in6_aliasreq); it is missing in x/sys/unix.
	siocAIFADDRIN6 = 0x80000000 | (128 << 16) | ('i' << 8) | 26
	// nd6InfiniteLifetime is ND6_INFINITE_LIFETIME.
	nd6InfiniteLifetime = 0xffffffff
)

// The ioctl request numbers encode the size of their argument; make sure the Go
// structures match.
var (
	_ = [1]struct{}{}[unsafe.Sizeof(ifreqFlags{})-32]
	_ = [1]struct{}{}[unsafe.Sizeof(inAliasReq{})-(unix.SIOCAIFADDR>>16&0x1fff)]
	_ = [1]struct{}{}[unsafe.Sizeof(in6AliasReq{})-(siocAIFADDRIN6>>16&0x1fff)]
	_ = [1]struct{}{}[unsafe.Sizeof(ifAfReq{})-(unix.SIOCIFAFATTACH>>16&0x1fff)]
)

func ifName(name string) [unix.IFNAMSIZ]byte {
	var b [unix.IFNAMSIZ]byte
	copy(b[:unix.IFNAMSIZ-1], name)
	return b
}

// ioctl performs the ioctl req with arg on a datagram socket of the given family.
func ioctl(family int, req uint, arg unsafe.Pointer) error {
	fd, err := unix.Socket(family, unix.SOCK_DGRAM, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	// x/sys/unix has no exported ioctl wrapper taking an arbitrary pointer on
	// OpenBSD (ioctlPtr is unexported), so we use the syscall directly.
	//nolint:staticcheck // SA1019: no libc wrapper available, see above.
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(req), uintptr(arg))
	if errno != 0 {
		return errno
	}
	return nil
}

func setIfUp(name string) error {
	req := ifreqFlags{Name: ifName(name)}
	if err := ioctl(unix.AF_INET, unix.SIOCGIFFLAGS, unsafe.Pointer(&req)); err != nil {
		return serrors.Wrap("SIOCGIFFLAGS", err)
	}
	if req.Flags&unix.IFF_UP != 0 {
		return nil
	}
	req.Flags |= unix.IFF_UP
	if err := ioctl(unix.AF_INET, unix.SIOCSIFFLAGS, unsafe.Pointer(&req)); err != nil {
		return serrors.Wrap("SIOCSIFFLAGS", err)
	}
	return nil
}

// addAddr4 adds addr/32 to the interface, like `ifconfig name inet alias addr/32`.
func addAddr4(name string, addr netip.Addr) error {
	req := inAliasReq{
		Name: ifName(name),
		Addr: unix.RawSockaddrInet4{
			Len:    unix.SizeofSockaddrInet4,
			Family: unix.AF_INET,
			Addr:   addr.As4(),
		},
		Mask: unix.RawSockaddrInet4{
			Len:    unix.SizeofSockaddrInet4,
			Family: unix.AF_INET,
			Addr:   [4]byte{0xff, 0xff, 0xff, 0xff},
		},
	}
	if err := ioctl(unix.AF_INET, unix.SIOCAIFADDR, unsafe.Pointer(&req)); err != nil {
		return serrors.Wrap("SIOCAIFADDR", err)
	}
	return nil
}

// addAddr6 adds addr/128 to the interface, like `ifconfig name inet6 alias addr/128`.
func addAddr6(name string, addr netip.Addr) error {
	req := in6AliasReq{
		Name: ifName(name),
		Addr: unix.RawSockaddrInet6{
			Len:    unix.SizeofSockaddrInet6,
			Family: unix.AF_INET6,
			Addr:   addr.As16(),
		},
		Mask: unix.RawSockaddrInet6{
			Len:    unix.SizeofSockaddrInet6,
			Family: unix.AF_INET6,
			Addr:   [16]byte(net.CIDRMask(128, 128)),
		},
		Lifetime: in6AddrLifetime{
			Vltime: nd6InfiniteLifetime,
			Pltime: nd6InfiniteLifetime,
		},
	}
	if err := ioctl(unix.AF_INET6, siocAIFADDRIN6, unsafe.Pointer(&req)); err != nil {
		return serrors.Wrap("SIOCAIFADDR_IN6", err)
	}
	return nil
}

// attachInet6 enables IPv6 on the interface, which configures a link-local
// address, like `ifconfig name inet6 eui64`.
func attachInet6(name string) error {
	req := ifAfReq{Name: ifName(name), Af: unix.AF_INET6}
	if err := ioctl(unix.AF_INET6, unix.SIOCIFAFATTACH, unsafe.Pointer(&req)); err != nil {
		return serrors.Wrap("SIOCIFAFATTACH", err)
	}
	return nil
}
