// Copyright 2017 ETH Zurich
// Copyright 2018 ETH Zurich, Anapaya Systems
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

// Package xnet contains low level networking calls for the gateway tunnel device
// (netlink on Linux, tun(4) and the routing socket on OpenBSD).
package xnet

import (
	"context"

	"github.com/scionproto/scion/gateway/control"
	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/private/serrors"
)

// Open creates a new DeviceHandle backed by a network interface of type tun.
// The interface will have the specified name.
func Open(ctx context.Context, name string) (control.DeviceHandle, error) {
	return open(ctx, name)
}

// OpenerWithOptions returns an Open implementation with the desired options attached.
func OpenerWithOptions(ctx context.Context, options ...DeviceOption) DeviceOpener {
	f := func(name string) (control.Device, error) {
		return open(ctx, name, options...)
	}
	return DeviceOpenerFunc(f)
}

// DeviceOpener opens Linux tunnels.
type DeviceOpener interface {
	Open(string) (control.Device, error)
}

type DeviceOpenerFunc func(name string) (control.Device, error)

func (f DeviceOpenerFunc) Open(name string) (control.Device, error) {
	return f(name)
}

// UseNameResolver constructs a control.DeviceOpener implementation that opens
// Linux devices with names resolved using the selected naming function.
func UseNameResolver(namer func(addr.IA) string,
	opener DeviceOpener) control.DeviceOpener {

	f := func(ctx context.Context, ia addr.IA) (control.Device, error) {
		n := namer(ia)
		return opener.Open(n)
	}
	return control.DeviceOpenerFunc(f)
}

type deviceOptions struct {
	routingOnlyNoCreate bool
}

type DeviceOption func(*deviceOptions)

func applyDeviceOptions(fs []DeviceOption) deviceOptions {
	o := deviceOptions{}
	for _, f := range fs {
		f(&o)
	}
	return o
}

// WithRoutingOnlyNoCreate signals to create a device handle that supports
// routing but reading and writing return errors. This can be used for
// implementations where data-plane forwarding is done by other applications.
// The device must already exist, and an error will be returned if it does not.
func WithRoutingOnlyNoCreate() DeviceOption {
	return func(o *deviceOptions) {
		o.routingOnlyNoCreate = true
	}
}

type errorReadWriteCloser struct{}

func (*errorReadWriteCloser) Read(b []byte) (int, error) {
	return 0, serrors.New("bug: attempt read on object that does not support read")
}

func (*errorReadWriteCloser) Write(b []byte) (int, error) {
	return 0, serrors.New("bug: attempt write on object that does not support write")
}

func (*errorReadWriteCloser) Close() error {
	return nil
}
