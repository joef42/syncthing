// Copyright (C) 2026 The Syncthing Authors.
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this file,
// You can obtain one at https://mozilla.org/MPL/2.0/.

package connections

import (
	"fmt"
	"testing"
)

func TestFilterWANAddresses(t *testing.T) {
	// Kept: private (RFC 1918 / RFC 4193), link-local and loopback literals
	// are only reachable from the same network, and named hosts such as
	// relays expose no address of ours.
	keep := []string{
		"tcp://192.168.1.5:22000",
		"tcp://10.0.0.7:22000",
		"tcp://172.16.4.1:22000",
		"quic://[fd00::1]:22000",
		"tcp://[fe80::9ef:dff1:b332:5e56]:22000",
		"tcp://169.254.3.4:22000",
		"tcp://127.0.0.1:22000",
		"relay://relay.example.com:22067/?id=abc",
	}

	// Dropped: globally routable literals, unspecified addresses (the
	// discovery server substitutes our public source address for those), and
	// anything without a host at all.
	drop := []string{
		"tcp://203.0.113.9:22000",
		"quic://[2001:db8::1]:22000",
		"tcp://0.0.0.0:0",
		"quic://[::]:22000",
		"pure garbage",
		"",
	}

	// Interleave so that ordering and in-place filtering are exercised.
	var addrs []string
	for i := 0; i < len(keep) || i < len(drop); i++ {
		if i < len(keep) {
			addrs = append(addrs, keep[i])
		}
		if i < len(drop) {
			addrs = append(addrs, drop[i])
		}
	}

	res := filterWANAddresses(addrs)
	if fmt.Sprint(res) != fmt.Sprint(keep) {
		t.Logf("got %v", res)
		t.Logf("want %v", keep)
		t.Error("filterWANAddresses returned invalid addresses")
	}
}
