package connlimit

import (
	"net"
	"testing"
)

// Rekey moves a connection to the client a PROXY header named: the per-IP
// cap applies to that client (unless exempt), and Close releases the new key.
func TestRekey(t *testing.T) {
	t.Parallel()

	lb := net.ParseIP("127.0.0.1")
	l := NewListener(listenTCP(t), 10, 1, ExemptNets([]*net.IPNet{{IP: lb, Mask: net.CIDRMask(32, 32)},
		{IP: net.ParseIP("192.0.2.0"), Mask: net.CIDRMask(24, 32)}}))
	t.Cleanup(func() { _ = l.Close() })
	accept := func() net.Conn {
		t.Helper()
		c := dial(t, l.Addr().String())
		t.Cleanup(func() { _ = c.Close() })
		sc, err := l.Accept()
		if err != nil {
			t.Fatal(err)
		}
		return sc
	}
	a, b, c, d := accept(), accept(), accept(), accept() // the balancer is exempt
	if l.PerIP("127.0.0.1") != 4 {
		t.Fatalf("balancer counted %d", l.PerIP("127.0.0.1"))
	}
	client := net.ParseIP("203.0.113.5")
	if !Rekey(a, client) || l.PerIP("203.0.113.5") != 1 || l.PerIP("127.0.0.1") != 3 {
		t.Fatalf("after rekey: client %d, balancer %d", l.PerIP("203.0.113.5"), l.PerIP("127.0.0.1"))
	}
	if Rekey(b, client) {
		t.Fatal("second connection of the client admitted over the per-IP cap of 1")
	}
	if l.RefusedPerIP() != 1 || l.Refused() != 1 || l.PerIP("127.0.0.1") != 3 {
		t.Fatalf("refused %d/%d, balancer %d", l.RefusedPerIP(), l.Refused(), l.PerIP("127.0.0.1"))
	}
	// Exempt clients (a CDN in trusted_proxies behind the balancer) are not capped.
	if !Rekey(b, net.ParseIP("192.0.2.1")) || !Rekey(c, net.ParseIP("192.0.2.1")) {
		t.Fatal("exempt client capped")
	}
	// Close releases the moved key once; Rekey after Close changes nothing.
	_ = a.Close()
	_ = a.Close()
	if l.PerIP("203.0.113.5") != 0 || l.Open() != 3 {
		t.Fatalf("after close: client %d, open %d", l.PerIP("203.0.113.5"), l.Open())
	}
	if !Rekey(a, client) || l.PerIP("203.0.113.5") != 0 {
		t.Fatal("rekey after close counted")
	}
	if !Rekey(d, client) || l.PerIP("203.0.113.5") != 1 {
		t.Fatal("the client's slot was not freed")
	}
	// Not a Listener connection: left alone.
	if !Rekey(dial(t, l.Addr().String()), client) {
		t.Fatal("foreign connection")
	}
}
