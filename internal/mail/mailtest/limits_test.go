package mailtest

import (
	"bufio"
	"fmt"
	"net"
	"net/smtp"
	"strings"
	"testing"
	"time"
)

// The sink keeps only the most recent messages in memory.
func TestKeepsOnlyRecentMessages(t *testing.T) {
	t.Parallel()

	s, err := Start("127.0.0.1:0", Options{Keep: 5})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cerr := s.Close(); cerr != nil {
			t.Error(cerr)
		}
	})
	for i := range 12 {
		msg := fmt.Sprintf("Subject: m%d\r\n\r\nbody\r\n", i)
		if err := smtp.SendMail(s.Addr(), nil, "a@example.com", []string{"b@example.com"}, []byte(msg)); err != nil {
			t.Fatal(err)
		}
	}
	got := s.Messages()
	if len(got) != 5 || got[0].Subject != "m7" || got[4].Subject != "m11" {
		t.Fatalf("kept %d messages: first %q", len(got), got[0].Subject)
	}
	if (&Server{}).keep() != DefaultKeep || DefaultKeep != 1000 {
		t.Fatal("default keep")
	}
}

// An endless line is cut off at MaxLine instead of being buffered.
func TestLineLengthCap(t *testing.T) {
	t.Parallel()

	s, err := Start("127.0.0.1:0", Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cerr := s.Close(); cerr != nil {
			t.Error(cerr)
		}
	})
	var d net.Dialer
	c, err := d.DialContext(t.Context(), "tcp", s.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }() // best effort; the server has already hung up
	if err = c.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	r := bufio.NewReader(c)
	if _, err = r.ReadString('\n'); err != nil { // greeting
		t.Fatal(err)
	}
	go func() {
		chunk := []byte(strings.Repeat("A", 64<<10))
		for range 40 { // 2.5 MiB without a newline
			if _, werr := c.Write(chunk); werr != nil {
				return
			}
		}
	}()
	l, err := r.ReadString('\n')
	if err != nil || !strings.HasPrefix(l, "500") {
		t.Fatalf("reply %q %v", l, err)
	}
	if _, err := r.ReadString('\n'); err == nil {
		t.Fatal("session not closed after an overlong line")
	}
}
