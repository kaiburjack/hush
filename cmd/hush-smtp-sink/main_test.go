package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"net/smtp"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/HBTGmbH/hush/internal/mail/mailtest"
)

func TestSinkWritesJSONLines(t *testing.T) {
	t.Parallel()

	out := filepath.Join(t.TempDir(), "mails.ndjson")
	addrc := make(chan string, 1)
	var stopc chan<- struct{}
	done := make(chan error, 1)
	go func() {
		done <- run([]string{"-addr", "127.0.0.1:0", "-out", out}, os.Getenv, func(a string, s chan<- struct{}) { stopc = s; addrc <- a })
	}()
	var addr string
	select {
	case addr = <-addrc:
	case err := <-done:
		t.Fatal(err)
	}
	msg := "Subject: =?utf-8?q?Hush:_hallo_=C3=A4?=\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nYour code: 123456=0A\r\n"
	if err := smtp.SendMail(addr, nil, "hush@example.com", []string{"bob@partner.test"}, []byte(msg)); err != nil {
		t.Fatal(err)
	}
	var got mailtest.Message
	deadline := time.Now().Add(5 * time.Second)
	for {
		if b, rerr := os.ReadFile(filepath.Clean(out)); rerr == nil {
			sc := bufio.NewScanner(bytes.NewReader(b))
			if sc.Scan() {
				if jerr := json.Unmarshal(sc.Bytes(), &got); jerr != nil {
					t.Fatal(jerr)
				}
			}
		}
		if got.From != "" || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got.From != "hush@example.com" || len(got.To) != 1 || got.To[0] != "bob@partner.test" ||
		got.Subject != "Hush: hallo ä" || !strings.Contains(got.Text, "Your code: 123456") {
		t.Fatalf("got %+v", got)
	}
	close(stopc)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestSinkRejectsBadFlags(t *testing.T) {
	t.Parallel()

	if err := run([]string{"-tls", "maybe", "-addr", "127.0.0.1:0"}, os.Getenv, nil); err == nil {
		t.Fatal("bad -tls accepted")
	}
}

func TestSinkPasswordNeverFromArgv(t *testing.T) {
	t.Parallel()

	env := testEnv{passwordEnv: ""}
	if err := run([]string{"-addr", "127.0.0.1:0", "-user", "u", "-password", "p"}, env.getenv, nil); err == nil || !strings.Contains(err.Error(), passwordEnv) {
		t.Fatalf("-password accepted: %v", err)
	}
	if err := run([]string{"-addr", "127.0.0.1:0", "-user", "u"}, env.getenv, nil); err == nil {
		t.Fatal("-user without a password accepted")
	}
	if err := run([]string{"-addr", "127.0.0.1:0", "-password-file", "x"}, env.getenv, nil); err == nil {
		t.Fatal("-password-file without -user accepted")
	}
	pf := filepath.Join(t.TempDir(), "pw")
	if err := os.WriteFile(pf, []byte("from-file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if p, err := sinkPassword("u", pf, env.getenv); err != nil || p != "from-file" {
		t.Fatalf("file: %q %v", p, err)
	}
	env[passwordEnv] = "from-env"
	if p, err := sinkPassword("u", "", env.getenv); err != nil || p != "from-env" {
		t.Fatalf("env: %q %v", p, err)
	}
	if p, err := sinkPassword("u", pf, env.getenv); err != nil || p != "from-file" {
		t.Fatalf("the file must win over the env: %q %v", p, err)
	}
}

// The password from the environment really gates AUTH PLAIN.
func TestSinkAuthWithEnvPassword(t *testing.T) {
	t.Parallel()

	env := testEnv{passwordEnv: "s3cret-pw"}
	addrc := make(chan string, 1)
	var stopc chan<- struct{}
	done := make(chan error, 1)
	go func() {
		done <- run([]string{"-addr", "127.0.0.1:0", "-out", filepath.Join(t.TempDir(), "m.ndjson"), "-user", "u"}, env.getenv,
			func(a string, s chan<- struct{}) { stopc = s; addrc <- a })
	}()
	var addr string
	select {
	case addr = <-addrc:
	case err := <-done:
		t.Fatal(err)
	}
	defer func() {
		close(stopc)
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	msg := []byte("Subject: x\r\n\r\nbody\r\n")
	host := strings.Split(addr, ":")[0]
	if err := smtp.SendMail(addr, smtp.PlainAuth("", "u", "wrong", host), "a@example.com", []string{"b@example.com"}, msg); err == nil {
		t.Fatal("wrong password accepted")
	}
	if err := smtp.SendMail(addr, smtp.PlainAuth("", "u", "s3cret-pw", host), "a@example.com", []string{"b@example.com"}, msg); err != nil {
		t.Fatal(err)
	}
}

// testEnv replaces t.Setenv in parallel tests: its variables shadow the
// process environment.
type testEnv map[string]string

func (e testEnv) getenv(k string) string {
	if v, ok := e[k]; ok {
		return v
	}
	return os.Getenv(k)
}
