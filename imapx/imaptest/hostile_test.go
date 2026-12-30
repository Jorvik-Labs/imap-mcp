package imaptest

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Jorvik-Labs/imap-mcp/imapx"
)

// hostile is a mail server that answers with far more than it was asked for:
// flood[command] is written over and over, up to size bytes, and once[command]
// is written once, with $ replaced by the command's tag.
type hostile struct {
	caps  string // beyond IMAP4rev1
	flood map[string]string
	once  map[string]string
	size  int
}

func (h hostile) serve(c net.Conn) {
	defer func() { _ = c.Close() }()
	br := bufio.NewReader(c)
	say := func(s string) { _, _ = io.WriteString(c, s) }
	say("* OK [CAPABILITY IMAP4rev1" + h.caps + "] ready\r\n")
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return
		}
		tag, rest, _ := strings.Cut(strings.TrimSpace(line), " ")
		rest = strings.ToUpper(rest)
		switch {
		case rest == "CAPABILITY":
			say("* CAPABILITY IMAP4rev1" + h.caps + "\r\n")
		case strings.HasPrefix(rest, "EXAMINE"), strings.HasPrefix(rest, "SELECT"):
			say("* 1 EXISTS\r\n* OK [UIDVALIDITY 7] ok\r\n")
		case strings.Contains(rest, "RFC822.SIZE)"):
			say("* 1 FETCH (UID 5 RFC822.SIZE 100)\r\n")
		case strings.Contains(rest, "BODY.PEEK[]"):
			say(fmt.Sprintf("* 1 FETCH (UID 5 BODY[] {%d}\r\n", h.size))
		}
		completed := false
		for command, reply := range h.once {
			if strings.Contains(rest, command) {
				completed = completed || strings.HasPrefix(reply, "$ ")
				say(strings.ReplaceAll(reply, "$", tag))
			}
		}
		for command, row := range h.flood {
			if !strings.Contains(rest, command) {
				continue
			}
			chunk := strings.Repeat(row, 1+(64<<10)/len(row))
			for sent := 0; sent < h.size; sent += len(chunk) {
				if _, err := io.WriteString(c, chunk); err != nil {
					return
				}
			}
		}
		if !completed {
			say(tag + " OK done\r\n")
		}
	}
}

type dialTo string

func (d dialTo) DialContext(ctx context.Context, network, _ string) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, network, string(d))
}

func dialHostile(t *testing.T, h hostile) *imapx.Conn {
	t.Helper()
	cert, pool := newCert(t, Hostname)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go h.serve(c)
		}
	}()
	conn, err := imapx.Dial(t.Context(), imapx.Account{Host: Hostname, Port: 993, Security: imapx.SecurityTLS, Username: "u", Password: "p"},
		imapx.Options{Dialer: dialTo(ln.Addr().String()), RootCAs: pool})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

// peakHeap runs fn and returns the most heap in use meanwhile, in MB.
func peakHeap(fn func()) uint64 {
	runtime.GC()
	var peak atomic.Uint64
	stop, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		var ms runtime.MemStats
		for {
			runtime.ReadMemStats(&ms)
			peak.Store(max(peak.Load(), ms.HeapInuse))
			select {
			case <-stop:
				return
			case <-time.After(2 * time.Millisecond):
			}
		}
	}()
	fn()
	close(stop)
	<-stopped
	return peak.Load() >> 20
}

// A server that sends far more than it should is cut off, whatever it
// said beforehand. (Malformed answers can still be costly: see maxResponse.)
func TestServerFloodIsCutOff(t *testing.T) {
	const size = 40 << 20
	ref := imapx.Ref{Folder: "INBOX", UIDValidity: 7, UID: 5}
	for name, tc := range map[string]struct {
		flood map[string]string
		call  func(ctx context.Context, c *imapx.Conn) error
	}{
		"a message larger than announced": {map[string]string{"BODY.PEEK[]": "a"}, func(ctx context.Context, c *imapx.Conn) error {
			_, err := c.FetchRaw(ctx, ref, 10<<20)
			return err
		}},
		"endless folders": {map[string]string{"LIST": "* LIST () NIL a\r\n"}, func(ctx context.Context, c *imapx.Conn) error {
			_, err := c.ListFolders(ctx)
			return err
		}},
		"endless messages": {map[string]string{"FETCH": "* 1 FETCH (UID 5)\r\n"}, func(ctx context.Context, c *imapx.Conn) error {
			_, err := c.GetMessage(ctx, ref, 0)
			return err
		}},
		"endless matches": {map[string]string{"SEARCH": "* SEARCH 1 3 5 7 9 2 4 6 8\r\n"}, func(ctx context.Context, c *imapx.Conn) error {
			_, err := c.Search(ctx, "INBOX", imapx.Query{From: "a"}, 10, "")
			return err
		}},
	} {
		t.Run(name, func(t *testing.T) {
			conn := dialHostile(t, hostile{flood: tc.flood, size: size})
			var err error
			mb := peakHeap(func() { err = tc.call(t.Context(), conn) })
			if err == nil {
				t.Error("want an error")
			}
			t.Logf("peak heap %d MB: %v", mb, err)
			if mb > 150 {
				t.Errorf("peak heap %d MB", mb)
			}
		})
	}
}

// A few bytes can claim any number of matches. Listing them must cost neither
// memory nor time.
func TestHugeRangeOfMatchesIsRefused(t *testing.T) {
	for name, reply := range map[string]string{
		"range":      "* ESEARCH (TAG \"$\") UID ALL 1:200000000\r\n",
		"many":       "* ESEARCH (TAG \"$\") UID ALL 1:900000,1000000:1900000\r\n",
		"open ended": "* ESEARCH (TAG \"$\") UID ALL 1:*\r\n",
		"zero":       "* SEARCH 0\r\n",
		"all":        "* ESEARCH (TAG \"$\") UID ALL 1:4294967295\r\n",
	} {
		t.Run(name, func(t *testing.T) {
			conn := dialHostile(t, hostile{once: map[string]string{"SEARCH": reply}})
			var err error
			mb := peakHeap(func() { _, err = conn.Search(t.Context(), "INBOX", imapx.Query{From: "a"}, 10, "") })
			t.Logf("peak heap %d MB: %v", mb, err)
			if err == nil {
				t.Error("want an error")
			}
			if mb > 50 {
				t.Errorf("peak heap %d MB", mb)
			}
		})
	}
}

// The highest UID is a valid answer, and go-imap's own listing never returns
// for it.
func TestHighestUID(t *testing.T) {
	for _, reply := range []string{"* SEARCH 4294967295\r\n", "* ESEARCH (TAG \"$\") UID ALL 4294967294:4294967295\r\n"} {
		conn := dialHostile(t, hostile{once: map[string]string{"SEARCH": reply}})
		done := make(chan struct{})
		go func() {
			defer close(done)
			if _, err := conn.Search(t.Context(), "INBOX", imapx.Query{From: "a"}, 10, ""); err != nil {
				t.Errorf("%q: %v", reply, err)
			}
		}()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatalf("%q: the search never returned", reply)
		}
	}
}

// Nor may the server's account of what it moved cost anything.
func TestHugeRangeOfMovesIsIgnored(t *testing.T) {
	ref := imapx.Ref{Folder: "INBOX", UIDValidity: 7, UID: 5}
	for _, set := range []string{"1:200000000", "4294967295", "1:4294967295"} {
		for name, h := range map[string]hostile{
			"move": {caps: " UIDPLUS MOVE", once: map[string]string{"SEARCH": "* SEARCH 5\r\n", "UID MOVE": "* OK [COPYUID 9 " + set + " " + set + "] moved\r\n"}},
			"copy": {caps: " UIDPLUS", once: map[string]string{"SEARCH": "* SEARCH 5\r\n", "UID COPY": "$ OK [COPYUID 9 " + set + " " + set + "] copied\r\n"}},
		} {
			t.Run(name+" "+set, func(t *testing.T) {
				h.once["LIST"] = "* LIST () \"/\" Archive\r\n"
				conn := dialHostile(t, h)
				var res *imapx.MoveResult
				var err error
				mb := peakHeap(func() { res, err = conn.Move(t.Context(), []imapx.Ref{ref}, "Archive") })
				if err != nil {
					t.Fatal(err)
				}
				refs := 0
				if set == "4294967295" { // one message, as asked: believed
					refs = 1
				}
				if res.Moved != 1 || len(res.NewRefs) != refs || mb > 50 {
					t.Errorf("moved %d (want 1), %d new refs (want %d), peak heap %d MB", res.Moved, len(res.NewRefs), refs, mb)
				}
			})
		}
	}
}
