package collab

import (
	"context"
	"net"
	"testing"
	"time"
)

// The DNS listener must record only tokens this server issued, under the
// configured domain; anything else could grow memory without bound.
func TestDNSRecordsOnlyIssuedTokensUnderTheDomain(t *testing.T) {
	srv := NewServer("http://x")
	srv.SetDNSDomain("oob.example.com")
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = srv.ServeDNS(ctx, conn, net.IPv4(127, 0, 0, 1)) }()

	client, err := net.Dial("udp", conn.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	ask := func(name string) {
		_, _ = client.Write(buildQuery(name))
		_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 512)
		_, _ = client.Read(buf)
	}

	ask("madeup1.oob.example.com")        // never issued
	ask("madeup2.somewhere-else.example") // wrong domain
	for _, tok := range []string{"madeup1", "madeup2"} {
		if n := srv.InteractionCount(tok); n != 0 {
			t.Errorf("unissued token %q recorded %d interaction(s)", tok, n)
		}
	}
	srv.mu.Lock()
	keys := len(srv.interactions)
	srv.mu.Unlock()
	if keys != 0 {
		t.Errorf("unissued names created %d record bucket(s)", keys)
	}

	// An issued token is recorded only under the configured domain.
	tok, _ := srv.NewToken()
	ask(tok + ".somewhere-else.example")
	if n := srv.InteractionCount(tok); n != 0 {
		t.Errorf("issued token under the wrong domain recorded %d interaction(s)", n)
	}
	ask(tok + ".oob.example.com")
	if n := srv.InteractionCount(tok); n != 1 {
		t.Errorf("issued token under the domain recorded %d interaction(s), want 1", n)
	}
}
