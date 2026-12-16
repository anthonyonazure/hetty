package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"flag"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dstotijn/hetty/pkg/msf"
)

// Both commands check the Metasploit certificate unless told not to.
func TestMetasploitChecksCertificatesByDefault(t *testing.T) {
	hetty, _ := NewHettyCommand()
	for name, fs := range map[string]*flag.FlagSet{"hetty": hetty.FlagSet, "hetty sweep": newSweepCommand().FlagSet} {
		f := fs.Lookup("msf-insecure")
		if f == nil || f.DefValue != "false" {
			t.Errorf("%s: --msf-insecure defaults to %v, want false", name, f)
		}
		if fs.Lookup("msf-cert") == nil {
			t.Errorf("%s: no --msf-cert flag", name)
		}
	}
}

// selfSigned makes a fresh self-signed certificate naming only name, like the
// one msfrpcd makes for itself.
func selfSigned(t *testing.T, name string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: name},
		DNSNames:     []string{name},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

// msfTLSServer is a local TLS server with its own self-signed certificate
// (naming msfrpcd.invalid, not the address it is reached at) that counts the
// requests that reach it.
func msfTLSServer(t *testing.T) (*httptest.Server, *int32) {
	t.Helper()
	var hits int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{selfSigned(t, "msfrpcd.invalid")}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, &hits
}

func msfClientFromArgs(t *testing.T, args ...string) (*msf.Client, error) {
	t.Helper()
	var f msfFlags
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	f.register(fs, "")
	if err := fs.Parse(args); err != nil {
		t.Fatal(err)
	}
	cfg, err := f.config()
	if err != nil {
		return nil, err
	}
	return msf.New(cfg), nil
}

// With default settings, a server whose certificate is not trusted gets
// nothing: the password is never sent, and the error says what to do.
func TestMetasploitRefusesAnUntrustedCertificate(t *testing.T) {
	srv, hits := msfTLSServer(t)
	c, err := msfClientFromArgs(t, "--msf-url", srv.URL+"/api/", "--msf-pass", "s3cret")
	if err != nil {
		t.Fatal(err)
	}
	err = c.Login(context.Background())
	if err == nil || !strings.Contains(err.Error(), "--msf-cert") {
		t.Fatalf("login to an untrusted server: %v, want a refusal naming --msf-cert", err)
	}
	if n := atomic.LoadInt32(hits); n != 0 {
		t.Fatalf("the untrusted server received %d request(s)", n)
	}
}

// A pinned certificate is trusted exactly as presented, even under a name it
// does not carry (msfrpcd's own self-signed certificate rarely matches).
func TestMetasploitTrustsAPinnedCertificate(t *testing.T) {
	srv, hits := msfTLSServer(t)
	other, _ := msfTLSServer(t)
	dir := t.TempDir()
	write := func(name string, s *httptest.Server) string {
		path := filepath.Join(dir, name)
		pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.TLS.Certificates[0].Leaf.Raw})
		if err := os.WriteFile(path, pemBytes, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	byName := srv.URL + "/api/" // an IP address the certificate does not name

	wrong, err := msfClientFromArgs(t, "--msf-url", byName, "--msf-cert", write("other.pem", other))
	if err != nil {
		t.Fatal(err)
	}
	if err := wrong.Login(context.Background()); err == nil || atomic.LoadInt32(hits) != 0 {
		t.Fatalf("a different pinned certificate was accepted (err %v, %d requests)", err, atomic.LoadInt32(hits))
	}

	right, err := msfClientFromArgs(t, "--msf-url", byName, "--msf-cert", write("msfrpcd.pem", srv))
	if err != nil {
		t.Fatal(err)
	}
	_ = right.Login(context.Background()) // the stub does not speak the RPC protocol
	if atomic.LoadInt32(hits) != 1 {
		t.Fatal("the pinned server was not reached")
	}

	if _, err := msfClientFromArgs(t, "--msf-url", byName, "--msf-cert", filepath.Join(dir, "missing.pem")); err == nil {
		t.Error("a missing --msf-cert file was accepted")
	}
}

// The login is never resent to wherever the endpoint redirects, which could
// be plain HTTP.
func TestMetasploitDoesNotFollowRedirects(t *testing.T) {
	var elsewhere int32
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&elsewhere, 1)
	}))
	defer plain.Close()
	bouncer := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plain.URL+"/api/", http.StatusTemporaryRedirect)
	}))
	bouncer.TLS = &tls.Config{Certificates: []tls.Certificate{selfSigned(t, "msfrpcd.invalid")}}
	bouncer.StartTLS()
	defer bouncer.Close()

	path := filepath.Join(t.TempDir(), "msfrpcd.pem")
	_ = os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: bouncer.TLS.Certificates[0].Leaf.Raw}), 0o600)
	c, err := msfClientFromArgs(t, "--msf-url", bouncer.URL+"/api/", "--msf-pass", "s3cret", "--msf-cert", path)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Login(context.Background()); err == nil || !strings.Contains(err.Error(), "redirect") {
		t.Fatalf("login through a redirect: %v, want it refused", err)
	}
	if n := atomic.LoadInt32(&elsewhere); n != 0 {
		t.Fatalf("the login was resent to the redirect target %d time(s)", n)
	}
}
