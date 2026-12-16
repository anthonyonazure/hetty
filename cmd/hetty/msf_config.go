package main

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"os"

	"github.com/mitchellh/go-homedir"

	"github.com/dstotijn/hetty/pkg/msf"
)

// msfFlags are the Metasploit RPC connection flags shared by `hetty` and
// `hetty sweep`. Certificates are checked by default.
type msfFlags struct {
	url, user, pass, certFile string
	insecure                  bool
}

func (f *msfFlags) register(fs *flag.FlagSet, urlHelp string) {
	fs.StringVar(&f.url, "msf-url", "", urlHelp)
	fs.StringVar(&f.user, "msf-user", "msf", "Metasploit RPC username.")
	fs.StringVar(&f.pass, "msf-pass", "", "Metasploit RPC password.")
	fs.StringVar(&f.certFile, "msf-cert", "",
		"PEM file with msfrpcd's certificate (trusted exactly as presented) or the CA that signed it.")
	fs.BoolVar(&f.insecure, "msf-insecure", false,
		"Skip certificate checks for the Metasploit RPC endpoint. Prefer --msf-cert.")
}

// config builds the client settings, reading --msf-cert.
func (f *msfFlags) config() (msf.Config, error) {
	cfg := msf.Config{URL: f.url, User: f.user, Pass: f.pass, Insecure: f.insecure}
	if f.certFile == "" {
		return cfg, nil
	}
	path, err := homedir.Expand(f.certFile)
	if err != nil {
		return cfg, fmt.Errorf("--msf-cert: %w", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return cfg, fmt.Errorf("--msf-cert: %w", err)
	}
	for len(data) > 0 {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return cfg, fmt.Errorf("--msf-cert: %w", err)
		}
		cfg.Trusted = append(cfg.Trusted, c)
	}
	if len(cfg.Trusted) == 0 {
		return cfg, errors.New("--msf-cert: no PEM certificate found in " + path)
	}
	return cfg, nil
}
