package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	"github.com/session-warrant/session-warrant/agent/internal/pb"
)

// fakeCentral signs any CSR with its CA and remembers the token it was handed.
type fakeCentral struct {
	pb.UnimplementedNodeEnrollmentServiceServer
	ca     *x509.Certificate
	caKey  *ecdsa.PrivateKey
	tokens []string
}

func (f *fakeCentral) GetCa(context.Context, *pb.GetCaRequest) (*pb.GetCaResponse, error) {
	return &pb.GetCaResponse{CaDer: f.ca.Raw}, nil
}

func (f *fakeCentral) Join(_ context.Context, r *pb.JoinRequest) (*pb.JoinResponse, error) {
	f.tokens = append(f.tokens, r.Token)
	csr, err := x509.ParseCertificateRequest(r.CsrDer)
	if err != nil {
		return nil, err
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(7), Subject: csr.Subject, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, f.ca, csr.PublicKey, f.caKey)
	if err != nil {
		return nil, err
	}
	return &pb.JoinResponse{CertificateDer: der, CaDer: f.ca.Raw, SigningKeyId: "central", SigningKeyPem: "-----BEGIN PUBLIC KEY-----\nx\n-----END PUBLIC KEY-----\n"}, nil
}

func newCA(t *testing.T, cn string) (*x509.Certificate, *ecdsa.PrivateKey) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c, key
}

// startCentral serves TLS for "localhost" signed by a fresh CA, without asking for a client certificate.
func startCentral(t *testing.T) (*fakeCentral, string) {
	ca, caKey := newCA(t, "test node CA")
	srvKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(2),
		Subject: pkix.Name{CommonName: "server"}, DNSNames: []string{"localhost"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}, ca, &srvKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeCentral{ca: ca, caKey: caKey}
	srv := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: srvKey}}})))
	pb.RegisterNodeEnrollmentServiceServer(srv, f)
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve(lis)
	t.Cleanup(srv.Stop)
	_, port, _ := net.SplitHostPort(lis.Addr().String())
	return f, "localhost:" + port
}

func pinOf(c *x509.Certificate) string {
	s := sha256.Sum256(c.Raw)
	return "sha256:" + hex.EncodeToString(s[:])
}

func TestJoinWritesABundleTheInstallerReads(t *testing.T) {
	f, addr := startCentral(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	j, err := join(ctx, addr, "swj_ok", pinOf(f.ca), "node-1")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := j.write(dir, addr); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"tls/node.pem", "tls/node.key", "tls/ca.pem", "keys/central.pem", "upstream"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Errorf("missing %s: %v", name, err)
		}
	}
	if st, _ := os.Stat(filepath.Join(dir, "tls/node.key")); st.Mode().Perm() != 0o600 {
		t.Errorf("node.key mode %v, want 0600", st.Mode().Perm())
	}
	if _, err := tls.LoadX509KeyPair(filepath.Join(dir, "tls/node.pem"), filepath.Join(dir, "tls/node.key")); err != nil {
		t.Errorf("certificate and key do not pair: %v", err)
	}
	if up, _ := os.ReadFile(filepath.Join(dir, "upstream")); strings.TrimSpace(string(up)) != addr {
		t.Errorf("upstream %q, want %q", up, addr)
	}
	cert, _ := x509.ParseCertificate(j.cert)
	if cert.Subject.CommonName != "node-1" {
		t.Errorf("CN %q", cert.Subject.CommonName)
	}
}

// A server whose CA does not match the pin never sees the token.
func TestJoinSendsNoTokenToAnUnpinnedServer(t *testing.T) {
	f, addr := startCentral(t)
	other, _ := newCA(t, "someone else")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	_, err := join(ctx, addr, "swj_secret", pinOf(other), "node-1")
	if err == nil || !strings.Contains(err.Error(), "CA 지문이 다르다") {
		t.Fatalf("want pin mismatch, got %v", err)
	}
	if len(f.tokens) != 0 {
		t.Fatalf("token reached the server: %v", f.tokens)
	}
}

func TestJoinRefusesBadInput(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct{ pin, host string }{
		{"deadbeef", "node-1"},                       // no sha256: prefix, wrong length
		{"sha256:" + strings.Repeat("0", 64), "a b"}, // not a hostname
	} {
		if _, err := join(ctx, "localhost:1", "swj_x", c.pin, c.host); err == nil {
			t.Errorf("pin %q host %q: want error", c.pin, c.host)
		}
	}
}
