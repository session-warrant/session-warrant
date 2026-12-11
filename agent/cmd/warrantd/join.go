package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	"github.com/session-warrant/session-warrant/agent/internal/pb"
)

// warrantd join — 등록 토큰으로 이 노드의 인증서를 받는다(install.sh -join 이 부른다).
// 개인키는 여기서 만들고 노드를 떠나지 않는다. 서버에는 CSR 만 간다.
// 결과는 pki.sh bundle 꾸러미와 같은 모양의 디렉터리라 install.sh 가 같은 길로 설치한다.

var safeName = regexp.MustCompile(`^[A-Za-z0-9._-]{1,253}$`)

// Called by main when the first argument is "join". Returns the process exit code.
func runJoin(args []string) int {
	fs := flag.NewFlagSet("join", flag.ContinueOnError)
	server := fs.String("server", "", "중앙 gRPC 주소 host:port")
	token := fs.String("token", "", "등록 토큰 (POST /api/nodes/join-tokens)")
	pin := fs.String("ca-pin", "", "토큰과 함께 받은 CA 지문 sha256:<hex>")
	out := fs.String("out", "", "결과 디렉터리 — tls/{node,ca}.pem · tls/node.key · keys/<id>.pem · upstream")
	host := fs.String("hostname", "", "인증서 CN. 비우면 os.Hostname() — warrantd 가 NodeHello 로 말하는 값과 같아야 한다")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *server == "" || *token == "" || *pin == "" || *out == "" {
		fmt.Fprintln(os.Stderr, "usage: warrantd join -server host:9090 -token swj_… -ca-pin sha256:… -out DIR")
		return 2
	}
	h := *host
	if h == "" {
		var err error
		if h, err = os.Hostname(); err != nil {
			log.Printf("join: hostname: %v", err)
			return 1
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	j, err := join(ctx, *server, *token, *pin, h)
	if err != nil {
		log.Printf("join: %v", err)
		return 1
	}
	if err := j.write(*out, *server); err != nil {
		log.Printf("join: %v", err)
		return 1
	}
	sum := sha256.Sum256(j.cert)
	fmt.Printf("join: %s 의 노드 인증서를 받았다 (신원 sha256:%s)\n", h, hex.EncodeToString(sum[:]))
	return 0
}

type joined struct {
	key           *ecdsa.PrivateKey
	cert, ca      []byte // DER
	keyID, keyPEM string
}

// join trusts the server only after its CA matches the pin, and sends the token only over a connection verified
// against that CA. extra is for tests (a dialer).
func join(ctx context.Context, server, token, pin, host string, extra ...grpc.DialOption) (*joined, error) {
	if !safeName.MatchString(host) {
		return nil, fmt.Errorf("hostname %q 는 인증서 CN 으로 못 쓴다", host)
	}
	want, err := parsePin(pin)
	if err != nil {
		return nil, err
	}

	// 1. The CA, before trusting anything. The pin is what makes this answer believable.
	insecureTLS := credentials.NewTLS(&tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}) // verified by pin below
	caResp, err := call(server, insecureTLS, extra, func(c pb.NodeEnrollmentServiceClient) (*pb.GetCaResponse, error) {
		return c.GetCa(ctx, &pb.GetCaRequest{})
	})
	if err != nil {
		return nil, fmt.Errorf("CA 를 못 받았다 (%s): %w", server, err)
	}
	ca := caResp.GetCaDer()
	if got := sha256.Sum256(ca); !bytes.Equal(got[:], want) {
		return nil, fmt.Errorf("CA 지문이 다르다: 서버 sha256:%s, 받은 핀 %s — 주소가 맞는지, 토큰을 발급한 서버인지 확인", hex.EncodeToString(got[:]), pin)
	}
	caCert, err := x509.ParseCertificate(ca)
	if err != nil {
		return nil, fmt.Errorf("CA: %w", err)
	}

	// 2. The key stays here; only the CSR goes out.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{Organization: []string{"Session Warrant"}, CommonName: host},
		DNSNames: []string{host},
	}, key)
	if err != nil {
		return nil, err
	}

	// 3. Token + CSR over TLS verified against the pinned CA (server name = the endpoint's host).
	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	verified := credentials.NewTLS(&tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12})
	resp, err := call(server, verified, extra, func(c pb.NodeEnrollmentServiceClient) (*pb.JoinResponse, error) {
		return c.Join(ctx, &pb.JoinRequest{Token: token, CsrDer: csr})
	})
	if err != nil {
		return nil, fmt.Errorf("등록 거부: %w", err)
	}
	cert, err := x509.ParseCertificate(resp.GetCertificateDer())
	if err != nil {
		return nil, fmt.Errorf("받은 인증서: %w", err)
	}
	if !key.PublicKey.Equal(cert.PublicKey) || !bytes.Equal(resp.GetCaDer(), ca) {
		return nil, errors.New("받은 인증서가 이 요청의 것이 아니다")
	}
	if !safeName.MatchString(resp.GetSigningKeyId()) || strings.Trim(resp.GetSigningKeyId(), ".") == "" {
		return nil, fmt.Errorf("서명 키 id %q 를 파일 이름으로 못 쓴다", resp.GetSigningKeyId())
	}
	return &joined{key: key, cert: resp.GetCertificateDer(), ca: ca, keyID: resp.GetSigningKeyId(), keyPEM: resp.GetSigningKeyPem()}, nil
}

func call[T any](server string, creds credentials.TransportCredentials, extra []grpc.DialOption,
	f func(pb.NodeEnrollmentServiceClient) (T, error)) (T, error) {
	var zero T
	conn, err := grpc.NewClient(server, append([]grpc.DialOption{grpc.WithTransportCredentials(creds)}, extra...)...)
	if err != nil {
		return zero, err
	}
	defer conn.Close()
	return f(pb.NewNodeEnrollmentServiceClient(conn))
}

func parsePin(pin string) ([]byte, error) {
	b, err := hex.DecodeString(strings.TrimPrefix(strings.ToLower(pin), "sha256:"))
	if err != nil || len(b) != sha256.Size || !strings.HasPrefix(strings.ToLower(pin), "sha256:") {
		return nil, fmt.Errorf("-ca-pin 은 sha256:<64자리 hex> 여야 한다: %q", pin)
	}
	return b, nil
}

// write lays the result out like a pki.sh bundle: tls/{node,ca}.pem · tls/node.key (0600) · keys/<id>.pem · upstream.
func (j *joined) write(dir, server string) error {
	keyDER, err := x509.MarshalPKCS8PrivateKey(j.key)
	if err != nil {
		return err
	}
	for _, d := range []string{filepath.Join(dir, "tls"), filepath.Join(dir, "keys")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
	}
	files := []struct {
		name string
		data []byte
		mode os.FileMode
	}{
		{"tls/node.key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600},
		{"tls/node.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: j.cert}), 0o644},
		{"tls/ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: j.ca}), 0o644},
		{"keys/" + j.keyID + ".pem", []byte(j.keyPEM), 0o644},
		{"upstream", []byte(server + "\n"), 0o644},
	}
	for _, f := range files {
		if err := os.WriteFile(filepath.Join(dir, f.name), f.data, f.mode); err != nil {
			return err
		}
	}
	return nil
}
