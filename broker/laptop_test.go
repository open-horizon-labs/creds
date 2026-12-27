package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

func laptopTestScope() grantScope {
	return grantScope{
		Agent:  agentIdentity{UID: 123, PID: 456, Start: 789, Name: "omp", Session: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"},
		Worker: "worker", Boot: "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
		Refs: []string{"backup://Team/id:example"}, Labels: []string{`"Team/Example" (id:example)`},
		Fields: [][]string{{"password", "2 API / Token"}}, Reason: "Check staging", Minutes: 5,
	}
}

func TestLaptopQuotedCatalog(t *testing.T) {
	s := laptopTestScope()
	s.Labels[0] = `"Team/Quoted \"title\"" (id:example)`
	s.Fields[0] = []string{`2 SSH / admin "work"`, "password"}
	if !validLaptopScope(s, true) {
		t.Fatal("rejected a quoted catalog title or section field")
	}
	s.Labels[0] = `"Team/Hidden\nrequest" (id:example)`
	if validLaptopScope(s, true) {
		t.Fatal("accepted escaped control characters in the prompt")
	}
}

func laptopTestPEM(t *testing.T, cert x509.Certificate) ([]byte, []byte) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, &cert, &cert, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	key, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})
}

func laptopTestCert(usage x509.ExtKeyUsage) x509.Certificate {
	return x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		DNSNames: []string{"creds-laptop"}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage},
	}
}

func laptopTestPair(t *testing.T, usage x509.ExtKeyUsage) tls.Certificate {
	t.Helper()
	cert, key := laptopTestPEM(t, laptopTestCert(usage))
	leaf, err := laptopCertificate(cert, usage)
	if err != nil {
		t.Fatal(err)
	}
	pair, err := laptopIdentity(leaf, key)
	if err != nil {
		t.Fatal(err)
	}
	return pair
}

func TestLaptopEnrollment(t *testing.T) {
	for _, change := range []func(*x509.Certificate){
		func(c *x509.Certificate) { c.DNSNames = []string{"different"} },
		func(c *x509.Certificate) { c.NotAfter = time.Now().Add(-time.Minute) },
		func(c *x509.Certificate) { c.ExtKeyUsage = nil },
		func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth} },
		func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageCertSign },
	} {
		cert := laptopTestCert(x509.ExtKeyUsageServerAuth)
		change(&cert)
		data, _ := laptopTestPEM(t, cert)
		if _, err := laptopCertificate(data, x509.ExtKeyUsageServerAuth); err == nil {
			t.Fatal("accepted invalid server certificate")
		}
	}
	server := laptopTestPair(t, x509.ExtKeyUsageServerAuth)
	_, wrongKey := laptopTestPEM(t, laptopTestCert(x509.ExtKeyUsageServerAuth))
	if _, err := laptopIdentity(server.Leaf, wrongKey); err == nil {
		t.Fatal("accepted mismatched private key")
	}
	for _, endpoint := range []string{"host:443", "127.0.0.1:0", "[fe80::1%eth0]:443", "local\nother", "/tmp/socket", ""} {
		if _, _, err := laptopEndpoint([]byte(endpoint)); err == nil {
			t.Errorf("accepted %q", endpoint)
		}
	}
}

func TestLaptopUnixPeer(t *testing.T) {
	ln, err := net.Listen("unix", t.TempDir()+"/peer")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c, err := net.Dial("unix", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	peer, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	if laptopRootPeer(peer.(*net.UnixConn)) != (os.Geteuid() == 0) {
		t.Fatal("wrong Unix peer admission")
	}
}

func TestLaptopMutualTLS(t *testing.T) {
	server := laptopTestPair(t, x509.ExtKeyUsageServerAuth)
	client := laptopTestPair(t, x509.ExtKeyUsageClientAuth)
	for _, tc := range []struct {
		name string
		want error
	}{
		{"enrolled", nil}, {"other client", errLaptopOffline}, {"other server", errLaptopOffline},
		{"trusted but unpinned client", errLaptopOffline}, {"trusted but unpinned server", errLaptopOffline},
		{"missing client", errLaptopOffline}, {"TLS 1.2", errLaptopOffline},
	} {
		t.Run(tc.name, func(t *testing.T) {
			scfg := laptopTLS(server, client.Leaf, true)
			ccfg := laptopTLS(client, server.Leaf, false)
			switch tc.name {
			case "other client":
				ccfg.Certificates = []tls.Certificate{laptopTestPair(t, x509.ExtKeyUsageClientAuth)}
			case "other server":
				scfg.Certificates = []tls.Certificate{laptopTestPair(t, x509.ExtKeyUsageServerAuth)}
			case "trusted but unpinned client":
				other := laptopTestPair(t, x509.ExtKeyUsageClientAuth)
				scfg.ClientCAs.AddCert(other.Leaf)
				ccfg.Certificates = []tls.Certificate{other}
			case "trusted but unpinned server":
				other := laptopTestPair(t, x509.ExtKeyUsageServerAuth)
				ccfg.RootCAs.AddCert(other.Leaf)
				scfg.Certificates = []tls.Certificate{other}
			case "missing client":
				ccfg.Certificates = nil
			case "TLS 1.2":
				ccfg.MinVersion, ccfg.MaxVersion = tls.VersionTLS12, tls.VersionTLS12
			}
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			deadline, _ := ctx.Deadline()
			raw, err := new(net.Dialer).DialContext(ctx, "tcp", ln.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer raw.Close()
			peer, err := ln.Accept()
			if err != nil {
				t.Fatal(err)
			}
			raw.SetDeadline(deadline)
			peer.SetDeadline(deadline)
			scope := laptopTestScope()
			done := make(chan bool, 1)
			go func() {
				s := tls.Server(peer, scfg)
				prompted := false
				err := answerLaptop(s, true, server.PrivateKey.(ed25519.PrivateKey), func(context.Context) bool { return true }, func(_ context.Context, got grantScope) error {
					prompted = true
					if !reflect.DeepEqual(got, scope) {
						t.Error("scope changed in transit")
					}
					return nil
				})
				if err == nil {
					s.CloseWrite()
				}
				peer.Close()
				done <- prompted
			}()
			got := exchangeLaptop(ctx, tls.Client(raw, ccfg), server.Leaf, &scope)
			raw.Close()
			if prompted := <-done; got != tc.want || prompted != (tc.want == nil) {
				t.Fatalf("result %v, prompted %t", got, prompted)
			}
		})
	}
}

func TestLaptopSignedOutcomes(t *testing.T) {
	server := laptopTestPair(t, x509.ExtKeyUsageServerAuth)
	local := laptopTestScope()
	local.Worker, local.Boot = "", ""
	for _, tc := range []struct {
		name     string
		scope    *grantScope
		unlocked bool
		auth     error
		want     error
	}{
		{"ready", nil, true, nil, nil}, {"locked probe", nil, false, nil, errLaptopOffline},
		{"locked grant", &local, false, nil, errLaptopOffline}, {"approved", &local, true, nil, nil},
		{"denied", &local, true, errLaptopDenied, errLaptopDenied}, {"timeout", &local, true, errLaptopTimeout, errLaptopTimeout},
		{"unexpected failure", &local, true, errors.New("private error"), errLaptopOffline},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, s := net.Pipe()
			defer c.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			deadline, _ := ctx.Deadline()
			c.SetDeadline(deadline)
			s.SetDeadline(deadline)
			done := make(chan int, 1)
			go func() {
				prompts := 0
				err := answerLaptop(s, false, server.PrivateKey.(ed25519.PrivateKey), func(context.Context) bool { return tc.unlocked }, func(context.Context, grantScope) error {
					prompts++
					return tc.auth
				})
				if err != nil {
					t.Errorf("no signed answer: %v", err)
				}
				s.Close()
				done <- prompts
			}()
			got := exchangeLaptop(ctx, c, server.Leaf, tc.scope)
			if prompts := <-done; got != tc.want || prompts > 1 || (prompts == 1) != (tc.scope != nil && tc.unlocked) {
				t.Fatalf("result %v, prompts %d", got, prompts)
			}
		})
	}
}

func TestLaptopDecisionBoundToRequest(t *testing.T) {
	server := laptopTestPair(t, x509.ExtKeyUsageServerAuth)
	for _, name := range []string{"replay", "deadline", "worker", "boot", "session", "start", "item", "label", "field", "duration", "reason", "forgery", "denial", "probe", "extra bytes", "cancelled"} {
		t.Run(name, func(t *testing.T) {
			c, s := net.Pipe()
			defer c.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			deadline, _ := ctx.Deadline()
			c.SetDeadline(deadline)
			s.SetDeadline(deadline)
			done := make(chan struct{})
			go func() {
				defer close(done)
				defer s.Close()
				s.Write(make([]byte, 32))
				var n uint32
				if binary.Read(s, binary.BigEndian, &n) != nil || n > laptopLimit {
					t.Error("missing request")
					return
				}
				b := make([]byte, n)
				var q laptopChallenge
				if _, err := io.ReadFull(s, b); err != nil || json.Unmarshal(b, &q) != nil {
					t.Error("invalid request")
					return
				}
				decision := byte('A')
				switch name {
				case "replay":
					q.Nonce[0] ^= 1
				case "deadline":
					q.Until++
				case "worker":
					q.Scope.Worker += "2"
				case "boot":
					q.Scope.Boot = q.Scope.Agent.Session
				case "session":
					q.Scope.Agent.Session = q.Scope.Boot
				case "start":
					q.Scope.Agent.Start++
				case "item":
					q.Scope.Refs[0] += "2"
				case "label":
					q.Scope.Labels[0] += "2"
				case "field":
					q.Scope.Fields[0][0] = "username"
				case "duration":
					q.Scope.Minutes++
				case "reason":
					q.Scope.Reason += "2"
				case "denial":
					decision = 'D'
				case "probe":
					decision = 'R'
				case "cancelled":
					cancel()
				}
				b, _ = json.Marshal(q)
				sig := ed25519.Sign(server.PrivateKey.(ed25519.PrivateKey), laptopStatement(b, decision))
				if name == "forgery" {
					sig[0] ^= 1
				}
				if name == "denial" {
					decision = 'A'
				}
				if name == "extra bytes" {
					sig = append(sig, 1)
				}
				s.Write(append([]byte{decision}, sig...))
			}()
			scope := laptopTestScope()
			if exchangeLaptop(ctx, c, server.Leaf, &scope) == nil {
				t.Fatal("accepted a decision for a different or invalid request")
			}
			<-done
		})
	}
}

func TestLaptopRejectsInvalidRequestsBeforePrompt(t *testing.T) {
	server := laptopTestPair(t, x509.ExtKeyUsageServerAuth)
	for _, name := range []string{"expired", "far future", "old hello", "probe with scope", "local on TCP", "remote on Unix", "bad worker", "bad boot", "no session", "bad label", "bad field", "missing fields", "bad duration", "duplicate key", "oversized"} {
		t.Run(name, func(t *testing.T) {
			c, s := net.Pipe()
			defer c.Close()
			c.SetDeadline(time.Now().Add(2 * time.Second))
			s.SetDeadline(time.Now().Add(2 * time.Second))
			done := make(chan error, 1)
			go func() {
				defer s.Close()
				done <- answerLaptop(s, name != "remote on Unix", server.PrivateKey.(ed25519.PrivateKey), func(context.Context) bool {
					t.Error("malformed request reached the desktop")
					return false
				}, nil)
			}()
			scope := laptopTestScope()
			q := laptopChallenge{Op: "grant", Hello: make([]byte, 32), Nonce: make([]byte, 32), Until: time.Now().Add(time.Minute).UnixMilli(), Scope: &scope}
			rand.Read(q.Nonce)
			if _, err := io.ReadFull(c, q.Hello); err != nil {
				t.Fatal(err)
			}
			switch name {
			case "expired":
				q.Until = time.Now().Add(-time.Second).UnixMilli()
			case "far future":
				q.Until = time.Now().Add(time.Hour).UnixMilli()
			case "old hello":
				q.Hello[0] ^= 1
			case "probe with scope":
				q.Op = "probe"
			case "local on TCP":
				scope.Worker, scope.Boot = "", ""
			case "bad worker":
				scope.Worker = "unknown\nworker"
			case "bad boot":
				scope.Boot = ""
			case "no session":
				scope.Agent.Session = ""
			case "bad label":
				scope.Labels[0] = `"Other/Example" (id:example)`
			case "bad field":
				scope.Fields[0][0] = "field\nname"
			case "missing fields":
				scope.Fields = nil
			case "bad duration":
				scope.Minutes = 241
			}
			b, _ := json.Marshal(q)
			if name == "duplicate key" {
				b = []byte(strings.Replace(string(b), `"Op":`, `"Op":"probe","Op":`, 1))
			}
			if name == "oversized" {
				binary.Write(c, binary.BigEndian, uint32(laptopLimit+1))
			} else {
				binary.Write(c, binary.BigEndian, uint32(len(b)))
				c.Write(b)
			}
			if err := <-done; err == nil {
				t.Fatal("signed an invalid request")
			}
		})
	}
}

func TestLaptopDisconnectCancelsAuthentication(t *testing.T) {
	server := laptopTestPair(t, x509.ExtKeyUsageServerAuth)
	c, s := net.Pipe()
	defer c.Close()
	defer s.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	c.SetDeadline(deadline)
	s.SetDeadline(deadline)
	done := make(chan error, 1)
	prompted := false
	go func() {
		defer s.Close()
		done <- answerLaptop(s, true, server.PrivateKey.(ed25519.PrivateKey), func(context.Context) bool { return true }, func(ctx context.Context, _ grantScope) error {
			prompted = true
			c.Close()
			<-ctx.Done()
			if !errors.Is(ctx.Err(), context.Canceled) {
				t.Error("authentication survived disconnect")
			}
			return nil
		})
	}()
	scope := laptopTestScope()
	got := exchangeLaptop(ctx, c, server.Leaf, &scope)
	if err := <-done; got == nil || err == nil || !prompted {
		t.Fatalf("disconnect during prompt: client %v, server %v, prompted %t", got, err, prompted)
	}
}
