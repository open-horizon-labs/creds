package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"
)

const (
	laptopSocket = "/run/creds-laptop.sock"
	laptopName   = "creds-laptop"
	laptopSetup  = 5 * time.Second
	laptopProbe  = 2 * time.Second
	laptopWait   = 120 * time.Second
	laptopLimit  = 1 << 20
)

// Enrollment is local root policy, not caller input. Pin the directory while
// reading its files and never follow a link or block on a substituted FIFO.
func laptopDirectory(path string) (*os.File, error) {
	d, err := os.OpenFile(path, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, errLaptopOffline
	}
	if !trustedPolicyPath(d, os.ModeDir) {
		d.Close()
		return nil, errLaptopOffline
	}
	return d, nil
}

func laptopFile(dir *os.File, name string) []byte {
	fd, err := syscall.Openat(int(dir.Fd()), name, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	if !trustedPolicyPath(f, 0) {
		return nil
	}
	if strings.HasSuffix(name, ".key") {
		if st, err := f.Stat(); err != nil || st.Mode().Perm()&0077 != 0 {
			return nil
		}
	}
	const limit = 16 << 10
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || len(b) > limit {
		return nil
	}
	return b
}

func laptopCertificate(data []byte, usage x509.ExtKeyUsage) (*x509.Certificate, error) {
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errLaptopOffline
	}
	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil || c.PublicKeyAlgorithm != x509.Ed25519 || c.KeyUsage&x509.KeyUsageDigitalSignature == 0 ||
		!slices.Contains(c.ExtKeyUsage, usage) || !bytes.Equal(c.RawSubject, c.RawIssuer) ||
		c.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature) != nil {
		return nil, errLaptopOffline
	}
	// Unix peers use the same identity and certificate checks as TCP peers.
	opts := x509.VerifyOptions{Roots: x509.NewCertPool(), KeyUsages: []x509.ExtKeyUsage{usage}}
	opts.Roots.AddCert(c)
	if usage == x509.ExtKeyUsageServerAuth {
		opts.DNSName = laptopName
	}
	if _, err := c.Verify(opts); err != nil {
		return nil, errLaptopOffline
	}
	return c, nil
}

func laptopIdentity(cert *x509.Certificate, data []byte) (tls.Certificate, error) {
	defer clear(data)
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "PRIVATE KEY" || len(bytes.TrimSpace(rest)) != 0 {
		return tls.Certificate{}, errLaptopOffline
	}
	defer clear(block.Bytes)
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	key, ok := parsed.(ed25519.PrivateKey)
	if err != nil || !ok || !key.Public().(ed25519.PublicKey).Equal(cert.PublicKey) {
		return tls.Certificate{}, errLaptopOffline
	}
	return tls.Certificate{Certificate: [][]byte{cert.Raw}, PrivateKey: key, Leaf: cert}, nil
}

func laptopTLS(own tls.Certificate, pin *x509.Certificate, server bool) *tls.Config {
	roots := x509.NewCertPool()
	roots.AddCert(pin)
	cfg := &tls.Config{
		MinVersion:             tls.VersionTLS13,
		Certificates:           []tls.Certificate{own},
		SessionTicketsDisabled: true,
		// Additional to normal verification: even another certificate
		// signed by the enrolled identity is not the enrolled peer.
		VerifyConnection: func(s tls.ConnectionState) error {
			if len(s.PeerCertificates) != 1 || !bytes.Equal(s.PeerCertificates[0].Raw, pin.Raw) {
				return errLaptopOffline
			}
			return nil
		},
	}
	if server {
		cfg.ClientCAs, cfg.ClientAuth = roots, tls.RequireAndVerifyClientCert
	} else {
		cfg.RootCAs, cfg.ServerName = roots, laptopName
	}
	return cfg
}

func laptopRootPeer(c *net.UnixConn) bool {
	raw, err := c.SyscallConn()
	if err != nil {
		return false
	}
	var root bool
	err = raw.Control(func(fd uintptr) {
		peer, err := syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
		root = err == nil && peer.Uid == 0
	})
	return err == nil && root
}

func laptopEndpoint(data []byte) (string, string, error) {
	s := strings.TrimSuffix(string(data), "\n")
	if s == "local" {
		return "unix", laptopSocket, nil
	}
	a, err := netip.ParseAddrPort(s)
	if err != nil || a.Addr().Zone() != "" || a.Port() == 0 {
		return "", "", errLaptopOffline
	}
	return "tcp", a.String(), nil
}

func laptopReady(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, laptopProbe)
	defer cancel()
	return askLaptop(ctx, nil) == nil
}

func approveLaptop(ctx context.Context, scope grantScope) error {
	ctx, cancel := context.WithTimeout(ctx, laptopWait)
	defer cancel()
	err := askLaptop(ctx, &scope)
	until, _ := ctx.Deadline()
	if !time.Now().Before(until) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return errLaptopTimeout
	}
	if ctx.Err() != nil {
		return errLaptopOffline
	}
	return err
}

func askLaptop(ctx context.Context, scope *grantScope) error {
	dir, err := laptopDirectory("/etc/fleet-approvals/laptop")
	if err != nil {
		return errLaptopOffline
	}
	defer dir.Close()
	network, addr, err := laptopEndpoint(laptopFile(dir, "endpoint"))
	if err != nil || (scope != nil && !validLaptopScope(*scope, network == "tcp")) {
		return errLaptopOffline
	}
	pin, err := laptopCertificate(laptopFile(dir, "server.crt"), x509.ExtKeyUsageServerAuth)
	if err != nil {
		return errLaptopOffline
	}
	setup, cancel := context.WithTimeout(ctx, laptopSetup)
	defer cancel()
	raw, err := new(net.Dialer).DialContext(setup, network, addr)
	if err != nil {
		return errLaptopOffline
	}
	defer raw.Close()
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	defer stop()
	deadline, _ := setup.Deadline()
	if raw.SetDeadline(deadline) != nil {
		return errLaptopOffline
	}
	conn := raw
	if local, ok := raw.(*net.UnixConn); ok {
		if !laptopRootPeer(local) {
			return errLaptopOffline
		}
	} else {
		client, err := laptopCertificate(laptopFile(dir, "client.crt"), x509.ExtKeyUsageClientAuth)
		if err != nil {
			return errLaptopOffline
		}
		own, err := laptopIdentity(client, laptopFile(dir, "client.key"))
		if err != nil {
			return errLaptopOffline
		}
		conn = tls.Client(raw, laptopTLS(own, pin, false))
	}
	return exchangeLaptop(ctx, conn, pin, scope)
}

// Each side supplies 32 random bytes. A recorded request cannot trigger a new
// prompt on a different connection; a recorded decision cannot answer a new
// request. One length-prefixed canonical JSON frame, one fixed signed reply.
type laptopChallenge struct {
	Op           string
	Hello, Nonce []byte
	Until        int64       // Unix milliseconds, checked against wall time across suspend
	Scope        *grantScope `json:",omitempty"`
}

func laptopStatement(frame []byte, decision byte) []byte {
	return append(append([]byte("creds-laptop-v1\x00"), decision), frame...)
}

func exchangeLaptop(ctx context.Context, c net.Conn, pin *x509.Certificate, scope *grantScope) error {
	deadline, _ := ctx.Deadline()
	q := laptopChallenge{Op: "probe", Hello: make([]byte, 32), Nonce: make([]byte, 32), Until: deadline.UnixMilli(), Scope: scope}
	if scope != nil {
		q.Op = "grant"
	}
	if _, err := io.ReadFull(c, q.Hello); err != nil {
		return errLaptopOffline
	}
	rand.Read(q.Nonce)
	frame, err := json.Marshal(q)
	if err != nil || len(frame) > laptopLimit || ctx.Err() != nil {
		return errLaptopOffline
	}
	if binary.Write(c, binary.BigEndian, uint32(len(frame))) != nil {
		return errLaptopOffline
	}
	if _, err := c.Write(frame); err != nil || c.SetDeadline(deadline) != nil {
		return errLaptopOffline
	}
	var reply [1 + ed25519.SignatureSize]byte
	if _, err := io.ReadFull(c, reply[:]); err != nil {
		return errLaptopOffline
	}
	var extra [1]byte
	if _, err := io.ReadFull(c, extra[:]); err != io.EOF ||
		!ed25519.Verify(pin.PublicKey.(ed25519.PublicKey), laptopStatement(frame, reply[0]), reply[1:]) {
		return errLaptopOffline
	}
	now := time.Now()
	if now.UnixMilli() >= q.Until || now.After(pin.NotAfter) || ctx.Err() != nil {
		return errLaptopTimeout
	}
	switch reply[0] {
	case 'R':
		if scope == nil {
			return nil
		}
	case 'A':
		if scope != nil {
			return nil
		}
	case 'D':
		return errLaptopDenied
	case 'T':
		return errLaptopTimeout
	}
	return errLaptopOffline
}

// TCP requests must identify the enrolled broker's worker and boot. A local
// broker cannot claim a remote origin (or vice versa) in the review dialog.
func validLaptopScope(s grantScope, remote bool) bool {
	const zeroUUID = "00000000-0000-0000-0000-000000000000"
	if remote {
		if !workerName.MatchString(s.Worker) || !sessionUUID.MatchString(s.Boot) || s.Boot == zeroUUID {
			return false
		}
	} else if s.Worker != "" || s.Boot != "" {
		return false
	}
	a := s.Agent
	if a.UID <= 0 || a.PID <= 1 || a.Start == 0 || !sessionUUID.MatchString(a.Session) || a.Session == zeroUUID ||
		(a.Name != "omp" && a.Name != "pi" && a.Name != "codex") || !utf8.ValidString(s.Reason) || !validText(s.Reason, 512) ||
		s.Minutes < 1 || s.Minutes > 240 || len(s.Refs) == 0 || len(s.Refs) > 32 || len(s.Refs) != len(s.Labels) || len(s.Refs) != len(s.Fields) {
		return false
	}
	for i, ref := range s.Refs {
		vault := backupVault(ref)
		id, ok := strings.CutPrefix(ref, "backup://"+vault+"/id:")
		if vault == "" || !ok || !sourceID.MatchString(id) || slices.Contains(s.Refs[:i], ref) || len(s.Fields[i]) == 0 {
			return false
		}
		// resolveScope quotes the catalog path and appends its exact ID.
		quoted, suffix := strings.CutSuffix(s.Labels[i], " (id:"+id+")")
		path, err := strconv.Unquote(quoted)
		title, prefix := strings.CutPrefix(path, vault+"/")
		if err != nil || !suffix || !prefix || !validText(title, 512) || strconv.Quote(path) != quoted {
			return false
		}
		for _, field := range s.Fields[i] {
			// Catalog metadata can contain section separators and quotes.
			// The reader independently checks the field used for a read.
			if !validText(field, laptopLimit) {
				return false
			}
		}
	}
	return true
}

func serveLaptop() error {
	if os.Getuid() != 0 || os.Geteuid() != 0 {
		return errLaptopOffline
	}
	raw, err := net.FileConn(os.Stdin)
	if err != nil {
		return errLaptopOffline
	}
	defer raw.Close()
	if raw.SetDeadline(time.Now().Add(laptopSetup)) != nil {
		return errLaptopOffline
	}
	dir, err := laptopDirectory("/etc/creds-laptop")
	if err != nil {
		return errLaptopOffline
	}
	defer dir.Close()
	server, err := laptopCertificate(laptopFile(dir, "server.crt"), x509.ExtKeyUsageServerAuth)
	if err != nil {
		return errLaptopOffline
	}
	own, err := laptopIdentity(server, laptopFile(dir, "server.key"))
	if err != nil {
		return errLaptopOffline
	}
	conn := raw
	_, remote := raw.(*net.TCPConn)
	switch peer := raw.(type) {
	case *net.UnixConn:
		if peer.LocalAddr().String() != laptopSocket || !laptopRootPeer(peer) {
			return errLaptopOffline
		}
	case *net.TCPConn:
		pin, err := laptopCertificate(laptopFile(dir, "client.crt"), x509.ExtKeyUsageClientAuth)
		if err != nil {
			return errLaptopOffline
		}
		conn = tls.Server(raw, laptopTLS(own, pin, true))
	default:
		return errLaptopOffline
	}
	if err := answerLaptop(conn, remote, own.PrivateKey.(ed25519.PrivateKey), laptopUnlocked, authenticateLaptop); err != nil {
		return errLaptopOffline
	}
	// FileConn duplicates stdin. Explicitly finish the response even while
	// systemd's original descriptor remains open.
	if conn.(interface{ CloseWrite() error }).CloseWrite() != nil {
		return errLaptopOffline
	}
	return nil
}

func answerLaptop(c net.Conn, remote bool, key ed25519.PrivateKey, unlocked func(context.Context) bool, authenticate func(context.Context, grantScope) error) error {
	var hello [32]byte
	rand.Read(hello[:])
	if _, err := c.Write(hello[:]); err != nil {
		return errLaptopOffline
	}
	var n uint32
	if binary.Read(c, binary.BigEndian, &n) != nil || n == 0 || n > laptopLimit {
		return errLaptopOffline
	}
	frame := make([]byte, n)
	if _, err := io.ReadFull(c, frame); err != nil {
		return errLaptopOffline
	}
	var q laptopChallenge
	if json.Unmarshal(frame, &q) != nil || !bytes.Equal(q.Hello, hello[:]) || len(q.Nonce) != 32 {
		return errLaptopOffline
	}
	// Reject duplicate keys, unknown fields, invalid UTF-8 and alternate
	// spellings. The exact bytes signed must describe exactly what we show.
	canonical, err := json.Marshal(q)
	if err != nil || !bytes.Equal(frame, canonical) {
		return errLaptopOffline
	}
	limit := laptopWait
	switch q.Op {
	case "probe":
		if q.Scope != nil {
			return errLaptopOffline
		}
		limit = laptopProbe
	case "grant":
		if q.Scope == nil || !validLaptopScope(*q.Scope, remote) {
			return errLaptopOffline
		}
	default:
		return errLaptopOffline
	}
	now, deadline := time.Now(), time.UnixMilli(q.Until)
	if !deadline.After(now) || deadline.After(now.Add(limit+laptopSetup)) {
		return errLaptopTimeout
	}
	if deadline.After(now.Add(limit)) {
		deadline = now.Add(limit)
	}
	if c.SetDeadline(deadline) != nil {
		return errLaptopOffline
	}
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	// No half-close is expected: a disconnect or any further input cancels
	// the outstanding prompt. The caller closes c to release this reader.
	go func() {
		var extra [1]byte
		c.Read(extra[:])
		cancel()
	}()
	decision := byte('O')
	if unlocked(ctx) && ctx.Err() == nil {
		if q.Op == "probe" {
			decision = 'R'
		} else {
			switch err := authenticate(ctx, *q.Scope); {
			case err == nil:
				decision = 'A'
			case errors.Is(err, errLaptopDenied):
				decision = 'D'
			case errors.Is(err, errLaptopTimeout):
				decision = 'T'
			}
		}
	}
	if ctx.Err() != nil || time.Now().UnixMilli() >= q.Until {
		return errLaptopTimeout
	}
	sig := ed25519.Sign(key, laptopStatement(frame, decision))
	if _, err := c.Write(append([]byte{decision}, sig...)); err != nil {
		return errLaptopOffline
	}
	return nil
}
