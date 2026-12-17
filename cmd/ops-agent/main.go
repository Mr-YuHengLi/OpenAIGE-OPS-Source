// ops-agent is a minimal MCP stdio client for a single loopback OPS instance.
// Only the public key leaves the client. Registration and permissions remain owner operations.
package main

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"time"
)

func main() {
	init := flag.Bool("init", false, "create a fresh private client identity and print its public key")
	key := flag.String("key", "", "absolute path to the client's key file")
	port := flag.Int("port", 0, "loopback control port")
	host := flag.String("host", "", "exact ops-….admin.localhost hostname printed by OPS, without the port")
	flag.Parse()
	if !filepath.IsAbs(*key) || flag.NArg() != 0 {
		log.Fatal("specify an absolute key path")
	}
	if *init {
		pub, secret, err := ed25519.GenerateKey(nil)
		if err != nil {
			log.Fatal(err)
		}
		file, err := os.OpenFile(*key, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			log.Fatal(err)
		}
		if _, err = file.Write(secret.Seed()); err != nil {
			log.Fatal(err)
		}
		if err = file.Sync(); err != nil {
			log.Fatal(err)
		}
		if err = file.Close(); err != nil {
			log.Fatal(err)
		}
		fmt.Printf("PublicKey=%s\nFingerprint=%x\n", base64.StdEncoding.EncodeToString(pub), sha256.Sum256(pub))
		return
	}
	authority, err := localAuthority(*host, *port)
	if err != nil {
		log.Fatal(err)
	}
	fi, e := os.Lstat(*key)
	if e != nil || !fi.Mode().IsRegular() || fi.Size() != ed25519.SeedSize || runtime.GOOS != "windows" && fi.Mode().Perm()&0077 != 0 {
		log.Fatal("invalid client key")
	}
	seed, e := os.ReadFile(*key)
	if e != nil {
		log.Fatal("client key unavailable")
	}
	secret := ed25519.NewKeyFromSeed(seed)
	client := &local{
		authority:   authority,
		peer:        net.JoinHostPort("127.0.0.1", strconv.Itoa(*port)),
		fingerprint: fmt.Sprintf("%x", sha256.Sum256(secret.Public().(ed25519.PublicKey))),
		secret:      secret,
		http: &http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 45 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
	}
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 16384), 90<<20)
	for scanner.Scan() {
		raw := scanner.Bytes()
		var q struct {
			ID     json.RawMessage
			Method string
		}
		if json.Unmarshal(raw, &q) != nil {
			log.Fatal("invalid MCP request")
		}
		data, e := client.send(raw)
		if len(q.ID) == 0 {
			continue
		}
		if e != nil {
			data, _ = json.Marshal(map[string]any{"jsonrpc": "2.0", "id": q.ID, "error": map[string]any{"code": -32003, "message": "签名请求未获确认，勿自动重试写入。请核对 OPS 的授权或操作日志。"}})
		}
		fmt.Println(string(bytes.TrimSpace(data)))
	}
	if scanner.Err() != nil {
		log.Fatal("invalid stream")
	}
}

type local struct {
	peer, authority, fingerprint string
	secret                       ed25519.PrivateKey
	http                         *http.Client
}

func (l *local) post(route string, body []byte, nonce string) ([]byte, error) {
	r, e := http.NewRequest("POST", "http://"+l.peer+route, bytes.NewReader(body))
	if e != nil {
		return nil, e
	}
	r.Host = l.authority
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-OPS-Key", l.fingerprint)
	if nonce != "" {
		msg := fmt.Sprintf("OPS/1\n%s\nPOST\n/mcp\n%s\n%s\n%x", l.authority, l.fingerprint, nonce, sha256.Sum256(body))
		sig := ed25519.Sign(l.secret, []byte(msg))
		r.Header.Set("X-OPS-Nonce", nonce)
		r.Header.Set("X-OPS-Signature", base64.StdEncoding.EncodeToString(sig))
	}
	res, e := l.http.Do(r)
	if e != nil {
		return nil, e
	}
	defer res.Body.Close()
	if res.StatusCode == 202 {
		return nil, nil
	}
	if res.StatusCode != 200 {
		return nil, errors.New("not acknowledged")
	}
	b, e := io.ReadAll(io.LimitReader(res.Body, 24<<20))
	if e != nil || !json.Valid(b) {
		return nil, errors.New("invalid receipt")
	}
	out := new(bytes.Buffer)
	if json.Compact(out, b) != nil {
		return nil, errors.New("invalid response")
	}
	return out.Bytes(), nil
}
func (l *local) send(body []byte) ([]byte, error) {
	b, e := l.post("/mcp/challenge", []byte("{}"), "")
	if e != nil {
		return nil, e
	}
	var c struct{ Nonce string }
	if json.Unmarshal(b, &c) != nil || len(c.Nonce) != 43 {
		return nil, errors.New("invalid nonce")
	}
	return l.post("/mcp", body, c.Nonce)
}

var localHost = regexp.MustCompile(`^ops-[0-9a-f]{32}[.]admin[.]localhost$`)

func localAuthority(host string, port int) (string, error) {
	if port < 1 || port > 65535 || !localHost.MatchString(host) {
		return "", errors.New("specify the exact loopback preview hostname with -host and its port with -port")
	}
	return net.JoinHostPort(host, strconv.Itoa(port)), nil
}
