package panel

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"openaige.dev/ops/internal/state"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func loadedRoster(t *testing.T) *local {
	t.Helper()
	const pin = "4b92edee779369db5bc7788a4887fdda41f3601c0714b34df8fadef0767cf463"
	const source = "3d22e1181c0b0b75d7f98ec669960311e6e9293604dd42e1afee32e1c63379c0"
	test := readSynthetic(t, "--stage-roster", source, pin)
	a := newLocal(t)
	a.login()
	head := a.view().Head
	read := func(release, filename string) ([]byte, error) {
		b, ok := test.Data["web/"+release+"/"+filename]
		if !ok {
			return nil, errors.New("absent asset")
		}
		return b, nil
	}
	for _, pair := range [][2]string{
		{"site.file.write", "host.shell"},
		{"\"pending\"", "\"active\""},
		{"\"default\"", "\"1111111111111111\""},
		{"\"Mode\":\"operate\"", "\"Mode\":\"inspect\""},
		{"\"Granted\":1700000130", "\"Granted\":1800000130"},
	} {
		raw := bytes.Replace(test.Manifest, []byte(pair[0]), []byte(pair[1]), 1)
		if bytes.Equal(raw, test.Manifest) {
			t.Fatal("mutation missed", pair[0])
		}
		if _, e := a.db.StageStatic(head, source, fmt.Sprintf("%x", sha256.Sum256(raw)), raw, read); e == nil || a.view().Head != head {
			t.Fatal("malformed registration passed", pair[0])
		}
	}
	if _, e := a.db.StageStatic(head, source, pin, test.Manifest, read); e != nil {
		t.Fatal(e)
	}
	return a
}
func TestLegacyRoster(t *testing.T) {
	a := loadedRoster(t)
	a.stop()
	a.start()
	if code, _, _ := a.send("/api/clients", nil, ""); code != 401 {
		t.Fatal("registration leaked without session")
	}
	a.login()
	c, p, _ := a.send("/api/clients", nil, "")
	var roster state.AgentList
	if c != 200 || json.Unmarshal(p, &roster) != nil || len(roster.Retained) != 6 || len(roster.Clients) != 0 {
		t.Fatal("count mismatch", c)
	}
	if bytes.Contains(p, []byte("\"3333333333333333\"")) || bytes.Contains(p, []byte("\"Slot\":")) || bytes.Contains(p, []byte("\"Key\":")) || bytes.Contains(p, []byte("00010203040506070809")) {
		t.Fatal("raw slot or key exposed")
	}
	for i, name := range []string{"active", "pending", "revoked", "active", "active", "deleted"} {
		row := roster.Retained[i]
		if row.Status != name || row.Default != (i == 0) || row.Registration == nil || row.Registration.Recorded != 1700000190 {
			t.Fatal("mapping", i)
		}
		if name != "active" && row.Fingerprint != "" {
			t.Fatal("imaginary public key")
		}
	}
	custom := roster.Retained[3].Registration
	expired := roster.Retained[4].Registration
	if custom.Name != "网站编辑" || custom.Site != "alpha" || custom.Mode != "custom" || custom.Back || !custom.Stage || !custom.StaticGeneration ||
		!slices.Equal(custom.Actions, []string{"publish", "read", "rollback", "site.file.organize", "site.file.write"}) {
		t.Fatal("custom grant lost")
	}
	if expired.Recorded <= expired.Expires || !expired.Back || expired.Stage || expired.Mode != "operate" {
		t.Fatal("legacy expiration lost")
	}
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	for i, pub := range [][]byte{key, bytes.Repeat([]byte{0x44}, 32), bytes.Repeat([]byte{0x55}, 32)} {
		id := fmt.Sprintf("%x", sha256.Sum256(pub))
		if _, e := a.db.EditAgent(roster.Head, state.AgentEdit{Action: "add", Client: state.Agent{Label: "duplicate", PublicKey: pub, Fingerprint: id, Active: true}}); e == nil {
			t.Fatal("rebound", i)
		}
		if _, e := a.db.AgentRead(id, "", "alpha", "index.html"); !errors.Is(e, state.ErrDenied) {
			t.Fatal("privilege inherited", i)
		}
	}
	if a.view().Head != roster.Head {
		t.Fatal("failed change wrote state")
	}
	t.Log("six synthetic legacy declarations incl default/independent, pending, withdrawn, deleted, expired and custom; original timestamps and conditional scope retained; no implicit activation or duplicate keys after restart")
}
func TestLegacyInChromium(t *testing.T) {
	if os.Getenv("OPS_BROWSER_TEST") != "1" {
		t.Skip("requires local browser")
	}
	a := loadedRoster(t)
	before := a.view().Head
	command := exec.Command("python", "-X", "utf8", "-B", filepath.Join("..", "..", "tests", "retention.py"))
	params, _ := json.Marshal([]string{a.service.URL, a.password})
	command.Stdin = bytes.NewReader(params)
	out, e := command.CombinedOutput()
	if e != nil {
		t.Fatal(e, string(out))
	}
	if a.view().Head != before {
		t.Fatal("opening the declaration changed state")
	}
	t.Log(strings.TrimSpace(string(out)))
}
