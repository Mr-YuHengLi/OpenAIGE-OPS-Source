package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strings"
)

const fileWriteGrant = "site.file.write"
const fileInspectOp = "site.file.inspect"
const fileOrganizeGrant = "site.file.organize"
const maxFileWriteIntent = 40 * 1024

var fileWriteHex = regexp.MustCompile("^[a-f0-9]{64}$")

// This optional frame is used only for a newly versioned write request; legacy
// requests continue signing machineRequest.message() without modification.
type fileWriteIntent struct {
	Site    string
	Release string
	Body    json.RawMessage
}

func fileWriteFrame(q machineRequest, grant opsPolicy, intent fileWriteIntent, now int64) ([]byte, error) {
	if (q.Op != fileWriteGrant && q.Op != fileInspectOp && q.Op != fileOrganizeGrant) || q.Digest != grant.Epoch || !fileWriteHex.MatchString(grant.Epoch) ||
		grant.Expires <= now || intent.Site != grant.Name || intent.Release != grant.Release ||
		!handle.MatchString(intent.Site) || !revision.MatchString(intent.Release) ||
		len(intent.Body) == 0 || len(intent.Body) > maxFileWriteIntent || !json.Valid(intent.Body) {
		return nil, errors.New("invalid file write intent")
	}
	eligible := false
	wanted := fileWriteGrant
	if q.Op == fileOrganizeGrant {
		wanted = fileOrganizeGrant
	}
	for _, g := range grant.Actions {
		if g == wanted {
			eligible = true
		}
	}
	if grant.Mode != "custom" || !eligible {
		return nil, errors.New("file write not granted")
	}
	sum := sha256.Sum256(intent.Body)
	return []byte("OA-MCP-FILE-WRITE/1\n" + string(q.message()) + "\n" + intent.Site + "\n" + intent.Release + "\n" + hex.EncodeToString(sum[:])), nil
}

func verifyFileWriteFrame(q machineRequest, grant opsPolicy, intent fileWriteIntent, pub ed25519.PublicKey, now int64) bool {
	frame, err := fileWriteFrame(q, grant, intent, now)
	sig, e := hex.DecodeString(q.Signature)
	return err == nil && e == nil && len(pub) == ed25519.PublicKeySize &&
		strings.ToLower(q.Signature) == q.Signature && ed25519.Verify(pub, frame, sig)
}

// decodeFileWrite is for an explicitly selected write endpoint, not a larger
// legacy API parser. The request cannot name a site; the slot's grant supplies it.
func decodeFileWrite(w http.ResponseWriter, r *http.Request, audience string, grant opsPolicy) (q machineRequest, i fileWriteIntent, err error) {
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxFileWriteIntent+512))
	tok, e := d.Token()
	if e != nil || tok != json.Delim('{') {
		return q, i, errors.New("invalid file write")
	}
	seen := map[string]bool{}
	q.audience = audience
	i.Site, i.Release = grant.Name, grant.Release
	for d.More() {
		key, e := d.Token()
		k, ok := key.(string)
		if e != nil || !ok || seen[k] {
			return q, i, errors.New("duplicate or invalid field")
		}
		seen[k] = true
		switch k {
		case "id":
			e = d.Decode(&q.ID)
		case "op":
			e = d.Decode(&q.Op)
		case "at":
			e = d.Decode(&q.At)
		case "nonce":
			e = d.Decode(&q.Nonce)
		case "digest":
			e = d.Decode(&q.Digest)
		case "signature":
			e = d.Decode(&q.Signature)
		case "body":
			e = d.Decode(&i.Body)
		default:
			return q, i, errors.New("unknown file-write field")
		}
		if e != nil {
			return q, i, e
		}
	}
	end, e := d.Token()
	if e != nil || end != json.Delim('}') || d.Decode(new(any)) != io.EOF || len(seen) != 7 ||
		(q.Op != fileWriteGrant && q.Op != fileInspectOp && q.Op != fileOrganizeGrant) || !fileWriteHex.MatchString(q.Digest) || len(q.Nonce) != 32 ||
		len(q.Signature) != 128 || len(i.Body) > maxFileWriteIntent || len(i.Body) == 0 || i.Body[0] != '{' {
		return q, i, errors.New("invalid file-write envelope")
	}
	if _, e := hex.DecodeString(q.Nonce + q.Signature); e != nil {
		return q, i, e
	}
	return q, i, nil
}
