package panel

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"openaige.dev/ops/internal/owner"
	"openaige.dev/ops/internal/platform"
	"openaige.dev/ops/internal/release"
	"openaige.dev/ops/internal/state"
	"sync"
	"time"
)

type challenge struct {
	ID, Generation string
	Until          time.Time
}
type MCP struct {
	mu       sync.Mutex
	pending  map[string]challenge
	receipts map[string]Receipt
	store    *state.Store
	sampler  *platform.Sampler
}
type Receipt struct {
	Generation, Method string
	At                 int64
}

// With at most 64 registered identities, four slots each preserves the global
// budget of 256. Count per fingerprint even across a grant generation change.
const maxPendingMCP, maxPendingPerFingerprint = 256, 4

func (m *MCP) reserveChallenge(now time.Time, id, generation string) (string, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	count := 0
	for nonce, entry := range m.pending {
		if !entry.Until.After(now) {
			delete(m.pending, nonce)
		} else if entry.ID == id {
			count++
		}
	}
	if count >= maxPendingPerFingerprint || len(m.pending) >= maxPendingMCP {
		return "", false
	}
	nonce := owner.Random()
	m.pending[nonce] = challenge{id, generation, now.Add(30 * time.Second)}
	return nonce, true
}

func (a *Handler) clients(w http.ResponseWriter, r *http.Request) {
	v, e := a.store.Agents()
	if e != nil {
		result(w, nil, e)
		return
	}
	a.machine.mu.Lock()
	defer a.machine.mu.Unlock()
	seen := map[string]Receipt{}
	for id, c := range v.Clients {
		if rec, ok := a.machine.receipts[id]; ok && rec.Generation == c.Generation {
			seen[id] = rec
		}
	}
	reply(w, 200, struct {
		state.AgentList
		Recent map[string]Receipt
	}{v, seen})
}
func (a *Handler) modifyClient(w http.ResponseWriter, r *http.Request) {
	var x state.AgentEdit
	if !decode(w, r, &x, 65536) {
		return
	}
	head, e := a.store.EditAgent(r.Header.Get("If-Match"), x)
	result(w, map[string]string{"Head": head}, e)
}

// Agent requests bypass the browser session, never browser Origin checks for owner operations.
// Every operation requires a fresh 30-second challenge bound to an approved key and current grant generation.
func (m *MCP) serve(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" || r.Header.Get("Origin") != "" || r.Header.Get("Cookie") != "" || r.Header.Get("Content-Type") != "application/json" || r.URL.RawQuery != "" {
		problem(w, 403, "请使用独立签名客户端")
		return
	}
	id := r.Header.Get("X-OPS-Key")
	v, e := m.store.Agents()
	client, ok := v.Clients[id]
	if e != nil || !ok || !client.Active {
		problem(w, 403, "智能体未获授权")
		return
	}
	now := time.Now()
	if r.URL.Path == "/mcp/challenge" {
		nonce, ok := m.reserveChallenge(now, id, client.Generation)
		if !ok {
			problem(w, 429, "请稍后重试")
			return
		}
		reply(w, 200, map[string]string{"Nonce": nonce})
		return
	}
	nonce := r.Header.Get("X-OPS-Nonce")
	signature, err := base64.StdEncoding.Strict().DecodeString(r.Header.Get("X-OPS-Signature"))
	m.mu.Lock()
	check, exists := m.pending[nonce]
	delete(m.pending, nonce)
	m.mu.Unlock()
	if err != nil || !exists || check.ID != id || check.Generation != client.Generation || !check.Until.After(now) {
		problem(w, 403, "签名校验失败")
		return
	}
	body, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 90<<20))
	msg := fmt.Sprintf("OPS/1\n%s\nPOST\n/mcp\n%s\n%s\n%x", r.Host, id, nonce, sha256.Sum256(body))
	if e != nil || time.Now().After(check.Until) || !ed25519.Verify(client.PublicKey, []byte(msg), signature) {
		problem(w, 403, "签名无效")
		return
	}
	var call rpc
	if json.Unmarshal(body, &call) != nil || call.JSONRPC != "2.0" {
		problem(w, 400, "无效的 MCP 请求")
		return
	}
	res, err := m.run(client, call)
	if err == nil {
		m.mu.Lock()
		if len(m.receipts) >= 128 {
			for key := range m.receipts {
				if _, ok := v.Clients[key]; !ok {
					delete(m.receipts, key)
				}
			}
		}
		m.receipts[id] = Receipt{client.Generation, call.Method, time.Now().Unix()}
		m.mu.Unlock()
	}
	if call.Method == "notifications/initialized" && len(call.ID) == 0 {
		w.WriteHeader(202)
		return
	}
	out := map[string]any{"jsonrpc": "2.0", "id": call.ID}
	if err != nil {
		code, label := -32602, "参数或权限不符合要求"
		if errors.Is(err, state.ErrConflict) {
			code, label = -32009, "状态已变化，先重新读取站点"
		}
		if errors.Is(err, state.ErrDenied) {
			code, label = -32003, "未授权此操作"
		}
		if errors.Is(err, state.ErrMissing) {
			code, label = -32601, "方法或对象不存在"
		}
		out["error"] = map[string]any{"code": code, "message": label}
	} else {
		out["result"] = res
	}
	reply(w, 200, out)
}

type rpc struct {
	JSONRPC string
	ID      json.RawMessage
	Method  string
	Params  struct {
		Name, ProtocolVersion string
		Arguments             struct {
			Head string
			state.Change
		}
	}
}

func tool(name, desc string, properties map[string]any, required ...string) map[string]any {
	schema := map[string]any{"type": "object", "properties": properties, "additionalProperties": false}
	if len(required) > 0 {
		schema["required"] = required
	}
	return map[string]any{"name": name, "description": desc, "inputSchema": schema}
}
func tools(client state.Agent) []map[string]any {
	none := map[string]any{}
	text := map[string]string{"type": "string"}
	list := []map[string]any{tool("openaige_capabilities", "查看已批准的逐站点权限", none)}
	if client.Metrics {
		list = append(list, tool("openaige_metrics", "主机资源采样", none))
	}
	if len(client.Sites) > 0 {
		list = append(list, tool("openaige_sites", "列出已授权站点、文件元数据及 Head 版本号", none),
			tool("openaige_read", "按路径读取授权文件，返回 Base64 内容", map[string]any{"ID": text, "Path": text}, "ID", "Path"),
			tool("openaige_history", "查看授权站点历史版本", map[string]any{"ID": text}, "ID"))
	}
	actions := map[string]bool{}
	for _, g := range client.Sites {
		if g.Write {
			actions["write"] = true
			actions["mkdir"] = true
			actions["move"] = true
		}
		if g.Delete {
			actions["unlink"] = true
		}
		if g.Publish {
			actions["publish"] = true
		}
		if g.Configure {
			actions["configure"] = true
		}
		if g.Rollback {
			actions["rollback"] = true
		}
	}
	for _, op := range []string{"write", "mkdir", "move", "unlink", "publish", "configure", "rollback"} {
		if !actions[op] {
			continue
		}
		props := map[string]any{"ID": text, "Head": text}
		required := []string{"ID", "Head"}
		if op == "write" || op == "mkdir" || op == "move" || op == "unlink" {
			props["Path"] = text
			required = append(required, "Path")
		}
		if op == "move" {
			props["Destination"] = text
			required = append(required, "Destination")
		}
		if op == "write" || op == "publish" {
			props["Payload"] = map[string]string{"type": "string", "description": "Base64 编码的文件或 ZIP"}
			props["Replace"] = map[string]string{"type": "boolean"}
			required = append(required, "Payload", "Replace")
		}
		if op == "configure" {
			props["Names"] = map[string]any{"type": "array", "items": text}
			props["Enabled"] = map[string]string{"type": "boolean"}
			props["QuotaMiB"] = map[string]string{"type": "integer"}
			required = append(required, "Names", "Enabled", "QuotaMiB")
		}
		if op == "rollback" {
			props["Restore"] = text
			required = append(required, "Restore")
		}
		list = append(list, tool("openaige_"+op, "仅更改已授权站点；必须传最新 Head，不自动重试。", props, required...))
	}
	return list
}
func (m *MCP) run(client state.Agent, x rpc) (any, error) {
	var res any
	var err error
	id, gen := client.Fingerprint, client.Generation
	switch x.Method {
	case "initialize":
		version := x.Params.ProtocolVersion
		switch version {
		case "2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25":
		default:
			version = "2025-06-18"
		}
		return map[string]any{"protocolVersion": version, "capabilities": map[string]any{"tools": map[string]bool{"listChanged": false}}, "serverInfo": map[string]string{"name": "Openaige OPS", "version": release.Version}}, nil
	case "ping", "notifications/initialized":
		return struct{}{}, nil
	case "tools/list":
		return map[string]any{"tools": tools(client)}, nil
	case "tools/call":
		a := x.Params.Arguments
		switch x.Params.Name {
		case "openaige_capabilities":
			res = map[string]any{"Sites": client.Sites, "Metrics": client.Metrics, "Fingerprint": id}
		case "openaige_metrics":
			if !client.Metrics {
				return nil, state.ErrDenied
			}
			res = m.sampler.Snapshot()
		case "openaige_sites":
			res, err = m.store.AgentSnapshot(id, gen)
		case "openaige_read":
			var b []byte
			b, err = m.store.AgentRead(id, gen, a.ID, a.Path)
			res = map[string]any{"Payload": b}
		case "openaige_history":
			res, err = m.store.AgentHistory(id, gen, a.ID)
		case "openaige_configure", "openaige_write", "openaige_mkdir", "openaige_move", "openaige_unlink", "openaige_publish", "openaige_rollback":
			a.Action = x.Params.Name[len("openaige_"):]
			var head string
			head, err = m.store.AgentChange(id, gen, a.Head, a.Change)
			res = map[string]string{"Head": head}
		default:
			return nil, state.ErrMissing
		}
	default:
		return nil, state.ErrMissing
	}
	if err != nil {
		return nil, err
	}
	b, e := json.Marshal(res)
	if e != nil {
		return nil, e
	}
	return map[string]any{"content": []any{map[string]string{"type": "text", "text": string(b)}}}, nil
}
