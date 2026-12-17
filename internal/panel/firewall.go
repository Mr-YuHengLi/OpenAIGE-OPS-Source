package panel

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"openaige.dev/ops/internal/platform"
)

type firewallRule struct {
	Protocol, Source string
	Port             int
}
type firewallChange struct {
	Action   string
	Mode     string        `json:",omitempty"`
	Old      string        `json:",omitempty"`
	Rule     *firewallRule `json:",omitempty"`
	Revision string        `json:",omitempty"`
	Token    string        `json:",omitempty"`
	Confirm  string        `json:",omitempty"`
}

func (h *Handler) EnableFirewall(f platform.LocalPeer) error {
	if e := f.Check(); e != nil {
		return e
	}
	h.firewall = &f
	return nil
}
func (h *Handler) hostFirewall(w http.ResponseWriter, r *http.Request) {
	if h.firewall == nil {
		if r.Method == "GET" {
			reply(w, 200, map[string]bool{"Available": false})
			return
		}
		problem(w, 503, "本机尚未配置主机防火墙执行器")
		return
	}
	data := struct {
		firewallChange
		Owner string `json:",omitempty"`
	}{}
	data.Action = "status"
	if r.Method == "POST" {
		if !decode(w, r, &data.firewallChange, 2048) {
			return
		}
		if !(data.Action == "preview" || data.Action == "apply") || !(data.Mode == "add" || data.Mode == "edit" || data.Mode == "remove") || len(data.Revision) != 64 {
			problem(w, 400, "请选择要编辑的规则并刷新列表")
			return
		}
		c, e := r.Cookie(cookie)
		if e != nil {
			problem(w, 401, "请重新登录")
			return
		}
		bound := sha256.Sum256([]byte("firewall/v1:" + c.Value))
		data.Owner = hex.EncodeToString(bound[:])
	}
	fail := func() {
		problem(w, 503, "无法核验主机防火墙回执。先核对规则和日志，请勿重复提交。")
	}
	c, err := h.firewall.Connect(r.Context())
	if err != nil {
		fail()
		return
	}
	defer c.Close()
	if json.NewEncoder(c).Encode(data) != nil {
		fail()
		return
	}
	raw, e := io.ReadAll(io.LimitReader(c, 128<<10))
	var report struct {
		Error, Revision, Token string
		Available              bool
	}
	if e != nil || len(raw) >= 128<<10 || json.Unmarshal(raw, &report) != nil {
		fail()
		return
	}
	if report.Error != "" {
		labels := map[string]string{
			"invalid": "请求不完整，请检查协议和端口", "source": "请指定单个 IPv4 地址或 /24 至 /32 的有效源网段",
			"reserved": "管理端口、数据库端口及系统保留端口不可放行", "duplicate": "已有规则覆盖或重叠，请编辑现有规则",
			"listening": "该端口已有服务监听，未新增放行", "confirmation": "确认端口与预览不一致，请重新预览",
			"stale": "规则已变化，请刷新后重新预览", "expired": "预览过期或已使用，请重新预览",
			"capacity": "本机规则已达到上限", "denied": "请使用原登录会话重新预览",
		}
		if label, ok := labels[report.Error]; ok {
			status := 422
			if report.Error == "stale" || report.Error == "expired" {
				status = 409
			}
			problem(w, status, label)
		} else {
			fail()
		}
		return
	}
	hash, err := hex.DecodeString(report.Revision)
	if err != nil || len(hash) != 32 || data.Action == "preview" && (len(report.Token) != 48 || data.Revision != report.Revision) ||
		data.Action != "preview" && !report.Available {
		fail()
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	fmt.Fprint(w, string(raw))
}
