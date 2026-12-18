package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"time"
)

const ownerFirewallSocket = "/run/oa-firewall-broker/owner.sock"

func firewallPayload(data []byte) bool {
	if len(data) > 8192 || bytes.ContainsAny(data, "\r\n") {
		return false
	}
	var p map[string]json.RawMessage
	if json.Unmarshal(data, &p) != nil {
		return false
	}
	var op string
	if json.Unmarshal(p["op"], &op) != nil {
		return false
	}
	switch op {
	case "status":
		return len(p) == 1
	case "prepare_reapply":
		return len(p) == 3 && p["expected"] != nil && p["attested"] != nil
	case "prepare":
		return len(p) == 3 && p["expected"] != nil && p["rules"] != nil
	case "confirm":
		return len(p) == 2 && p["preview_id"] != nil
	}
	return false
}

func ownerFirewall(w http.ResponseWriter, r *http.Request, data []byte, path string) {
	if !direct(r) {
		http.NotFound(w, r)
		return
	}
	if !firewallPayload(data) {
		fail(w, 400, "规则请求无效")
		return
	}
	var before os.FileInfo
	if path == ownerFirewallSocket {
		var err error
		before, err = checkFirewallPeerPath(path)
		if err != nil {
			fail(w, 503, "IPv4 管理未启用或管理通道不可用")
			return
		}
	}
	conn, err := net.DialTimeout("unix", path, time.Second)
	if err != nil {
		fail(w, 503, "IPv4 管理未启用或管理通道不可用")
		return
	}
	defer conn.Close()
	if path == ownerFirewallSocket && checkFirewallPeer(conn, path, before) != nil {
		fail(w, 503, "无法验证防火墙管理通道")
		return
	}
	conn.SetDeadline(time.Now().Add(9 * time.Second))
	if _, err = conn.Write(append(append([]byte(nil), data...), '\n')); err != nil {
		fail(w, 502, "提交结果未知，请重新读取防火墙状态")
		return
	}
	out, err := io.ReadAll(io.LimitReader(conn, 8193))
	var envelope map[string]any
	if err != nil || len(out) > 8192 || json.Unmarshal(out, &envelope) != nil || envelope == nil {
		fail(w, 502, "提交结果未知，请重新读取防火墙状态")
		return
	}
	reply(w, 200, envelope)
}
