package main

import (
	_ "embed"
	"encoding/json"
	"io"
	"net/http"
	"openaige/ops/internal/release"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

const clientVersion = release.MCP

var clientFile = regexp.MustCompile("^Openaige-OPS-MCP-" + regexp.QuoteMeta(clientVersion) + "-(windows-amd64[.]exe|(linux|darwin)-(amd64|arm64))$")

type installer struct {
	Platform string `json:"platform"`
	File     string `json:"file"`
	SHA      string `json:"sha256"`
}

//go:embed legacy_mcp.json
var legacyPackagePins []byte

var installerDigest = regexp.MustCompile("^[a-f0-9]{64}$")
var legacyInstallers = func() map[string]string {
	var pins struct{ Artifacts map[string]string }
	if json.Unmarshal(legacyPackagePins, &pins) != nil || len(pins.Artifacts) != 5 {
		return nil
	}
	for name, sum := range pins.Artifacts {
		if !regexp.MustCompile("^Openaige-OPS-MCP-1[.]4[.]0-(windows-amd64[.]exe|(linux|darwin)-(amd64|arm64))$").MatchString(name) || !installerDigest.MatchString(sum) {
			return nil
		}
	}
	return pins.Artifacts
}()

func installerCatalog() []installer {
	exe, e := os.Executable()
	if e != nil {
		return nil
	}
	return installerCatalogAt(filepath.Dir(exe))
}
func installerManifestAt(dir string) map[string]string {
	f, e := openInstallerFile(dir, "SHA256SUMS", 16384)
	if e != nil {
		return nil
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, 16385))
	if e != nil || len(b) > 16384 {
		return nil
	}
	all := map[string]string{}
	for _, line := range strings.Split(string(b), "\n") {
		sum, file, _ := strings.Cut(strings.TrimSuffix(line, "\r"), "  ")
		if !installerDigest.MatchString(sum) {
			continue
		}
		if _, seen := all[file]; seen {
			return nil
		}
		all[file] = sum
	}
	return all
}
func installerCatalogAt(dir string) []installer {
	all := installerManifestAt(dir)
	var list []installer
	for _, platform := range []string{"windows-amd64", "linux-amd64", "linux-arm64", "darwin-amd64", "darwin-arm64"} {
		name := "Openaige-OPS-MCP-" + clientVersion + "-" + platform
		if platform == "windows-amd64" {
			name += ".exe"
		}
		if sum := all[name]; sum != "" && sum == currentInstallerPins[name] {
			list = append(list, installer{platform, name, sum})
		}
	}
	return list
}

const downloadPrefix = "/releases/mcp/" + clientVersion + "/"
const legacyDownloadPrefix = "/releases/mcp/1.4.0/"
const priorDownloadPrefix = "/releases/mcp/1.4.4/"
const secondPriorDownloadPrefix = "/releases/mcp/1.4.5/"
const thirdPriorDownloadPrefix = "/releases/mcp/1.4.6/"
const fifthPriorDownloadPrefix = "/releases/mcp/1.5.0/"
const fourthPriorDownloadPrefix = "/releases/mcp/1.4.8/"
var priorInstallerPins=map[string]string{"Openaige-OPS-MCP-1.4.4-darwin-amd64":"2ed2bfcff771b3b638eba6e566569fc4c05b5a41e2726ffd0fae6a7353dea1ee","Openaige-OPS-MCP-1.4.4-darwin-arm64":"b442f417f2fde69994be20389d1043d77012e212fbb80d9e86d593a46188a30d","Openaige-OPS-MCP-1.4.4-linux-amd64":"fe4f3df2a987c1878aef5504e40284afe69793b031b2381f0cedfe396899b54e","Openaige-OPS-MCP-1.4.4-linux-arm64":"d9e38d54ff972dda6f1ab1d127c98e0a72dee22f7166602f4e84de7bae8cd289","Openaige-OPS-MCP-1.4.4-windows-amd64.exe":"48d5e1f7767a7667ee96a9dc59363831c7459fa9899314a053e7d1baaf2f1fb3","Openaige-OPS-MCP-1.4.5-darwin-amd64":"df4a40ed612783d17ea378f7efa71783b0f97a7660988c299a583f3cb0c5908a","Openaige-OPS-MCP-1.4.5-darwin-arm64":"9c3daf9f0009129c484a63ab9f730116c0f3aeb685ca5aa0d23e79222bb6082e","Openaige-OPS-MCP-1.4.5-linux-amd64":"8aece532a6954bfe5387f67a8aee4351c3b6bdf503f01d4f60997b8fdcc6f9ac","Openaige-OPS-MCP-1.4.5-linux-arm64":"f426fa24375011d98b5e0e30ae5f3aca4ea59255a7238f1a2393e5acd8559153","Openaige-OPS-MCP-1.4.5-windows-amd64.exe":"aa1ca1f3913b16fce757d0f10df59cc97e6399270ef2153e5173fe5f7f8f141f","Openaige-OPS-MCP-1.4.6-darwin-amd64":"530c4ea880d42b686d7cf8b411a50e02866c7851d371b9daeccc1c0054ee0095","Openaige-OPS-MCP-1.4.6-darwin-arm64":"6d7bbf752479be8d1118b3f803c7628dd429e1c4a2066f7045cd34855bdb46e1","Openaige-OPS-MCP-1.4.6-linux-amd64":"568ed48c862c227cc5023739a602a6506b8d149920a5f37448d5622080d82c28","Openaige-OPS-MCP-1.4.6-linux-arm64":"65d291f0c98a46b658bc5e9ea9efafab92fa614da077458dd5cd22cf3a781093","Openaige-OPS-MCP-1.4.6-windows-amd64.exe":"251e9ad57dacb25410c59436b9d21cddca1e3d04e47d1ff8ad5c8edea0dae775","Openaige-OPS-MCP-1.4.8-darwin-amd64":"2e679495ab58c9a4772d71c9de18eb808b2e5cd9a92a3ed2261f8d58c22bbc18","Openaige-OPS-MCP-1.4.8-darwin-arm64":"9c25a3062e2cdf36010e4e36aad3498aa536797489da2b328e977d168b9630ed","Openaige-OPS-MCP-1.4.8-linux-amd64":"e0769d9d45943753c5f17f2c01731a990e688489607e625a2973b5483b49ef82","Openaige-OPS-MCP-1.4.8-linux-arm64":"672ffbf1065d045c5f7736ee51d8962d80369acad7688b7adab06bac96aff5b0","Openaige-OPS-MCP-1.4.8-windows-amd64.exe":"b2d3ff780b95f224010dee0c2ee72e21771ff219b9ea198fd05bf4645215f823","Openaige-OPS-MCP-1.5.0-darwin-amd64":"3eb0442566d59365b457e162a4f071983122bfbb0fd00d0e7248dcd0fb31ebac","Openaige-OPS-MCP-1.5.0-darwin-arm64":"670df875ec0ea94ea0219df0cf3fd4d8db0e7b90956e6bb85e7dd01cfdf75d92","Openaige-OPS-MCP-1.5.0-linux-amd64":"e2ee2bd8153111e913b0082ac476bb4c3c572cb9627e2d69a5becb1545b28c60","Openaige-OPS-MCP-1.5.0-linux-arm64":"2b7a1871a0df002a9b4835626e4cb0cbedca8e7dfae361908e054e6ea16c8d23","Openaige-OPS-MCP-1.5.0-windows-amd64.exe":"a5c3c156628b20f0933a9cb711f6cc1a92a72f95cdccb4584f28f833e9bb2bfa"}
var currentInstallerPins=map[string]string{"Openaige-OPS-MCP-1.6.0-darwin-amd64":"43a4df02b79cfd60a8b08b7a17c6c1916c4eb9f87629d30c7050307e39b44dcf","Openaige-OPS-MCP-1.6.0-darwin-arm64":"60ea8bc64edc62fd3c369ea7c0bf7bbce15bf72e09ca23fa857c3ec18df1ba4a","Openaige-OPS-MCP-1.6.0-linux-amd64":"f91981e49aa9ab364ae8c48bf8d120e79311e699c04227e9bb7af05e1f1a0f3c","Openaige-OPS-MCP-1.6.0-linux-arm64":"7ee7bca0059bed127f9d81d2d47389f26b7798139efb28f5797d372d023b6a51","Openaige-OPS-MCP-1.6.0-windows-amd64.exe":"a392a53528201a6021de25060908de528b19b5e0ed26af8eb40fef55e41558da"}
const mcpReleaseBase = "/releases/mcp/"

var downloadSlots = make(chan struct{}, 2)

func servePackage(w http.ResponseWriter, r *http.Request) {
	exe, e := os.Executable()
	if e != nil {
		http.NotFound(w, r)
		return
	}
	servePackageAt(w, r, filepath.Dir(exe))
}
func servePackageAt(w http.ResponseWriter, r *http.Request, dir string) {
	p := r.URL.Path
	isLegacy := strings.HasPrefix(p, legacyDownloadPrefix)
priorDirectory:=priorDownloadPrefix
if strings.HasPrefix(p,secondPriorDownloadPrefix){priorDirectory=secondPriorDownloadPrefix}
if strings.HasPrefix(p,thirdPriorDownloadPrefix){priorDirectory=thirdPriorDownloadPrefix}
if strings.HasPrefix(p,fifthPriorDownloadPrefix){priorDirectory=fifthPriorDownloadPrefix}
if strings.HasPrefix(p,fourthPriorDownloadPrefix){priorDirectory=fourthPriorDownloadPrefix}
isPrior := strings.HasPrefix(p, priorDirectory)
	name, ok := strings.CutPrefix(p, downloadPrefix)
	if isLegacy {
		name, ok = strings.CutPrefix(p, legacyDownloadPrefix)
	}
	if isPrior {name,ok=strings.CutPrefix(p,priorDirectory)}
if isPrior&&!strings.HasPrefix(name,"Openaige-OPS-MCP-"+strings.TrimSuffix(strings.TrimPrefix(priorDirectory,"/releases/mcp/"),"/")+"-"){ok=false}
if !ok || !direct(r) || r.Host != domain || (r.Method != "GET" && r.Method != "HEAD") || r.URL.RawPath != "" || r.URL.ForceQuery || r.URL.RawQuery != "" {
		http.NotFound(w, r)
		return
	}
	pin := legacyInstallers[name]
if isPrior {pin=priorInstallerPins[name]}
	if (!isLegacy && !isPrior && !clientFile.MatchString(name)) || ((isLegacy||isPrior) && pin == "") {
		http.NotFound(w, r)
		return
	}
	select {
	case downloadSlots <- struct{}{}:
		defer func() { <-downloadSlots }()
	default:
		fail(w, 429, "请稍后重试")
		return
	}
	sum := installerManifestAt(dir)[name]
	if sum == "" || (isLegacy||isPrior) && sum != pin || !isLegacy&&!isPrior&&sum!=currentInstallerPins[name] {
		http.NotFound(w, r)
		return
	}
	blob, e := readInstallerAt(dir, name, sum)
	if e != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", "attachment; filename="+name)
	w.Header().Set("Content-Length", strconv.Itoa(len(blob)))
	if r.Method != "HEAD" {
		_, _ = w.Write(blob)
	}
}
func openInstallerFile(dir, name string, limit int64) (*os.File, error) {
	if filepath.Base(name) != name || name == "" {
		return nil, os.ErrInvalid
	}
	fi, e := os.Lstat(filepath.Join(dir, name))
	if e != nil || !fi.Mode().IsRegular() || fi.Size() > limit {
		return nil, os.ErrInvalid
	}
	f, e := os.OpenInRoot(dir, name)
	if e != nil {
		return nil, e
	}
	actual, e := f.Stat()
	if e != nil || !os.SameFile(fi, actual) {
		f.Close()
		return nil, os.ErrInvalid
	}
	return f, nil
}
func readInstallerAt(dir, name, sum string) ([]byte, error) {
	f, e := openInstallerFile(dir, name, 16<<20)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	blob, e := io.ReadAll(io.LimitReader(f, (16<<20)+1))
	if e != nil || len(blob) > 16<<20 || sumHex(blob) != sum {
		return nil, os.ErrInvalid
	}
	return blob, nil
}

// Older panels can still use their authenticated POST download.
func serveInstaller(w http.ResponseWriter, body []byte) {
	var q struct{ Platform string }
	if len(body) > 512 || json.Unmarshal(body, &q) != nil {
		fail(w, 400, "请选择安装平台")
		return
	}
	exe, err := os.Executable()
	if err == nil {
		for _, item := range installerCatalog() {
			if q.Platform != item.Platform {
				continue
			}
			blob, err := readInstallerAt(filepath.Dir(exe), item.File, item.SHA)
			if err != nil {
				break
			}
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Content-Disposition", "attachment; filename="+item.File)
			w.Write(blob)
			return
		}
	}
	fail(w, 404, "此安装文件不可用，请核对发布校验值")
}
