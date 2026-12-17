package panel

// Inbound workspace service. The listener is a fresh, private Unix socket, not
// the local control listener; no value in an HTTP request can select this path.
import (
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"openaige.dev/ops/internal/platform"
	"openaige.dev/ops/workspace"
)

type acceptedOwner struct{}

func (h *Handler) Workspace(host string, carrier platform.LocalPeer) (*http.Server, net.Listener, error) {
	bad := errors.New("invalid private administration listener")
	if runtime.GOOS != "linux" || !workspace.ValidHost(host) || carrier.UID <= 0 || carrier.PID <= 1 ||
		!filepath.IsAbs(carrier.Path) || filepath.Clean(carrier.Path) != carrier.Path ||
		filepath.Base(carrier.Path) != "workspace.sock" {
		return nil, nil, bad
	}
	parent := filepath.Dir(carrier.Path)
	dir, err := os.Lstat(parent)
	if err != nil || !dir.IsDir() || dir.Mode().Perm()&0027 != 0 {
		return nil, nil, bad
	}
	resolved, err := filepath.EvalSymlinks(parent)
	if err != nil || resolved != parent {
		return nil, nil, bad
	}
	if _, err = os.Lstat(carrier.Path); !errors.Is(err, os.ErrNotExist) {
		return nil, nil, bad
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: carrier.Path, Net: "unix"})
	if err != nil {
		return nil, nil, bad
	}
	if os.Chmod(carrier.Path, 0660) != nil || carrier.Check() != nil {
		l.Close()
		return nil, nil, bad
	}
	s := Server(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		securityHeaders(w)
		if r.Context().Value(acceptedOwner{}) != true || !workspace.Direction(r, host) ||
			!workspace.Permitted(r.Method, r.URL.Path, r.URL.RawQuery, workspace.IsWebSocket(r)) {
			problem(w, 403, "入口未授权")
			return
		}
		for key := range r.Header {
			if strings.HasPrefix(key, "X-Forwarded-") || key == "Forwarded" || key == "Authorization" {
				problem(w, 403, "入口不匹配")
				return
			}
		}
		h.servePanel(w, r, "https://"+host)
	}))
	s.ConnContext = func(ctx context.Context, c net.Conn) context.Context {
		return context.WithValue(ctx, acceptedOwner{}, carrier.MatchesProcess(c))
	}
	return s, l, nil
}
