package forge

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestMirror(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/latest":
			json.NewEncoder(w).Encode(map[string]any{"tag_name": "20261129", "published_at": "2026-11-29T00:00:00Z", "assets": []map[string]any{
				{"name": "yara-forge-rules-core.zip", "size": 4, "browser_download_url": srv.URL + "/dl/core"},
				{"name": "yara-forge-log.txt", "size": 3, "browser_download_url": srv.URL + "/dl/log"},
				{"name": "something-else.zip", "size": 1, "browser_download_url": srv.URL + "/dl/x"},
			}})
		case "/dl/core":
			io.WriteString(w, "core")
		case "/dl/log":
			io.WriteString(w, "log")
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	// у тесті сервер — http, а мирор приймає лише https-файли
	m := &Mirror{Dir: t.TempDir(), Endpoint: srv.URL + "/latest", Client: srv.Client()}
	if _, _, err := m.Check(); err == nil || !strings.Contains(err.Error(), "not https") {
		t.Fatalf("http asset accepted: %v", err)
	}
	tls := httptest.NewTLSServer(srv.Config.Handler)
	defer tls.Close()
	srv.URL = tls.URL
	m = &Mirror{Dir: t.TempDir(), Endpoint: tls.URL + "/latest", Client: tls.Client()}
	rel, isNew, err := m.Check()
	if err != nil || !isNew || len(rel.Assets) != 2 {
		t.Fatalf("%v %v %+v", err, isNew, rel)
	}
	core := sha256.Sum256([]byte("core"))
	if rel.Assets[1].Name != "yara-forge-rules-core.zip" || rel.Assets[1].SHA256 != hex.EncodeToString(core[:]) || rel.Assets[1].Size != 4 {
		t.Fatalf("assets %+v", rel.Assets)
	}
	if _, again, err := m.Check(); err != nil || again {
		t.Fatalf("second check: %v new=%v", err, again)
	}
	rs, _ := m.Releases()
	if len(rs) != 1 {
		t.Fatalf("releases %+v", rs)
	}
	if _, err := m.File("20261129", "../../etc/passwd"); err == nil {
		t.Fatal("path escape")
	}
	if p, err := m.File("20261129", "yara-forge-rules-core.zip"); err != nil {
		t.Fatal(err)
	} else if b, _ := os.ReadFile(p); string(b) != "core" {
		t.Fatal(string(b))
	}
}

// URLhaus: GET з Auth-Key у заголовку; POST — 405 (як у справжнього API), 401 / 403 — ключ не прийнято.
