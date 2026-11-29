package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestSetAssetAuthEndpoint(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	as := m.pg.Assets()
	defer m.pg.Exec(`DELETE FROM assets WHERE ip = '10.61.9.10' OR domain = 'authapi.example.org' OR root_domain = 'authapi.example.org'`)

	svc, err := as.UpsertOtherService(db.UpsertOtherServiceReq{IP: "10.61.9.10", Port: 445, ServiceName: "smb",
		Auth: []map[string]any{{"type": "hash", "username": "administrator", "token": "found-hash", "source": "agent"}}})
	if err != nil {
		t.Fatal(err)
	}
	root, err := as.UpsertRootDomain(db.UpsertRootDomainReq{Domain: "authapi.example.org"})
	if err != nil {
		t.Fatal(err)
	}

	s := &Server{m: m}
	put := func(id string, body any) *httptest.ResponseRecorder {
		t.Helper()
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPut, "/api/assets/"+id+"/auth", bytes.NewReader(raw))
		req.SetPathValue("id", id)
		rec := httptest.NewRecorder()
		s.setAssetAuth(rec, req)
		return rec
	}

	// The operator adds an entry next to the one an agent found.
	rec := put(strconv.FormatInt(svc, 10), map[string]any{"auth": []map[string]any{
		{"type": "hash", "username": "administrator", "token": "found-hash", "source": "agent", "status": "valid"},
		{"username": "EXAMPLE\\svc_test", "password": "Client-Issued-1"},
	}})
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	assets, err := as.GetByIDs([]int64{svc})
	if err != nil || len(assets) != 1 {
		t.Fatalf("GetByIDs: %v %v", assets, err)
	}
	auth := assets[0].Auth
	if len(auth) != 2 {
		t.Fatalf("auth=%v", auth)
	}
	if auth[0]["source"] != db.AuthSourceAgent || auth[0]["status"] != "valid" {
		t.Errorf("an edited agent entry keeps its source: %v", auth[0])
	}
	if auth[1]["source"] != db.AuthSourceOperator || auth[1]["type"] != "password" {
		t.Errorf("a new entry is the operator's: %v", auth[1])
	}

	for name, tc := range map[string]struct {
		id   string
		body any
		code int
	}{
		"invalid entry":    {strconv.FormatInt(svc, 10), map[string]any{"auth": []map[string]any{{"description": "empty"}}}, http.StatusBadRequest},
		"unsupported type": {strconv.FormatInt(root, 10), map[string]any{"auth": []map[string]any{{"username": "a", "password": "b"}}}, http.StatusBadRequest},
		"missing asset":    {"-1", map[string]any{"auth": []map[string]any{{"username": "a", "password": "b"}}}, http.StatusNotFound},
		"bad id":           {"abc", map[string]any{"auth": []map[string]any{}}, http.StatusBadRequest},
	} {
		if rec := put(tc.id, tc.body); rec.Code != tc.code {
			t.Errorf("%s: status=%d want %d body=%s", name, rec.Code, tc.code, rec.Body.String())
		}
	}

	// A refused request leaves what was stored.
	if assets, _ := as.GetByIDs([]int64{svc}); len(assets) != 1 || len(assets[0].Auth) != 2 {
		t.Errorf("stored credentials changed by a refused request: %v", assets)
	}

	// An empty list clears.
	if rec := put(strconv.FormatInt(svc, 10), map[string]any{"auth": []map[string]any{}}); rec.Code != http.StatusOK {
		t.Fatalf("clear status=%d body=%s", rec.Code, rec.Body.String())
	}
	if assets, _ := as.GetByIDs([]int64{svc}); len(assets) != 1 || len(assets[0].Auth) != 0 {
		t.Errorf("credentials not cleared: %v", assets)
	}
}
