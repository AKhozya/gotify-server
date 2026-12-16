package router

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gotify/server/v3/auth/password"
	"github.com/gotify/server/v3/config"
	"github.com/gotify/server/v3/mode"
	"github.com/gotify/server/v3/model"
	"github.com/gotify/server/v3/test/testdb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	jsonBody = "application/json"
	formBody = "application/x-www-form-urlencoded"

	lastAdminJSON = `{"error":"Bad Request", "errorCode":400, "errorDescription":"cannot delete last admin"}`
)

// userUpdateServer is a running server whose default user "admin" (id 1) is the only admin.
type userUpdateServer struct {
	t   *testing.T
	db  *testdb.Database
	url string
}

func startUserUpdateServer(t *testing.T) *userUpdateServer {
	mode.Set(mode.TestDev)
	db := testdb.NewDBWithDefaultUser(t)
	g, closable := Create(
		db.GormDatabase,
		&model.VersionInfo{Version: "1.0.0"},
		&config.Configuration{PassStrength: 5, LocalAuthEnabled: true},
	)
	server := httptest.NewServer(g)
	t.Cleanup(func() {
		server.Close()
		closable()
		db.Close()
	})

	// A token keeps working when the admin's own name or password changes.
	elevatedUntil := time.Date(3000, time.January, 1, 0, 0, 0, 0, time.UTC)
	require.NoError(t, db.CreateClient(&model.Client{ID: 1, UserID: 1, Token: "Cadminelevated", ElevatedUntil: &elevatedUntil}))

	return &userUpdateServer{t: t, db: db, url: server.URL}
}

func (s *userUpdateServer) createUser(id uint, name string, admin bool) {
	pw, err := password.CreatePassword("old", 5)
	require.NoError(s.t, err)
	require.NoError(s.t, s.db.CreateUser(&model.User{ID: id, Name: name, Pass: pw, Admin: admin}))
}

func (s *userUpdateServer) update(id uint, contentType, body string) (int, string) {
	req, err := http.NewRequest("POST", fmt.Sprintf("%s/user/%d", s.url, id), strings.NewReader(body))
	require.NoError(s.t, err)
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("X-Gotify-Key", "Cadminelevated")
	res, err := client.Do(req)
	require.NoError(s.t, err)
	defer res.Body.Close()
	content, err := io.ReadAll(res.Body)
	require.NoError(s.t, err)
	return res.StatusCode, string(content)
}

func (s *userUpdateServer) stored(id uint) *model.User {
	user, err := s.db.GetUserByID(id)
	require.NoError(s.t, err)
	require.NotNil(s.t, user)
	return user
}

// expectUpdated sends an update and checks the response and the stored user.
func (s *userUpdateServer) expectUpdated(id uint, contentType, body, name string, admin bool) {
	s.t.Helper()
	code, content := s.update(id, contentType, body)
	require.Equal(s.t, 200, code, content)
	assert.JSONEq(s.t, fmt.Sprintf(`{"id":%d, "name":%q, "admin":%t, "createdAt":"2020-01-01T00:00:00Z"}`, id, name, admin), content)

	user := s.stored(id)
	assert.Equal(s.t, name, user.Name)
	assert.Equal(s.t, admin, user.Admin, "stored admin access")
}

func TestAC1_UpdateNameWithoutAdmin_KeepsAdminAccess(t *testing.T) {
	s := startUserUpdateServer(t)
	s.createUser(2, "alice", true)
	s.createUser(3, "bob", false)

	s.expectUpdated(2, jsonBody, `{"name": "alice-renamed"}`, "alice-renamed", true)
	s.expectUpdated(3, jsonBody, `{"name": "bob-renamed"}`, "bob-renamed", false)
}

func TestAC2_UpdatePasswordWithoutAdmin_KeepsAdminAccess(t *testing.T) {
	s := startUserUpdateServer(t)
	s.createUser(2, "alice", true)

	s.expectUpdated(2, jsonBody, `{"name": "alice", "pass": "new"}`, "alice", true)
	assert.True(t, password.ComparePassword(s.stored(2).Pass, []byte("new")))
}

func TestAC3_RenameLastAdminWithoutAdmin_Succeeds(t *testing.T) {
	s := startUserUpdateServer(t)

	s.expectUpdated(1, jsonBody, `{"name": "root"}`, "root", true)
	assert.True(t, password.ComparePassword(s.stored(1).Pass, []byte("pw")), "password must stay the same")
}

func TestAC3_RenameLastAdminAndChangePasswordWithoutAdmin_Succeeds(t *testing.T) {
	s := startUserUpdateServer(t)

	s.expectUpdated(1, jsonBody, `{"name": "root", "pass": "new"}`, "root", true)
	assert.True(t, password.ComparePassword(s.stored(1).Pass, []byte("new")))
}

func TestAC4_UpdateWithAdminNull_KeepsAdminAccess(t *testing.T) {
	s := startUserUpdateServer(t)
	s.createUser(2, "alice", true)
	s.createUser(3, "bob", false)

	s.expectUpdated(2, jsonBody, `{"name": "alice-renamed", "admin": null}`, "alice-renamed", true)
	s.expectUpdated(3, jsonBody, `{"name": "bob-renamed", "admin": null}`, "bob-renamed", false)
}

func TestAC4_UpdateLastAdminWithAdminNull_KeepsAdminAccess(t *testing.T) {
	s := startUserUpdateServer(t)

	s.expectUpdated(1, jsonBody, `{"name": "root", "admin": null}`, "root", true)
}

func TestAC5_FormUpdateWithoutAdmin_KeepsAdminAccess(t *testing.T) {
	s := startUserUpdateServer(t)
	s.createUser(2, "alice", true)
	s.createUser(3, "bob", false)

	s.expectUpdated(2, formBody, "name=alice-renamed", "alice-renamed", true)
	s.expectUpdated(3, formBody, "name=bob-renamed", "bob-renamed", false)
}

func TestAC5_FormUpdateLastAdminWithoutAdmin_KeepsAdminAccess(t *testing.T) {
	s := startUserUpdateServer(t)

	s.expectUpdated(1, formBody, "name=root", "root", true)
}

// Explicit values already worked before admin became optional. The AC6 tests therefore
// start with an update that omits admin, and check that only explicit values change access.
func TestAC6_OnlyExplicitAdminChangesAccess_JSON(t *testing.T) {
	s := startUserUpdateServer(t)
	s.createUser(2, "alice", true)

	s.expectUpdated(2, jsonBody, `{"name": "alice1"}`, "alice1", true)
	s.expectUpdated(2, jsonBody, `{"name": "alice2", "admin": false}`, "alice2", false)
	s.expectUpdated(2, jsonBody, `{"name": "alice3", "admin": true}`, "alice3", true)
}

func TestAC6_OnlyExplicitAdminChangesAccess_Form(t *testing.T) {
	s := startUserUpdateServer(t)
	s.createUser(2, "alice", true)

	s.expectUpdated(2, formBody, "name=alice1", "alice1", true)
	s.expectUpdated(2, formBody, "name=alice2&admin=false", "alice2", false)
	s.expectUpdated(2, formBody, "name=alice3&admin=true", "alice3", true)
}

func TestAC6_LastAdminCanBeRenamedButNotDemoted(t *testing.T) {
	s := startUserUpdateServer(t)

	s.expectUpdated(1, jsonBody, `{"name": "root"}`, "root", true)
	before := s.stored(1)

	code, content := s.update(1, jsonBody, `{"name": "demoted", "pass": "new", "admin": false}`)
	assert.Equal(t, 400, code)
	assert.JSONEq(t, lastAdminJSON, content)
	assert.Equal(t, before, s.stored(1))

	code, content = s.update(1, formBody, "name=demoted&pass=new&admin=false")
	assert.Equal(t, 400, code)
	assert.JSONEq(t, lastAdminJSON, content)
	assert.Equal(t, before, s.stored(1))
}

func TestAC7_SwaggerShowsAdminAsOptionalForUpdates(t *testing.T) {
	s := startUserUpdateServer(t)

	res, err := client.Get(s.url + "/swagger")
	require.NoError(t, err)
	defer res.Body.Close()
	require.Equal(t, 200, res.StatusCode)

	var spec struct {
		Definitions map[string]struct {
			Required   []string `json:"required"`
			Properties map[string]struct {
				Type        string `json:"type"`
				Description string `json:"description"`
			} `json:"properties"`
		} `json:"definitions"`
	}
	require.NoError(t, json.NewDecoder(res.Body).Decode(&spec))

	update := spec.Definitions["UpdateUserExternal"]
	assert.NotContains(t, update.Required, "admin")
	assert.Contains(t, update.Required, "name")

	admin := update.Properties["admin"]
	assert.Equal(t, "boolean", admin.Type)
	// The wording is free, but it must mention leaving the value out and keeping the current one.
	assert.Regexp(t, `(?i)\b(leav\w*|left|omit\w*|absent|missing|without|not (set|sent|provided|given|specified))\b`, admin.Description)
	assert.Regexp(t, `(?i)\b(keep\w*|kept|retain\w*|preserv\w*|unchanged|current)\b`, admin.Description)

	assert.Contains(t, spec.Definitions["CreateUserExternal"].Required, "admin")
	assert.Contains(t, spec.Definitions["User"].Required, "admin")
}
