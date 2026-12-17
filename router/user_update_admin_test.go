package router

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/gotify/server/v3/auth/password"
	"github.com/gotify/server/v3/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	contentTypeJSON = "application/json"
	contentTypeForm = "application/x-www-form-urlencoded"

	lastAdminJSON = `{"error":"Bad Request", "errorCode":400, "errorDescription":"cannot delete last admin"}`
)

func (s *IntegrationSuite) Test_AC1_UpdateUser_JSONWithoutAdmin_KeepsStatus() {
	t := s.T()
	s.createUserWithPassword(2, "ops", "old", true)
	s.createUserWithPassword(3, "tom", "old", false)

	// An admin is renamed and keeps both the admin status and the password.
	code, body := s.updateUser(2, contentTypeJSON, `{"name": "ops-renamed"}`)
	require.Equal(t, 200, code, body)
	require.JSONEq(t, externalUserJSON(2, "ops-renamed", true), body)
	code, body = s.getUser(2)
	assert.Equal(t, 200, code)
	assert.JSONEq(t, externalUserJSON(2, "ops-renamed", true), body)
	assert.Equal(t, 200, s.loginStatus("ops-renamed", "old"))

	// An empty password keeps the old one as well.
	code, body = s.updateUser(2, contentTypeJSON, `{"name": "ops-again", "pass": ""}`)
	assert.Equal(t, 200, code)
	assert.JSONEq(t, externalUserJSON(2, "ops-again", true), body)
	assert.Equal(t, 200, s.loginStatus("ops-again", "old"))

	// An admin gets a new password and is still an admin.
	code, body = s.updateUser(2, contentTypeJSON, `{"name": "ops-final", "pass": "new"}`)
	assert.Equal(t, 200, code)
	assert.JSONEq(t, externalUserJSON(2, "ops-final", true), body)
	code, body = s.getUser(2)
	assert.Equal(t, 200, code)
	assert.JSONEq(t, externalUserJSON(2, "ops-final", true), body)
	assert.Equal(t, 200, s.loginStatus("ops-final", "new"))
	assert.Equal(t, 401, s.loginStatus("ops-final", "old"))

	// A non-admin gets the same changes and stays a non-admin.
	code, body = s.updateUser(3, contentTypeJSON, `{"name": "tom-renamed", "pass": "new"}`)
	assert.Equal(t, 200, code)
	assert.JSONEq(t, externalUserJSON(3, "tom-renamed", false), body)
	code, body = s.getUser(3)
	assert.Equal(t, 200, code)
	assert.JSONEq(t, externalUserJSON(3, "tom-renamed", false), body)
	assert.Equal(t, 200, s.loginStatus("tom-renamed", "new"))
	assert.Equal(t, 401, s.loginStatus("tom-renamed", "old"))
}

func (s *IntegrationSuite) Test_AC2_UpdateUser_JSONNullAdmin_KeepsStatus() {
	t := s.T()
	s.createUserWithPassword(2, "ops", "old", true)
	s.createUserWithPassword(3, "tom", "old", false)

	code, body := s.updateUser(2, contentTypeJSON, `{"name": "ops-renamed", "pass": "new", "admin": null}`)
	require.Equal(t, 200, code, body)
	require.JSONEq(t, externalUserJSON(2, "ops-renamed", true), body)
	code, body = s.getUser(2)
	assert.Equal(t, 200, code)
	assert.JSONEq(t, externalUserJSON(2, "ops-renamed", true), body)
	assert.Equal(t, 200, s.loginStatus("ops-renamed", "new"))

	code, body = s.updateUser(3, contentTypeJSON, `{"name": "tom-renamed", "pass": "new", "admin": null}`)
	assert.Equal(t, 200, code)
	assert.JSONEq(t, externalUserJSON(3, "tom-renamed", false), body)
	code, body = s.getUser(3)
	assert.Equal(t, 200, code)
	assert.JSONEq(t, externalUserJSON(3, "tom-renamed", false), body)
	assert.Equal(t, 200, s.loginStatus("tom-renamed", "new"))
}

func (s *IntegrationSuite) Test_AC3_UpdateUser_FormWithoutAdmin_KeepsStatus() {
	t := s.T()
	s.createUserWithPassword(2, "ops", "old", true)
	s.createUserWithPassword(3, "tom", "old", false)

	code, body := s.updateUser(2, contentTypeForm, "name=ops-renamed&pass=new")
	require.Equal(t, 200, code, body)
	require.JSONEq(t, externalUserJSON(2, "ops-renamed", true), body)
	code, body = s.getUser(2)
	assert.Equal(t, 200, code)
	assert.JSONEq(t, externalUserJSON(2, "ops-renamed", true), body)
	assert.Equal(t, 200, s.loginStatus("ops-renamed", "new"))

	code, body = s.updateUser(3, contentTypeForm, "name=tom-renamed&pass=new")
	assert.Equal(t, 200, code)
	assert.JSONEq(t, externalUserJSON(3, "tom-renamed", false), body)
	code, body = s.getUser(3)
	assert.Equal(t, 200, code)
	assert.JSONEq(t, externalUserJSON(3, "tom-renamed", false), body)
	assert.Equal(t, 200, s.loginStatus("tom-renamed", "new"))
}

func (s *IntegrationSuite) Test_AC4_UpdateLastAdmin_WithoutAdmin_Succeeds() {
	t := s.T()
	// The default user "admin" with the password "pw" is the only admin.
	s.createUserWithPassword(2, "tom", "old", false)

	code, body := s.request("POST", "user/1", "admin", "pw", contentTypeJSON, `{"name": "root"}`)
	require.Equal(t, 200, code, body)
	assert.JSONEq(t, externalUserJSON(1, "root", true), body)

	code, body = s.request("POST", "user/1", "root", "pw", contentTypeJSON, `{"name": "boss", "pass": "new"}`)
	assert.Equal(t, 200, code)
	assert.JSONEq(t, externalUserJSON(1, "boss", true), body)
	assert.Equal(t, 401, s.loginStatus("boss", "pw"))

	// Reading a user needs admin access, so this also shows that the access still works.
	code, body = s.request("GET", "user/1", "boss", "new", contentTypeJSON, "")
	assert.Equal(t, 200, code)
	assert.JSONEq(t, externalUserJSON(1, "boss", true), body)
}

func (s *IntegrationSuite) Test_AC5_UpdateUser_JSONExplicitAdmin_ChangesStatus() {
	t := s.T()
	s.createUserWithPassword(2, "ops", "old", true)

	// Only an explicit value changes the status, so leaving it out comes first.
	code, body := s.updateUser(2, contentTypeJSON, `{"name": "ops"}`)
	require.Equal(t, 200, code, body)
	require.JSONEq(t, externalUserJSON(2, "ops", true), body)

	code, body = s.updateUser(2, contentTypeJSON, `{"name": "ops", "admin": false}`)
	assert.Equal(t, 200, code)
	assert.JSONEq(t, externalUserJSON(2, "ops", false), body)
	_, body = s.getUser(2)
	assert.JSONEq(t, externalUserJSON(2, "ops", false), body)
	// The login still works, but admin requests are refused.
	assert.Equal(t, 200, s.loginStatus("ops", "old"))
	assert.Equal(t, 403, s.adminRequestStatus("ops", "old"))

	code, body = s.updateUser(2, contentTypeJSON, `{"name": "ops", "admin": true}`)
	assert.Equal(t, 200, code)
	assert.JSONEq(t, externalUserJSON(2, "ops", true), body)
	_, body = s.getUser(2)
	assert.JSONEq(t, externalUserJSON(2, "ops", true), body)
	assert.Equal(t, 200, s.adminRequestStatus("ops", "old"))
}

func (s *IntegrationSuite) Test_AC5_UpdateUser_FormExplicitAdmin_ChangesStatus() {
	t := s.T()
	s.createUserWithPassword(2, "ops", "old", true)

	// Only an explicit value changes the status, so leaving it out comes first.
	code, body := s.updateUser(2, contentTypeForm, "name=ops")
	require.Equal(t, 200, code, body)
	require.JSONEq(t, externalUserJSON(2, "ops", true), body)

	code, body = s.updateUser(2, contentTypeForm, "name=ops&admin=false")
	assert.Equal(t, 200, code)
	assert.JSONEq(t, externalUserJSON(2, "ops", false), body)
	_, body = s.getUser(2)
	assert.JSONEq(t, externalUserJSON(2, "ops", false), body)
	// The login still works, but admin requests are refused.
	assert.Equal(t, 200, s.loginStatus("ops", "old"))
	assert.Equal(t, 403, s.adminRequestStatus("ops", "old"))

	code, body = s.updateUser(2, contentTypeForm, "name=ops&admin=true")
	assert.Equal(t, 200, code)
	assert.JSONEq(t, externalUserJSON(2, "ops", true), body)
	_, body = s.getUser(2)
	assert.JSONEq(t, externalUserJSON(2, "ops", true), body)
	assert.Equal(t, 200, s.adminRequestStatus("ops", "old"))
}

func (s *IntegrationSuite) Test_AC6_UpdateLastAdmin_ExplicitFalse_Expect400() {
	t := s.T()
	s.createUserWithPassword(2, "tom", "old", false)

	// The last admin can be updated without admin, but not with an explicit false.
	code, body := s.updateUser(1, contentTypeJSON, `{"name": "admin"}`)
	require.Equal(t, 200, code, body)

	code, body = s.updateUser(1, contentTypeJSON, `{"name": "renamed", "pass": "new", "admin": false}`)
	assert.Equal(t, 400, code)
	assert.JSONEq(t, lastAdminJSON, body)

	code, body = s.updateUser(1, contentTypeForm, "name=renamed&pass=new&admin=false")
	assert.Equal(t, 400, code)
	assert.JSONEq(t, lastAdminJSON, body)

	// The old name and password still work and the user is still an admin.
	code, body = s.getUser(1)
	assert.Equal(t, 200, code)
	assert.JSONEq(t, externalUserJSON(1, "admin", true), body)
	assert.Equal(t, 401, s.loginStatus("admin", "new"))
}

func (s *IntegrationSuite) Test_AC7_Swagger_AdminIsOptionalForUpdate() {
	t := s.T()
	code, body := s.request("GET", "swagger", "admin", "pw", contentTypeJSON, "")
	require.Equal(t, 200, code)

	var spec struct {
		Definitions map[string]struct {
			Required   []string `json:"required"`
			Properties map[string]struct {
				Type        string `json:"type"`
				Description string `json:"description"`
			} `json:"properties"`
		} `json:"definitions"`
	}
	require.NoError(t, json.Unmarshal([]byte(body), &spec))

	update := spec.Definitions["UpdateUserExternal"]
	assert.NotContains(t, update.Required, "admin")
	assert.Contains(t, update.Required, "name")
	assert.Equal(t, "boolean", update.Properties["admin"].Type)
	// The generator may wrap the comment, so compare with single spaces.
	description := strings.Join(strings.Fields(update.Properties["admin"].Description), " ")
	assert.Contains(t, description, "Omit to keep the current status.")

	assert.Contains(t, spec.Definitions["CreateUserExternal"].Required, "admin")
}

func (s *IntegrationSuite) createUserWithPassword(id uint, name, pass string, admin bool) {
	hash, err := password.CreatePassword(pass, 5)
	require.NoError(s.T(), err)
	require.NoError(s.T(), s.db.CreateUser(&model.User{ID: id, Name: name, Pass: hash, Admin: admin}))
}

// updateUser sends the update as the default admin.
func (s *IntegrationSuite) updateUser(id uint, contentType, body string) (int, string) {
	return s.request("POST", fmt.Sprintf("user/%d", id), "admin", "pw", contentType, body)
}

// getUser reads the user as the default admin.
func (s *IntegrationSuite) getUser(id uint) (int, string) {
	return s.request("GET", fmt.Sprintf("user/%d", id), "admin", "pw", contentTypeJSON, "")
}

// loginStatus returns 200 if the credentials are valid and 401 otherwise.
func (s *IntegrationSuite) loginStatus(name, pass string) int {
	code, _ := s.request("GET", "current/user", name, pass, contentTypeJSON, "")
	return code
}

// adminRequestStatus lists all users, which only admins may do. It returns 403 for a valid login without admin access.
func (s *IntegrationSuite) adminRequestStatus(name, pass string) int {
	code, _ := s.request("GET", "user", name, pass, contentTypeJSON, "")
	return code
}

func (s *IntegrationSuite) request(method, path, name, pass, contentType, body string) (int, string) {
	req, err := http.NewRequest(method, fmt.Sprintf("%s/%s", s.server.URL, path), strings.NewReader(body))
	require.NoError(s.T(), err)
	req.Header.Set("Content-Type", contentType)
	req.SetBasicAuth(name, pass)

	res, err := client.Do(req)
	require.NoError(s.T(), err)
	defer res.Body.Close()
	content, err := io.ReadAll(res.Body)
	require.NoError(s.T(), err)
	return res.StatusCode, string(content)
}

func externalUserJSON(id uint, name string, admin bool) string {
	return fmt.Sprintf(`{"id": %d, "name": %q, "admin": %t, "createdAt": "2020-01-01T00:00:00Z"}`, id, name, admin)
}
