package router

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"

	"github.com/gotify/server/v3/auth/password"
	"github.com/gotify/server/v3/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	jsonContent     = "application/json"
	formContent     = "application/x-www-form-urlencoded"
	lastAdminError  = `{"error":"Bad Request", "errorCode":400, "errorDescription":"cannot delete last admin"}`
	defaultAdmin    = "admin"
	defaultPassword = "pw"
)

func (s *IntegrationSuite) Test_AC1_RenameWithoutAdminKeepsAdminStatus() {
	s.addUser(2, "ops", "old", true)
	s.addUser(3, "guest", "old", false)

	status, body := s.updateUser(2, defaultAdmin, defaultPassword, jsonContent, `{"name": "ops-renamed"}`)
	assert.Equal(s.T(), 200, status)
	assert.JSONEq(s.T(), userJSON(2, "ops-renamed", true), body)
	assert.JSONEq(s.T(), userJSON(2, "ops-renamed", true), s.readUser(2, defaultAdmin, defaultPassword))
	assert.Equal(s.T(), 200, s.loginStatus("ops-renamed", "old"))

	status, body = s.updateUser(3, defaultAdmin, defaultPassword, jsonContent, `{"name": "guest-renamed"}`)
	assert.Equal(s.T(), 200, status)
	assert.JSONEq(s.T(), userJSON(3, "guest-renamed", false), body)
	assert.JSONEq(s.T(), userJSON(3, "guest-renamed", false), s.readUser(3, defaultAdmin, defaultPassword))
	assert.Equal(s.T(), 200, s.loginStatus("guest-renamed", "old"))
}

func (s *IntegrationSuite) Test_AC1_PasswordChangeWithoutAdminKeepsAdminStatus() {
	s.addUser(2, "ops", "old", true)
	s.addUser(3, "guest", "old", false)

	status, body := s.updateUser(2, defaultAdmin, defaultPassword, jsonContent, `{"name": "ops", "pass": "new"}`)
	assert.Equal(s.T(), 200, status)
	assert.JSONEq(s.T(), userJSON(2, "ops", true), body)
	assert.JSONEq(s.T(), userJSON(2, "ops", true), s.readUser(2, defaultAdmin, defaultPassword))
	assert.Equal(s.T(), 200, s.loginStatus("ops", "new"))
	assert.Equal(s.T(), 401, s.loginStatus("ops", "old"))

	status, body = s.updateUser(3, defaultAdmin, defaultPassword, jsonContent, `{"name": "guest", "pass": "new"}`)
	assert.Equal(s.T(), 200, status)
	assert.JSONEq(s.T(), userJSON(3, "guest", false), body)
	assert.JSONEq(s.T(), userJSON(3, "guest", false), s.readUser(3, defaultAdmin, defaultPassword))
	assert.Equal(s.T(), 200, s.loginStatus("guest", "new"))
	assert.Equal(s.T(), 401, s.loginStatus("guest", "old"))
}

func (s *IntegrationSuite) Test_AC2_NullAdminKeepsAdminStatus() {
	s.addUser(2, "ops", "old", true)
	s.addUser(3, "guest", "old", false)

	status, body := s.updateUser(2, defaultAdmin, defaultPassword, jsonContent, `{"name": "ops-renamed", "admin": null}`)
	assert.Equal(s.T(), 200, status)
	assert.JSONEq(s.T(), userJSON(2, "ops-renamed", true), body)
	assert.JSONEq(s.T(), userJSON(2, "ops-renamed", true), s.readUser(2, defaultAdmin, defaultPassword))

	status, body = s.updateUser(3, defaultAdmin, defaultPassword, jsonContent, `{"name": "guest-renamed", "admin": null}`)
	assert.Equal(s.T(), 200, status)
	assert.JSONEq(s.T(), userJSON(3, "guest-renamed", false), body)
	assert.JSONEq(s.T(), userJSON(3, "guest-renamed", false), s.readUser(3, defaultAdmin, defaultPassword))
}

func (s *IntegrationSuite) Test_AC3_FormWithoutAdminKeepsAdminStatus() {
	s.addUser(2, "ops", "old", true)
	s.addUser(3, "guest", "old", false)

	status, body := s.updateUser(2, defaultAdmin, defaultPassword, formContent, "name=ops-renamed")
	assert.Equal(s.T(), 200, status)
	assert.JSONEq(s.T(), userJSON(2, "ops-renamed", true), body)
	assert.JSONEq(s.T(), userJSON(2, "ops-renamed", true), s.readUser(2, defaultAdmin, defaultPassword))

	status, body = s.updateUser(3, defaultAdmin, defaultPassword, formContent, "name=guest-renamed")
	assert.Equal(s.T(), 200, status)
	assert.JSONEq(s.T(), userJSON(3, "guest-renamed", false), body)
	assert.JSONEq(s.T(), userJSON(3, "guest-renamed", false), s.readUser(3, defaultAdmin, defaultPassword))
}

func (s *IntegrationSuite) Test_AC4_LastAdminCanBeRenamedWithoutAdminValue() {
	s.addUser(2, "guest", "old", false)

	// Each request signs in with the name saved by the one before it.
	status, body := s.updateUser(1, defaultAdmin, defaultPassword, jsonContent, `{"name": "boss"}`)
	assert.Equal(s.T(), 200, status)
	assert.JSONEq(s.T(), userJSON(1, "boss", true), body)
	assert.JSONEq(s.T(), userJSON(1, "boss", true), s.readUser(1, "boss", defaultPassword))

	status, body = s.updateUser(1, "boss", defaultPassword, jsonContent, `{"name": "boss-null", "admin": null}`)
	assert.Equal(s.T(), 200, status)
	assert.JSONEq(s.T(), userJSON(1, "boss-null", true), body)
	assert.JSONEq(s.T(), userJSON(1, "boss-null", true), s.readUser(1, "boss-null", defaultPassword))

	status, body = s.updateUser(1, "boss-null", defaultPassword, formContent, "name=boss-form")
	assert.Equal(s.T(), 200, status)
	assert.JSONEq(s.T(), userJSON(1, "boss-form", true), body)
	assert.JSONEq(s.T(), userJSON(1, "boss-form", true), s.readUser(1, "boss-form", defaultPassword))
}

func (s *IntegrationSuite) Test_AC4_LastAdminCanChangeNameAndPasswordWithoutAdminValue() {
	status, body := s.updateUser(1, defaultAdmin, defaultPassword, jsonContent, `{"name": "boss", "pass": "new"}`)
	assert.Equal(s.T(), 200, status)
	assert.JSONEq(s.T(), userJSON(1, "boss", true), body)
	assert.JSONEq(s.T(), userJSON(1, "boss", true), s.readUser(1, "boss", "new"))
	assert.Equal(s.T(), 401, s.loginStatus("boss", defaultPassword))
}

// An explicit admin value changes the status, and that choice lasts until the next explicit value.
func (s *IntegrationSuite) Test_AC5_ExplicitAdminChangesStatusUntilNextExplicitValue() {
	s.addUser(2, "guest", "old", false)

	for _, request := range []struct{ contentType, promote, rename, demote string }{
		{jsonContent, `{"name": "guest", "admin": true}`, `{"name": "renamed"}`, `{"name": "guest", "admin": false}`},
		{formContent, "name=guest&admin=true", "name=renamed", "name=guest&admin=false"},
	} {
		status, body := s.updateUser(2, defaultAdmin, defaultPassword, request.contentType, request.promote)
		assert.Equal(s.T(), 200, status)
		assert.JSONEq(s.T(), userJSON(2, "guest", true), body)
		assert.JSONEq(s.T(), userJSON(2, "guest", true), s.readUser(2, defaultAdmin, defaultPassword))

		status, body = s.updateUser(2, defaultAdmin, defaultPassword, request.contentType, request.rename)
		assert.Equal(s.T(), 200, status)
		assert.JSONEq(s.T(), userJSON(2, "renamed", true), body, "granted admin access must survive an update without admin")

		status, body = s.updateUser(2, defaultAdmin, defaultPassword, request.contentType, request.demote)
		assert.Equal(s.T(), 200, status)
		assert.JSONEq(s.T(), userJSON(2, "guest", false), body)
		assert.JSONEq(s.T(), userJSON(2, "guest", false), s.readUser(2, defaultAdmin, defaultPassword))
	}
}

// Only an explicit false is refused for the last admin. The same update without admin is accepted.
func (s *IntegrationSuite) Test_AC6_LastAdminIsRefusedOnlyForExplicitFalse() {
	s.addUser(2, "guest", "old", false)

	status, body := s.updateUser(1, defaultAdmin, defaultPassword, jsonContent, `{"name": "admin"}`)
	assert.Equal(s.T(), 200, status, "an update without admin must not be treated as admin false")
	assert.JSONEq(s.T(), userJSON(1, "admin", true), body)

	for _, request := range []struct{ contentType, demote string }{
		{jsonContent, `{"name": "demoted", "pass": "new", "admin": false}`},
		{formContent, "name=demoted&pass=new&admin=false"},
	} {
		status, body = s.updateUser(1, defaultAdmin, defaultPassword, request.contentType, request.demote)
		assert.Equal(s.T(), 400, status)
		assert.JSONEq(s.T(), lastAdminError, body)
		// Reading with the old credentials also shows that the old password still works.
		assert.JSONEq(s.T(), userJSON(1, "admin", true), s.readUser(1, defaultAdmin, defaultPassword))
		assert.Equal(s.T(), 401, s.loginStatus(defaultAdmin, "new"))
	}
}

func (s *IntegrationSuite) Test_AC7_SwaggerShowsAdminAsOptionalForUpdatesOnly() {
	status, body := s.send(s.newRequest("GET", "swagger", ""))
	require.Equal(s.T(), 200, status)

	var spec struct {
		Definitions map[string]struct {
			Required   []string `json:"required"`
			Properties map[string]struct {
				Type        string `json:"type"`
				Description string `json:"description"`
			} `json:"properties"`
		} `json:"definitions"`
	}
	require.NoError(s.T(), json.Unmarshal([]byte(body), &spec))

	update := spec.Definitions["UpdateUserExternal"]
	assert.Contains(s.T(), update.Required, "name")
	assert.NotContains(s.T(), update.Required, "admin")
	assert.Equal(s.T(), "boolean", update.Properties["admin"].Type)
	// The ticket fixes the meaning of the description, not its wording.
	assert.Regexp(s.T(), `(?is)\b(leav\w*|left|omit\w*|absent|missing|without|not (set|sent|given|provided)|unset|empty)\b`, update.Properties["admin"].Description)
	assert.Regexp(s.T(), `(?is)\b(keep\w*|kept|retain\w*|preserv\w*|unchanged)\b`, update.Properties["admin"].Description)

	assert.Contains(s.T(), spec.Definitions["CreateUserExternal"].Required, "admin")
	assert.Contains(s.T(), spec.Definitions["User"].Required, "admin")
}

func (s *IntegrationSuite) addUser(id uint, name, pass string, admin bool) {
	hash, err := password.CreatePassword(pass, 5)
	require.NoError(s.T(), err)
	require.NoError(s.T(), s.db.CreateUser(&model.User{ID: id, Name: name, Pass: hash, Admin: admin}))
}

func (s *IntegrationSuite) updateUser(id uint, login, pass, contentType, body string) (int, string) {
	req := s.newRequest("POST", fmt.Sprintf("user/%d", id), body)
	req.Header.Set("Content-Type", contentType)
	req.SetBasicAuth(login, pass)
	return s.send(req)
}

func (s *IntegrationSuite) readUser(id uint, login, pass string) string {
	req := s.newRequest("GET", fmt.Sprintf("user/%d", id), "")
	req.SetBasicAuth(login, pass)
	_, body := s.send(req)
	return body
}

func (s *IntegrationSuite) loginStatus(login, pass string) int {
	req := s.newRequest("GET", "current/user", "")
	req.SetBasicAuth(login, pass)
	status, _ := s.send(req)
	return status
}

func (s *IntegrationSuite) send(req *http.Request) (int, string) {
	res, err := client.Do(req)
	require.NoError(s.T(), err)
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	require.NoError(s.T(), err)
	return res.StatusCode, string(body)
}

func userJSON(id uint, name string, admin bool) string {
	return fmt.Sprintf(`{"id": %d, "name": %q, "admin": %t, "createdAt": "2020-01-01T00:00:00Z"}`, id, name, admin)
}
