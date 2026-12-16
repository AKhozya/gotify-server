package router

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/gotify/server/v3/auth/password"
	"github.com/gotify/server/v3/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	jsonBody = "application/json"
	formBody = "application/x-www-form-urlencoded"
)

func (s *IntegrationSuite) Test_AC1_UpdateNameAndPasswordWithoutAdmin_KeepsAdmin() {
	s.loginDefaultAdmin()
	s.createUser(2, "nico", true)

	code, body := s.updateUser(2, jsonBody, `{"name": "tom", "pass": "new"}`)

	require.Equal(s.T(), 200, code)
	assert.Equal(s.T(), "tom", body["name"])
	assert.Equal(s.T(), true, body["admin"], "the response must keep the admin status")
	stored := s.storedUser(2)
	assert.Equal(s.T(), "tom", stored.Name)
	assert.True(s.T(), stored.Admin, "the stored user must still be an admin")
	assert.True(s.T(), password.ComparePassword(stored.Pass, []byte("new")))
}

func (s *IntegrationSuite) Test_AC1_UpdateOnlyName_KeepsAdminAndPassword() {
	s.loginDefaultAdmin()
	s.createUser(2, "nico", true)

	code, body := s.updateUser(2, jsonBody, `{"name": "tom"}`)

	require.Equal(s.T(), 200, code)
	assert.Equal(s.T(), "tom", body["name"])
	assert.Equal(s.T(), true, body["admin"], "the response must keep the admin status")
	stored := s.storedUser(2)
	assert.Equal(s.T(), "tom", stored.Name)
	assert.True(s.T(), stored.Admin, "the stored user must still be an admin")
	assert.True(s.T(), password.ComparePassword(stored.Pass, []byte("old")))
}

// The same request keeps a non-admin a non-admin and an admin an admin.
func (s *IntegrationSuite) Test_AC2_UpdateWithoutAdmin_KeepsEachUsersOwnStatus() {
	s.loginDefaultAdmin()
	s.createUser(2, "normal", false)
	s.createUser(3, "boss", true)

	code, body := s.updateUser(2, jsonBody, `{"name": "renamed-normal"}`)
	require.Equal(s.T(), 200, code)
	assert.Equal(s.T(), "renamed-normal", body["name"])
	assert.Equal(s.T(), false, body["admin"], "a non-admin must not become an admin")
	stored := s.storedUser(2)
	assert.Equal(s.T(), "renamed-normal", stored.Name)
	assert.False(s.T(), stored.Admin, "the stored non-admin must not become an admin")

	code, body = s.updateUser(3, jsonBody, `{"name": "renamed-boss"}`)
	require.Equal(s.T(), 200, code)
	assert.Equal(s.T(), true, body["admin"], "an admin must stay an admin")
	assert.True(s.T(), s.storedUser(3).Admin, "the stored admin must stay an admin")
}

func (s *IntegrationSuite) Test_AC3_UpdateWithNullAdmin_KeepsStatus() {
	s.loginDefaultAdmin()
	s.createUser(2, "boss", true)
	s.createUser(3, "normal", false)

	code, body := s.updateUser(2, jsonBody, `{"name": "renamed-boss", "admin": null}`)
	require.Equal(s.T(), 200, code)
	assert.Equal(s.T(), true, body["admin"], "null must keep an admin an admin")
	assert.True(s.T(), s.storedUser(2).Admin, "null must keep the stored admin an admin")

	code, body = s.updateUser(3, jsonBody, `{"name": "renamed-normal", "admin": null}`)
	require.Equal(s.T(), 200, code)
	assert.Equal(s.T(), false, body["admin"], "null must keep a non-admin a non-admin")
	assert.False(s.T(), s.storedUser(3).Admin, "null must keep the stored non-admin a non-admin")
}

func (s *IntegrationSuite) Test_AC4_UpdateWithFormWithoutAdmin_KeepsStatus() {
	s.loginDefaultAdmin()
	s.createUser(2, "boss", true)
	s.createUser(3, "normal", false)

	code, body := s.updateUser(2, formBody, "name=renamed-boss")
	require.Equal(s.T(), 200, code)
	assert.Equal(s.T(), "renamed-boss", body["name"])
	assert.Equal(s.T(), true, body["admin"], "an admin must stay an admin")
	assert.True(s.T(), s.storedUser(2).Admin, "the stored admin must stay an admin")

	code, body = s.updateUser(3, formBody, "name=renamed-normal")
	require.Equal(s.T(), 200, code)
	assert.Equal(s.T(), "renamed-normal", body["name"])
	assert.Equal(s.T(), false, body["admin"], "a non-admin must stay a non-admin")
	assert.False(s.T(), s.storedUser(3).Admin, "the stored non-admin must stay a non-admin")
}

func (s *IntegrationSuite) Test_AC5_OnlyAdmin_CanBeRenamedButNotDemoted() {
	s.loginDefaultAdmin()

	code, body := s.updateUser(1, jsonBody, `{"name": "root"}`)
	require.Equal(s.T(), 200, code, "the only admin can be renamed without sending admin")
	assert.Equal(s.T(), "root", body["name"])
	assert.Equal(s.T(), true, body["admin"])
	renamed := s.storedUser(1)
	assert.Equal(s.T(), "root", renamed.Name)
	assert.True(s.T(), renamed.Admin)

	code, body = s.updateUser(1, jsonBody, `{"name": "demoted", "pass": "new", "admin": false}`)
	assert.Equal(s.T(), 400, code)
	assert.Equal(s.T(), "cannot delete last admin", body["errorDescription"])
	assert.Equal(s.T(), renamed, s.storedUser(1), "a rejected update must not change the stored user")
}

// An explicit value changes the status, and an update without one keeps what was granted.
func (s *IntegrationSuite) Test_AC6_ExplicitAdmin_GrantsAndRemovesAccess() {
	s.loginDefaultAdmin()
	s.createUser(2, "nico", false)

	code, body := s.updateUser(2, jsonBody, `{"name": "nico", "admin": true}`)
	require.Equal(s.T(), 200, code)
	assert.Equal(s.T(), true, body["admin"])
	assert.True(s.T(), s.storedUser(2).Admin)

	code, body = s.updateUser(2, jsonBody, `{"name": "tom"}`)
	require.Equal(s.T(), 200, code)
	assert.Equal(s.T(), true, body["admin"], "the granted access must survive an update without admin")
	assert.True(s.T(), s.storedUser(2).Admin, "the granted access must stay stored")

	code, body = s.updateUser(2, jsonBody, `{"name": "tom", "admin": false}`)
	require.Equal(s.T(), 200, code)
	assert.Equal(s.T(), false, body["admin"])
	assert.False(s.T(), s.storedUser(2).Admin)
}

func (s *IntegrationSuite) Test_AC7_Swagger_ShowsAdminAsOptionalForUpdates() {
	res, err := client.Do(s.newRequest("GET", "swagger", ""))
	require.NoError(s.T(), err)
	defer res.Body.Close()
	require.Equal(s.T(), 200, res.StatusCode)

	var spec struct {
		Definitions map[string]struct {
			Required   []string `json:"required"`
			Properties map[string]struct {
				Description string `json:"description"`
			} `json:"properties"`
		} `json:"definitions"`
	}
	require.NoError(s.T(), json.NewDecoder(res.Body).Decode(&spec))

	update := spec.Definitions["UpdateUserExternal"]
	assert.Contains(s.T(), update.Required, "name")
	assert.NotContains(s.T(), update.Required, "admin")
	assert.Equal(s.T(), "If the user is an administrator. Omit to keep the current status.", update.Properties["admin"].Description)
	assert.Contains(s.T(), spec.Definitions["CreateUserExternal"].Required, "admin")
	assert.Contains(s.T(), spec.Definitions["User"].Required, "admin")
}

// loginDefaultAdmin gives the default admin an elevated client, which keeps working after a rename.
func (s *IntegrationSuite) loginDefaultAdmin() {
	future := time.Date(3000, time.January, 1, 0, 0, 0, 0, time.UTC)
	require.NoError(s.T(), s.db.CreateClient(&model.Client{ID: 1, Token: "Cadmin", UserID: 1, ElevatedUntil: &future}))
}

func (s *IntegrationSuite) createUser(id uint, name string, admin bool) {
	pw, err := password.CreatePassword("old", 5)
	require.NoError(s.T(), err)
	require.NoError(s.T(), s.db.CreateUser(&model.User{ID: id, Name: name, Pass: pw, Admin: admin}))
}

func (s *IntegrationSuite) storedUser(id uint) *model.User {
	user, err := s.db.GetUserByID(id)
	require.NoError(s.T(), err)
	require.NotNil(s.T(), user)
	return user
}

func (s *IntegrationSuite) updateUser(id uint, contentType, body string) (int, map[string]any) {
	req := s.newRequest("POST", fmt.Sprintf("user/%d", id), body)
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("X-Gotify-Key", "Cadmin")
	res, err := client.Do(req)
	require.NoError(s.T(), err)
	defer res.Body.Close()

	var parsed map[string]any
	require.NoError(s.T(), json.NewDecoder(res.Body).Decode(&parsed))
	return res.StatusCode, parsed
}
