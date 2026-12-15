package router

import (
	"encoding/json"
	"fmt"

	"github.com/gotify/server/v3/auth/password"
	"github.com/gotify/server/v3/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The suite's database starts with one user: the admin "admin" (id 1) with the password "pw".

func (s *IntegrationSuite) Test_AC1_UpdateUser_OmittedAdmin_KeepsAdmin() {
	s.createUserWithPassword(2, "ops", "old", true)

	code, body := s.updateUser(2, "application/json", `{"name": "ops-renamed"}`)

	require.Equal(s.T(), 200, code)
	assert.Equal(s.T(), true, body["admin"])
	assert.Equal(s.T(), "ops-renamed", body["name"])
	stored := s.storedUser(2)
	assert.True(s.T(), stored.Admin)
	assert.Equal(s.T(), "ops-renamed", stored.Name)
	assert.True(s.T(), password.ComparePassword(stored.Pass, []byte("old")))
}

func (s *IntegrationSuite) Test_AC1_UpdateUser_OmittedAdminWithPass_KeepsAdminAndChangesPassword() {
	s.createUserWithPassword(2, "ops", "old", true)

	code, body := s.updateUser(2, "application/json", `{"name": "ops-renamed", "pass": "new"}`)

	require.Equal(s.T(), 200, code)
	assert.Equal(s.T(), true, body["admin"])
	assert.Equal(s.T(), "ops-renamed", body["name"])
	stored := s.storedUser(2)
	assert.True(s.T(), stored.Admin)
	assert.Equal(s.T(), "ops-renamed", stored.Name)
	assert.True(s.T(), password.ComparePassword(stored.Pass, []byte("new")))
}

func (s *IntegrationSuite) Test_AC1_UpdateUser_OmittedAdminInForm_KeepsAdmin() {
	s.createUserWithPassword(2, "ops", "old", true)

	code, body := s.updateUser(2, "application/x-www-form-urlencoded", "name=ops-renamed&pass=new")

	require.Equal(s.T(), 200, code)
	assert.Equal(s.T(), true, body["admin"])
	assert.Equal(s.T(), "ops-renamed", body["name"])
	stored := s.storedUser(2)
	assert.True(s.T(), stored.Admin)
	assert.Equal(s.T(), "ops-renamed", stored.Name)
	assert.True(s.T(), password.ComparePassword(stored.Pass, []byte("new")))
}

// The admin gets the same kind of request, so the non-admin's status must come from the
// stored user and not from a fixed default.
func (s *IntegrationSuite) Test_AC2_UpdateUser_OmittedAdmin_KeepsNonAdmin() {
	s.createUserWithPassword(2, "guest", "old", false)
	s.createUserWithPassword(3, "ops", "old", true)

	code, body := s.updateUser(2, "application/json", `{"name": "guest-renamed"}`)

	require.Equal(s.T(), 200, code)
	assert.Equal(s.T(), false, body["admin"])
	stored := s.storedUser(2)
	assert.False(s.T(), stored.Admin)
	assert.Equal(s.T(), "guest-renamed", stored.Name)

	code, body = s.updateUser(3, "application/json", `{"name": "ops-renamed"}`)

	require.Equal(s.T(), 200, code)
	assert.Equal(s.T(), true, body["admin"], "the status must come from the stored user")
}

func (s *IntegrationSuite) Test_AC3_UpdateUser_NullAdmin_KeepsStatus() {
	s.createUserWithPassword(2, "ops", "old", true)
	s.createUserWithPassword(3, "guest", "old", false)

	code, body := s.updateUser(2, "application/json", `{"name": "ops-renamed", "admin": null}`)

	require.Equal(s.T(), 200, code)
	assert.Equal(s.T(), true, body["admin"])
	stored := s.storedUser(2)
	assert.True(s.T(), stored.Admin)
	assert.Equal(s.T(), "ops-renamed", stored.Name)

	code, body = s.updateUser(3, "application/json", `{"name": "guest-renamed", "admin": null}`)

	require.Equal(s.T(), 200, code)
	assert.Equal(s.T(), false, body["admin"])
	stored = s.storedUser(3)
	assert.False(s.T(), stored.Admin)
	assert.Equal(s.T(), "guest-renamed", stored.Name)
}

// The last request leaves admin out, so the test also proves that an explicit grant lasts.
func (s *IntegrationSuite) Test_AC4_UpdateUser_ExplicitAdmin_GrantsAndRemoves() {
	s.createUserWithPassword(2, "guest", "old", false)
	s.createUserWithPassword(3, "ops", "old", true)

	code, body := s.updateUser(2, "application/json", `{"name": "guest", "admin": true}`)

	require.Equal(s.T(), 200, code)
	assert.Equal(s.T(), true, body["admin"])
	assert.True(s.T(), s.storedUser(2).Admin)

	code, body = s.updateUser(3, "application/json", `{"name": "ops", "admin": false}`)

	require.Equal(s.T(), 200, code)
	assert.Equal(s.T(), false, body["admin"])
	assert.False(s.T(), s.storedUser(3).Admin)

	code, body = s.updateUser(2, "application/json", `{"name": "guest-renamed"}`)

	require.Equal(s.T(), 200, code)
	assert.Equal(s.T(), true, body["admin"], "a granted admin status must survive an update without admin")
	assert.True(s.T(), s.storedUser(2).Admin)
}

func (s *IntegrationSuite) Test_AC5_UpdateUser_LastAdminOmittedAdmin_Succeeds() {
	s.createUserWithPassword(2, "guest", "old", false)

	code, body := s.updateUser(1, "application/json", `{"name": "root", "pass": "new"}`)

	require.Equal(s.T(), 200, code)
	assert.Equal(s.T(), true, body["admin"])
	stored := s.storedUser(1)
	assert.True(s.T(), stored.Admin)
	assert.Equal(s.T(), "root", stored.Name)
	assert.True(s.T(), password.ComparePassword(stored.Pass, []byte("new")))
}

// The last request leaves admin out, so the test also proves that only an explicit false is rejected.
func (s *IntegrationSuite) Test_AC6_UpdateUser_LastAdminExplicitFalse_IsRejected() {
	s.createUserWithPassword(2, "guest", "old", false)

	code, body := s.updateUser(1, "application/json", `{"name": "root", "pass": "new", "admin": false}`)

	require.Equal(s.T(), 400, code)
	assert.Equal(s.T(), "cannot delete last admin", body["errorDescription"])
	stored := s.storedUser(1)
	assert.True(s.T(), stored.Admin)
	assert.Equal(s.T(), "admin", stored.Name)
	assert.True(s.T(), password.ComparePassword(stored.Pass, []byte("pw")))

	code, _ = s.updateUser(1, "application/json", `{"name": "root", "pass": "new"}`)

	assert.Equal(s.T(), 200, code, "only an explicit false may trigger the last admin error")
}

func (s *IntegrationSuite) Test_AC7_Swagger_UpdateUserAdminIsOptional() {
	res, err := client.Do(s.newRequest("GET", "swagger", ""))
	require.NoError(s.T(), err)
	defer res.Body.Close()
	require.Equal(s.T(), 200, res.StatusCode)

	var spec struct {
		Definitions map[string]struct {
			Required   []string `json:"required"`
			Properties map[string]struct {
				Type        string `json:"type"`
				Description string `json:"description"`
			} `json:"properties"`
		} `json:"definitions"`
	}
	require.NoError(s.T(), json.NewDecoder(res.Body).Decode(&spec))

	update := spec.Definitions["UpdateUserExternal"]
	assert.NotContains(s.T(), update.Required, "admin")
	assert.Contains(s.T(), update.Required, "name")

	admin := update.Properties["admin"]
	assert.Equal(s.T(), "boolean", admin.Type)
	// The ticket fixes the meaning of the description, not its wording.
	assert.Regexp(s.T(), `(?i)\b(omit\w*|leav\w*|left|absent|missing|without|unset|not (set|sent|given|provided|specified|present|included)|null|empty)\b`, admin.Description)
	assert.Regexp(s.T(), `(?i)\b(keep\w*|kept|current\w*|unchanged|not changed?|retain\w*|preserv\w*|existing|stays?|remains?)\b`, admin.Description)

	assert.Contains(s.T(), spec.Definitions["CreateUserExternal"].Required, "admin")
	assert.Contains(s.T(), spec.Definitions["User"].Required, "admin")
}

func (s *IntegrationSuite) createUserWithPassword(id uint, name, pass string, admin bool) {
	pw, err := password.CreatePassword(pass, 5)
	require.NoError(s.T(), err)
	require.NoError(s.T(), s.db.CreateUser(&model.User{ID: id, Name: name, Pass: pw, Admin: admin}))
}

// updateUser sends the update as the default admin and returns the status code and the decoded body.
func (s *IntegrationSuite) updateUser(id uint, contentType, body string) (int, map[string]any) {
	req := s.newRequest("POST", fmt.Sprintf("user/%d", id), body)
	req.Header.Set("Content-Type", contentType)
	req.SetBasicAuth("admin", "pw")
	res, err := client.Do(req)
	require.NoError(s.T(), err)
	defer res.Body.Close()

	var decoded map[string]any
	require.NoError(s.T(), json.NewDecoder(res.Body).Decode(&decoded))
	return res.StatusCode, decoded
}

func (s *IntegrationSuite) storedUser(id uint) *model.User {
	user, err := s.db.GetUserByID(id)
	require.NoError(s.T(), err)
	require.NotNil(s.T(), user)
	return user
}
