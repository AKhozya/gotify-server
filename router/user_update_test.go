package router

import (
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/gotify/server/v3/auth/password"
	"github.com/gotify/server/v3/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The default user "admin" (id 1, password "pw") is an administrator and sends the updates.

func (s *IntegrationSuite) Test_AC1_RenameAndNewPasswordWithoutAdminKeepsAdministrator() {
	s.createUserForUpdate(2, "ops", true)

	code, body := s.updateUser(2, "application/json", `{"name": "operations", "pass": "new-secret"}`)

	require.Equal(s.T(), 200, code)
	assert.Equal(s.T(), true, body["admin"])
	assert.Equal(s.T(), "operations", body["name"])

	stored := s.storedUser(2)
	assert.True(s.T(), stored.Admin)
	assert.Equal(s.T(), "operations", stored.Name)

	assert.Equal(s.T(), 200, s.loginStatus("operations", "new-secret"))
	assert.Equal(s.T(), 401, s.loginStatus("operations", "old-secret"))
}

func (s *IntegrationSuite) Test_AC2_RenameWithoutAdminKeepsEachUsersOwnStatus() {
	s.createUserForUpdate(2, "ops", true)
	s.createUserForUpdate(3, "tom", false)

	// The administrator shows that the status is kept, and not just set to a fixed value.
	code, body := s.updateUser(2, "application/json", `{"name": "operations"}`)
	require.Equal(s.T(), 200, code)
	require.Equal(s.T(), true, body["admin"])

	code, body = s.updateUser(3, "application/json", `{"name": "thomas"}`)
	require.Equal(s.T(), 200, code)
	assert.Equal(s.T(), "thomas", body["name"])
	assert.Equal(s.T(), false, body["admin"])

	stored := s.storedUser(3)
	assert.Equal(s.T(), "thomas", stored.Name)
	assert.False(s.T(), stored.Admin)
}

func (s *IntegrationSuite) Test_AC3_NullAdminKeepsCurrentStatus() {
	s.createUserForUpdate(2, "ops", true)
	s.createUserForUpdate(3, "tom", false)

	code, body := s.updateUser(2, "application/json", `{"name": "operations", "admin": null}`)
	require.Equal(s.T(), 200, code)
	assert.Equal(s.T(), true, body["admin"])
	stored := s.storedUser(2)
	assert.True(s.T(), stored.Admin)
	assert.Equal(s.T(), "operations", stored.Name)

	code, body = s.updateUser(3, "application/json", `{"name": "thomas", "admin": null}`)
	require.Equal(s.T(), 200, code)
	assert.Equal(s.T(), false, body["admin"])
	stored = s.storedUser(3)
	assert.False(s.T(), stored.Admin)
	assert.Equal(s.T(), "thomas", stored.Name)
}

func (s *IntegrationSuite) Test_AC4_FormUpdateWithoutAdminKeepsAdministrator() {
	s.createUserForUpdate(2, "ops", true)

	code, body := s.updateUser(2, "application/x-www-form-urlencoded", "name=operations")

	require.Equal(s.T(), 200, code)
	assert.Equal(s.T(), true, body["admin"])
	assert.Equal(s.T(), "operations", body["name"])

	stored := s.storedUser(2)
	assert.True(s.T(), stored.Admin)
	assert.Equal(s.T(), "operations", stored.Name)
}

func (s *IntegrationSuite) Test_AC5_OnlyAdministratorCanBeRenamedWithoutAdmin() {
	s.createUserForUpdate(2, "tom", false)

	code, body := s.updateUser(1, "application/json", `{"name": "root"}`)

	require.Equal(s.T(), 200, code, "the only administrator must be renamed, got %v", body)
	assert.Equal(s.T(), "root", body["name"])
	assert.Equal(s.T(), true, body["admin"])

	stored := s.storedUser(1)
	assert.Equal(s.T(), "root", stored.Name)
	assert.True(s.T(), stored.Admin)
}

func (s *IntegrationSuite) Test_AC6_OnlyExplicitAdminValuesChangeStatus() {
	s.createUserForUpdate(2, "ops", true)

	code, body := s.updateUser(2, "application/json", `{"name": "ops"}`)
	require.Equal(s.T(), 200, code)
	require.Equal(s.T(), true, body["admin"], "leaving admin out must not change the status")
	require.True(s.T(), s.storedUser(2).Admin, "the user must still be a stored administrator before the removal")

	code, body = s.updateUser(2, "application/json", `{"name": "ops", "admin": false}`)
	require.Equal(s.T(), 200, code)
	assert.Equal(s.T(), false, body["admin"])
	require.False(s.T(), s.storedUser(2).Admin)

	code, body = s.updateUser(2, "application/json", `{"name": "ops", "admin": true}`)
	require.Equal(s.T(), 200, code)
	assert.Equal(s.T(), true, body["admin"])
	assert.True(s.T(), s.storedUser(2).Admin)
}

func (s *IntegrationSuite) Test_AC6_OnlyExplicitFalseIsRejectedForLastAdministrator() {
	s.createUserForUpdate(2, "tom", false)

	code, body := s.updateUser(1, "application/json", `{"name": "admin"}`)
	require.Equal(s.T(), 200, code, "leaving admin out must not count as a removal, got %v", body)

	before := s.storedUser(1)
	code, body = s.updateUser(1, "application/json", `{"name": "root", "pass": "new-secret", "admin": false}`)
	assert.Equal(s.T(), 400, code)
	assert.Equal(s.T(), "cannot delete last admin", body["errorDescription"])
	assert.Equal(s.T(), before, s.storedUser(1))
}

func (s *IntegrationSuite) Test_AC7_SpecificationListsAdminAsOptionalForUserUpdates() {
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
	assert.NotContains(s.T(), update.Required, "admin")
	assert.Contains(s.T(), update.Required, "name")

	description := update.Properties["admin"].Description
	assert.Regexp(s.T(), `(?i)\b(leav|left out|omit)`, description, "must mention leaving the field out")
	assert.Regexp(s.T(), `(?i)\b(keep|kept|retain|preserve|unchanged)`, description, "must say that the status is kept")

	assert.Contains(s.T(), spec.Definitions["CreateUserExternal"].Required, "admin")
	assert.Contains(s.T(), spec.Definitions["User"].Required, "admin")
}

// createUserForUpdate stores a user with the password "old-secret".
func (s *IntegrationSuite) createUserForUpdate(id uint, name string, admin bool) {
	pass, err := password.CreatePassword("old-secret", 5)
	require.NoError(s.T(), err)
	require.NoError(s.T(), s.db.CreateUser(&model.User{ID: id, Name: name, Pass: pass, Admin: admin}))
}

// updateUser sends POST /user/{id} as the default administrator and returns the status and the JSON body.
func (s *IntegrationSuite) updateUser(id uint, contentType, payload string) (int, map[string]any) {
	req := s.newRequest("POST", fmt.Sprintf("user/%d", id), payload)
	req.Header.Set("Content-Type", contentType)
	req.SetBasicAuth("admin", "pw")
	res, err := client.Do(req)
	require.NoError(s.T(), err)
	defer res.Body.Close()

	var body map[string]any
	require.NoError(s.T(), json.NewDecoder(res.Body).Decode(&body))
	return res.StatusCode, body
}

func (s *IntegrationSuite) storedUser(id uint) *model.User {
	user, err := s.db.GetUserByID(id)
	require.NoError(s.T(), err)
	require.NotNil(s.T(), user)
	return user
}

// loginStatus returns the status of GET /current/user with the given credentials.
func (s *IntegrationSuite) loginStatus(name, pass string) int {
	req := s.newRequest(http.MethodGet, "current/user", "")
	req.SetBasicAuth(name, pass)
	res, err := client.Do(req)
	require.NoError(s.T(), err)
	defer res.Body.Close()
	return res.StatusCode
}
