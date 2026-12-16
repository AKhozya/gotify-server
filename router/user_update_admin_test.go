package router

import (
	"encoding/json"
	"fmt"

	"github.com/gotify/server/v3/auth/password"
	"github.com/gotify/server/v3/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The suite starts with one user: the administrator "admin" with password "pw" and id 1.

func (s *IntegrationSuite) Test_AC1_UpdateNameWithoutAdmin_KeepsAdmin() {
	s.createUser(2, "anna", true)

	code, body := s.updateUserAs("admin", 2, `{"name": "anna-new"}`)

	assert.Equal(s.T(), 200, code)
	assert.Equal(s.T(), true, body["admin"])
	assert.Equal(s.T(), "anna-new", body["name"])
	stored := s.storedUser(2)
	assert.True(s.T(), stored.Admin)
	assert.Equal(s.T(), "anna-new", stored.Name)
	assert.True(s.T(), password.ComparePassword(stored.Pass, []byte("old")))
}

func (s *IntegrationSuite) Test_AC1_UpdateNameAndPasswordWithoutAdmin_KeepsAdmin() {
	s.createUser(2, "anna", true)

	code, body := s.updateUserAs("admin", 2, `{"name": "anna-new", "pass": "new"}`)

	assert.Equal(s.T(), 200, code)
	assert.Equal(s.T(), true, body["admin"])
	assert.Equal(s.T(), "anna-new", body["name"])
	stored := s.storedUser(2)
	assert.True(s.T(), stored.Admin)
	assert.Equal(s.T(), "anna-new", stored.Name)
	assert.True(s.T(), password.ComparePassword(stored.Pass, []byte("new")))
}

// A regular user stays regular when admin is left out. The same request sent after
// a promotion shows that the stored status decides, not a default of false.
func (s *IntegrationSuite) Test_AC2_UpdateWithoutAdmin_FollowsStoredStatusOfRegularUser() {
	s.createUser(2, "ben", false)

	code, body := s.updateUserAs("admin", 2, `{"name": "ben-new"}`)

	assert.Equal(s.T(), 200, code)
	assert.Equal(s.T(), false, body["admin"])
	assert.Equal(s.T(), "ben-new", body["name"])
	stored := s.storedUser(2)
	assert.False(s.T(), stored.Admin)
	assert.Equal(s.T(), "ben-new", stored.Name)

	stored.Admin = true
	require.NoError(s.T(), s.db.UpdateUser(stored))

	code, body = s.updateUserAs("admin", 2, `{"name": "ben-promoted"}`)

	assert.Equal(s.T(), 200, code)
	assert.Equal(s.T(), true, body["admin"], "leaving out admin must keep the stored status")
	assert.True(s.T(), s.storedUser(2).Admin)
}

func (s *IntegrationSuite) Test_AC3_UpdateLastAdminNameWithoutAdmin_Succeeds() {
	code, body := s.updateUserAs("admin", 1, `{"name": "root"}`)

	assert.Equal(s.T(), 200, code)
	assert.Equal(s.T(), true, body["admin"])
	assert.Equal(s.T(), "root", body["name"])
	stored := s.storedUser(1)
	assert.True(s.T(), stored.Admin)
	assert.Equal(s.T(), "root", stored.Name)
	assert.True(s.T(), password.ComparePassword(stored.Pass, []byte("pw")))
}

func (s *IntegrationSuite) Test_AC3_UpdateLastAdminPasswordWithoutAdmin_Succeeds() {
	code, body := s.updateUserAs("admin", 1, `{"name": "admin", "pass": "new"}`)

	assert.Equal(s.T(), 200, code)
	assert.Equal(s.T(), true, body["admin"])
	assert.Equal(s.T(), "admin", body["name"])
	stored := s.storedUser(1)
	assert.True(s.T(), stored.Admin)
	assert.Equal(s.T(), "admin", stored.Name)
	assert.True(s.T(), password.ComparePassword(stored.Pass, []byte("new")))
}

func (s *IntegrationSuite) Test_AC4_UpdateWithNullAdmin_KeepsStatus() {
	s.createUser(2, "anna", true)
	s.createUser(3, "ben", false)

	code, body := s.updateUserAs("admin", 2, `{"name": "anna-new", "admin": null}`)

	assert.Equal(s.T(), 200, code)
	assert.Equal(s.T(), true, body["admin"])
	assert.True(s.T(), s.storedUser(2).Admin)

	code, body = s.updateUserAs("admin", 3, `{"name": "ben-new", "admin": null}`)

	assert.Equal(s.T(), 200, code)
	assert.Equal(s.T(), false, body["admin"])
	assert.False(s.T(), s.storedUser(3).Admin)
}

func (s *IntegrationSuite) Test_AC4_UpdateLastAdminWithNullAdmin_KeepsAdmin() {
	code, body := s.updateUserAs("admin", 1, `{"name": "root", "admin": null}`)

	assert.Equal(s.T(), 200, code)
	assert.Equal(s.T(), true, body["admin"])
	stored := s.storedUser(1)
	assert.True(s.T(), stored.Admin)
	assert.Equal(s.T(), "root", stored.Name)
}

// Only an explicit value changes the status: true grants it, leaving it out in
// between keeps it, and false removes it.
func (s *IntegrationSuite) Test_AC5_OnlyExplicitAdminChangesStatus() {
	s.createUser(2, "ben", false)

	code, body := s.updateUserAs("admin", 2, `{"name": "ben", "admin": true}`)

	assert.Equal(s.T(), 200, code)
	assert.Equal(s.T(), true, body["admin"])
	assert.True(s.T(), s.storedUser(2).Admin)

	code, body = s.updateUserAs("admin", 2, `{"name": "ben-new"}`)

	assert.Equal(s.T(), 200, code)
	assert.Equal(s.T(), true, body["admin"], "granted admin access must survive an update without admin")
	assert.True(s.T(), s.storedUser(2).Admin)

	code, body = s.updateUserAs("admin", 2, `{"name": "ben-new", "admin": false}`)

	assert.Equal(s.T(), 200, code)
	assert.Equal(s.T(), false, body["admin"])
	assert.False(s.T(), s.storedUser(2).Admin)
}

// The last administrator can be updated without admin, but an explicit false is
// rejected and changes nothing.
func (s *IntegrationSuite) Test_AC6_OnlyExplicitFalseIsRejectedForLastAdmin() {
	code, _ := s.updateUserAs("admin", 1, `{"name": "root"}`)
	require.Equal(s.T(), 200, code, "the last admin error must need an explicit admin: false")

	code, body := s.updateUserAs("root", 1, `{"name": "demoted", "pass": "new", "admin": false}`)

	assert.Equal(s.T(), 400, code)
	assert.Equal(s.T(), "cannot delete last admin", body["errorDescription"])
	stored := s.storedUser(1)
	assert.Equal(s.T(), "root", stored.Name)
	assert.True(s.T(), password.ComparePassword(stored.Pass, []byte("pw")))
	assert.True(s.T(), stored.Admin)
}

// createUser stores a user with the password "old".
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

// updateUserAs sends POST /user/{id} with basic auth and the password "pw".
func (s *IntegrationSuite) updateUserAs(login string, id uint, payload string) (int, map[string]any) {
	req := s.newRequest("POST", fmt.Sprintf("user/%d", id), payload)
	req.SetBasicAuth(login, "pw")
	res, err := client.Do(req)
	require.NoError(s.T(), err)
	defer res.Body.Close()
	body := map[string]any{}
	require.NoError(s.T(), json.NewDecoder(res.Body).Decode(&body))
	return res.StatusCode, body
}
