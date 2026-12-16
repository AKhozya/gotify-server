package api

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/gotify/server/v3/auth/password"
	"github.com/gotify/server/v3/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	updateUserJSON = "application/json"
	updateUserForm = "application/x-www-form-urlencoded"
)

func (s *UserSuite) Test_AC1_UpdateAdminWithoutAdminField_KeepsAdmin() {
	s.createUserForUpdate(1, "root", true)
	s.createUserForUpdate(2, "nico", true)

	code, body := s.postUserUpdate(2, updateUserJSON, `{"name": "tom", "pass": "new"}`)

	require.Equal(s.T(), 200, code)
	assert.Equal(s.T(), true, body["admin"])
	assert.Equal(s.T(), "tom", body["name"])
	stored, err := s.db.GetUserByID(2)
	require.NoError(s.T(), err)
	assert.True(s.T(), stored.Admin)
	assert.Equal(s.T(), "tom", stored.Name)
	assert.True(s.T(), password.ComparePassword(stored.Pass, []byte("new")))
}

// The non-admin half already holds without the feature. Sending the same kind of
// body for an admin shows that the result follows the stored status of each user.
func (s *UserSuite) Test_AC2_UpdateWithoutAdminField_KeepsNonAdminAndAdminApart() {
	s.createUserForUpdate(1, "root", true)
	s.createUserForUpdate(2, "nico", false)
	s.createUserForUpdate(3, "eva", true)

	code, body := s.postUserUpdate(2, updateUserJSON, `{"name": "tom"}`)

	require.Equal(s.T(), 200, code)
	assert.Equal(s.T(), false, body["admin"])
	assert.Equal(s.T(), "tom", body["name"])
	stored, err := s.db.GetUserByID(2)
	require.NoError(s.T(), err)
	assert.False(s.T(), stored.Admin)
	assert.Equal(s.T(), "tom", stored.Name)

	code, body = s.postUserUpdate(3, updateUserJSON, `{"name": "ada"}`)

	require.Equal(s.T(), 200, code)
	assert.Equal(s.T(), true, body["admin"], "the same body must not remove admin access")
}

func (s *UserSuite) Test_AC3_UpdateFormWithoutAdminField_KeepsStatus() {
	s.createUserForUpdate(1, "root", true)
	s.createUserForUpdate(2, "nico", true)
	s.createUserForUpdate(3, "eva", false)

	for _, user := range []struct {
		id      uint
		newName string
		admin   bool
	}{
		{id: 2, newName: "tom", admin: true},
		{id: 3, newName: "ada", admin: false},
	} {
		code, body := s.postUserUpdate(user.id, updateUserForm, "name="+user.newName)

		require.Equal(s.T(), 200, code, user.newName)
		assert.Equal(s.T(), user.admin, body["admin"], user.newName)
		stored, err := s.db.GetUserByID(user.id)
		require.NoError(s.T(), err)
		assert.Equal(s.T(), user.admin, stored.Admin, user.newName)
		assert.Equal(s.T(), user.newName, stored.Name)
	}
}

func (s *UserSuite) Test_AC4_UpdateAdminWithNullAdmin_KeepsAdmin() {
	s.createUserForUpdate(1, "root", true)
	s.createUserForUpdate(2, "nico", true)

	code, body := s.postUserUpdate(2, updateUserJSON, `{"name": "tom", "admin": null}`)

	require.Equal(s.T(), 200, code)
	assert.Equal(s.T(), true, body["admin"])
	stored, err := s.db.GetUserByID(2)
	require.NoError(s.T(), err)
	assert.True(s.T(), stored.Admin)
}

func (s *UserSuite) Test_AC5_UpdateLastAdminWithoutAdminField_Succeeds() {
	s.createUserForUpdate(1, "root", true)
	s.createUserForUpdate(2, "nico", false)

	code, body := s.postUserUpdate(1, updateUserJSON, `{"name": "tom", "pass": "new"}`)

	require.Equal(s.T(), 200, code)
	assert.Equal(s.T(), true, body["admin"])
	stored, err := s.db.GetUserByID(1)
	require.NoError(s.T(), err)
	assert.True(s.T(), stored.Admin)
	assert.Equal(s.T(), "tom", stored.Name)
	assert.True(s.T(), password.ComparePassword(stored.Pass, []byte("new")))
}

// Explicit values already work without the feature. The update without admin in the
// middle shows that a granted status lasts until it is explicitly removed.
func (s *UserSuite) Test_AC6_ExplicitAdminValue_ChangesStatusUntilNextExplicitValue() {
	s.createUserForUpdate(1, "root", true)

	for _, format := range []struct {
		id                   uint
		contentType          string
		grant, omit, removal string
	}{
		{
			id: 2, contentType: updateUserJSON,
			grant: `{"name": "json", "admin": true}`, omit: `{"name": "json"}`, removal: `{"name": "json", "admin": false}`,
		},
		{
			id: 3, contentType: updateUserForm,
			grant: "name=form&admin=true", omit: "name=form", removal: "name=form&admin=false",
		},
	} {
		s.createUserForUpdate(format.id, fmt.Sprintf("user%d", format.id), false)

		for _, step := range []struct {
			name, body string
			admin      bool
		}{
			{name: "admin true", body: format.grant, admin: true},
			{name: "admin omitted", body: format.omit, admin: true},
			{name: "admin false", body: format.removal, admin: false},
		} {
			code, body := s.postUserUpdate(format.id, format.contentType, step.body)

			require.Equal(s.T(), 200, code, "%s: %s", format.contentType, step.name)
			assert.Equal(s.T(), step.admin, body["admin"], "%s: %s", format.contentType, step.name)
			stored, err := s.db.GetUserByID(format.id)
			require.NoError(s.T(), err)
			assert.Equal(s.T(), step.admin, stored.Admin, "%s: %s", format.contentType, step.name)
		}
	}
}

// The rejection already works without the feature. The accepted update without admin
// shows that only an explicit false is blocked for the last admin.
func (s *UserSuite) Test_AC6_LastAdmin_OnlyExplicitFalseIsRejected() {
	s.createUserForUpdate(1, "root", true)

	for _, format := range []struct{ contentType, removal, omit, newName string }{
		{
			contentType: updateUserJSON, newName: "json",
			removal: `{"name": "blocked", "pass": "blocked", "admin": false}`, omit: `{"name": "json"}`,
		},
		{
			contentType: updateUserForm, newName: "form",
			removal: "name=blocked&pass=blocked&admin=false", omit: "name=form",
		},
	} {
		before, err := s.db.GetUserByID(1)
		require.NoError(s.T(), err)

		code, _ := s.postUserUpdate(1, format.contentType, format.removal)

		require.Equal(s.T(), 400, code, format.contentType)
		stored, err := s.db.GetUserByID(1)
		require.NoError(s.T(), err)
		assert.Equal(s.T(), before, stored, format.contentType)

		code, body := s.postUserUpdate(1, format.contentType, format.omit)

		require.Equal(s.T(), 200, code, "%s: an update without admin must not be blocked", format.contentType)
		assert.Equal(s.T(), true, body["admin"], format.contentType)
		assert.Equal(s.T(), format.newName, body["name"])
	}
}

func (s *UserSuite) createUserForUpdate(id uint, name string, admin bool) {
	pw, err := password.CreatePassword("old", 5)
	require.NoError(s.T(), err)
	require.NoError(s.T(), s.db.CreateUser(&model.User{ID: id, Name: name, Pass: pw, Admin: admin}))
}

// postUserUpdate sends POST /user/{id} and returns the status code and the decoded JSON body, if any.
func (s *UserSuite) postUserUpdate(id uint, contentType, body string) (int, map[string]any) {
	engine := gin.New()
	engine.POST("/user/:id", s.a.UpdateUserByID)

	req := httptest.NewRequest("POST", fmt.Sprintf("/user/%d", id), strings.NewReader(body))
	req.Header.Set("Content-Type", contentType)
	recorder := httptest.NewRecorder()
	engine.ServeHTTP(recorder, req)

	var decoded map[string]any
	if recorder.Body.Len() > 0 {
		require.NoError(s.T(), json.Unmarshal(recorder.Body.Bytes(), &decoded))
	}
	return recorder.Code, decoded
}
