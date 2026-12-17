package router

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"

	"github.com/gotify/server/v3/auth/password"
	"github.com/gotify/server/v3/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	jsonContent = "application/json"
	formContent = "application/x-www-form-urlencoded"
)

// The suite starts with one admin: id 1, name "admin", password "pw".

func (s *IntegrationSuite) Test_AC1_UpdateNameWithoutAdmin_KeepsStatus() {
	s.createUserWithPassword(2, "second-admin", true)
	s.createUserWithPassword(3, "regular", false)

	code, body := s.updateUser(2, jsonContent, `{"name": "new-name"}`)
	assert.Equal(s.T(), 200, code)
	assert.JSONEq(s.T(), `{"id": 2, "name": "new-name", "admin": true, "createdAt": "2020-01-01T00:00:00Z"}`, body)
	stored := s.storedUser(2)
	assert.Equal(s.T(), "new-name", stored.Name)
	assert.True(s.T(), stored.Admin)
	assert.True(s.T(), password.ComparePassword(stored.Pass, []byte("old-pass")))

	code, body = s.updateUser(3, jsonContent, `{"name": "new-regular"}`)
	assert.Equal(s.T(), 200, code)
	assert.JSONEq(s.T(), `{"id": 3, "name": "new-regular", "admin": false, "createdAt": "2020-01-01T00:00:00Z"}`, body)
	stored = s.storedUser(3)
	assert.Equal(s.T(), "new-regular", stored.Name)
	assert.False(s.T(), stored.Admin)
}

func (s *IntegrationSuite) Test_AC1_UpdatePasswordWithoutAdmin_KeepsStatus() {
	s.createUserWithPassword(2, "same-name", true)
	s.createUserWithPassword(3, "regular", false)

	code, body := s.updateUser(2, jsonContent, `{"name": "same-name", "pass": "new-pass"}`)
	assert.Equal(s.T(), 200, code)
	assert.JSONEq(s.T(), `{"id": 2, "name": "same-name", "admin": true, "createdAt": "2020-01-01T00:00:00Z"}`, body)
	stored := s.storedUser(2)
	assert.True(s.T(), stored.Admin)
	assert.True(s.T(), password.ComparePassword(stored.Pass, []byte("new-pass")))

	code, body = s.updateUser(3, jsonContent, `{"name": "regular", "pass": "new-pass"}`)
	assert.Equal(s.T(), 200, code)
	assert.JSONEq(s.T(), `{"id": 3, "name": "regular", "admin": false, "createdAt": "2020-01-01T00:00:00Z"}`, body)
	stored = s.storedUser(3)
	assert.False(s.T(), stored.Admin)
	assert.True(s.T(), password.ComparePassword(stored.Pass, []byte("new-pass")))
}

func (s *IntegrationSuite) Test_AC2_UpdateWithNullAdmin_KeepsStatus() {
	s.createUserWithPassword(2, "second-admin", true)
	s.createUserWithPassword(3, "regular", false)

	code, body := s.updateUser(2, jsonContent, `{"name": "new-name", "admin": null}`)
	assert.Equal(s.T(), 200, code)
	assert.JSONEq(s.T(), `{"id": 2, "name": "new-name", "admin": true, "createdAt": "2020-01-01T00:00:00Z"}`, body)
	stored := s.storedUser(2)
	assert.Equal(s.T(), "new-name", stored.Name)
	assert.True(s.T(), stored.Admin)

	code, body = s.updateUser(3, jsonContent, `{"name": "new-regular", "admin": null}`)
	assert.Equal(s.T(), 200, code)
	assert.JSONEq(s.T(), `{"id": 3, "name": "new-regular", "admin": false, "createdAt": "2020-01-01T00:00:00Z"}`, body)
	assert.False(s.T(), s.storedUser(3).Admin)
}

func (s *IntegrationSuite) Test_AC2_UpdateOnlyAdminWithNullAdmin_Succeeds() {
	code, body := s.updateUser(1, jsonContent, `{"name": "new-name", "admin": null}`)
	assert.Equal(s.T(), 200, code)
	assert.JSONEq(s.T(), `{"id": 1, "name": "new-name", "admin": true, "createdAt": "2020-01-01T00:00:00Z"}`, body)
	stored := s.storedUser(1)
	assert.Equal(s.T(), "new-name", stored.Name)
	assert.True(s.T(), stored.Admin)
}

func (s *IntegrationSuite) Test_AC3_UpdateWithFormWithoutAdmin_KeepsStatus() {
	s.createUserWithPassword(2, "second-admin", true)
	s.createUserWithPassword(3, "regular", false)

	code, body := s.updateUser(2, formContent, "name=new-name")
	assert.Equal(s.T(), 200, code)
	assert.JSONEq(s.T(), `{"id": 2, "name": "new-name", "admin": true, "createdAt": "2020-01-01T00:00:00Z"}`, body)
	stored := s.storedUser(2)
	assert.Equal(s.T(), "new-name", stored.Name)
	assert.True(s.T(), stored.Admin)

	code, body = s.updateUser(3, formContent, "name=new-regular")
	assert.Equal(s.T(), 200, code)
	assert.JSONEq(s.T(), `{"id": 3, "name": "new-regular", "admin": false, "createdAt": "2020-01-01T00:00:00Z"}`, body)
	assert.False(s.T(), s.storedUser(3).Admin)
}

func (s *IntegrationSuite) Test_AC4_UpdateNameOfOnlyAdminWithoutAdmin_Succeeds() {
	code, body := s.updateUser(1, jsonContent, `{"name": "new-name"}`)
	assert.Equal(s.T(), 200, code)
	assert.JSONEq(s.T(), `{"id": 1, "name": "new-name", "admin": true, "createdAt": "2020-01-01T00:00:00Z"}`, body)
	stored := s.storedUser(1)
	assert.Equal(s.T(), "new-name", stored.Name)
	assert.True(s.T(), stored.Admin)
}

func (s *IntegrationSuite) Test_AC4_UpdatePasswordOfOnlyAdminWithoutAdmin_Succeeds() {
	code, body := s.updateUser(1, jsonContent, `{"name": "admin", "pass": "new-pass"}`)
	assert.Equal(s.T(), 200, code)
	assert.JSONEq(s.T(), `{"id": 1, "name": "admin", "admin": true, "createdAt": "2020-01-01T00:00:00Z"}`, body)
	stored := s.storedUser(1)
	assert.True(s.T(), password.ComparePassword(stored.Pass, []byte("new-pass")))
	assert.True(s.T(), stored.Admin)
}

func (s *IntegrationSuite) Test_AC5_ExplicitAdminValue_SetsStatus() {
	s.createUserWithPassword(2, "second", true)

	// Leaving admin out keeps the status, so only the explicit values below change it.
	_, body := s.updateUser(2, jsonContent, `{"name": "second"}`)
	assert.JSONEq(s.T(), `{"id": 2, "name": "second", "admin": true, "createdAt": "2020-01-01T00:00:00Z"}`, body)

	// Each value is sent twice: the second time it matches the current status and must not flip it.
	for _, update := range []struct {
		contentType, body string
		admin             bool
	}{
		{jsonContent, `{"name": "second", "admin": false}`, false},
		{jsonContent, `{"name": "second", "admin": false}`, false},
		{jsonContent, `{"name": "second", "admin": true}`, true},
		{jsonContent, `{"name": "second", "admin": true}`, true},
		{formContent, "name=second&admin=false", false},
		{formContent, "name=second&admin=false", false},
		{formContent, "name=second&admin=true", true},
		{formContent, "name=second&admin=true", true},
	} {
		code, body := s.updateUser(2, update.contentType, update.body)
		assert.Equal(s.T(), 200, code, update.body)
		assert.JSONEq(s.T(), fmt.Sprintf(`{"id": 2, "name": "second", "admin": %t, "createdAt": "2020-01-01T00:00:00Z"}`, update.admin), body, update.body)
		assert.Equal(s.T(), update.admin, s.storedUser(2).Admin, update.body)
	}
}

func (s *IntegrationSuite) Test_AC5_ExplicitFalseOnOnlyAdmin_IsRejected() {
	// Without admin the only admin can be updated, an explicit false is still refused.
	code, _ := s.updateUser(1, jsonContent, `{"name": "admin"}`)
	assert.Equal(s.T(), 200, code)

	code, body := s.updateUser(1, jsonContent, `{"name": "new-name", "admin": false}`)
	assert.Equal(s.T(), 400, code)
	assert.JSONEq(s.T(), `{"error": "Bad Request", "errorCode": 400, "errorDescription": "cannot delete last admin"}`, body)
	stored := s.storedUser(1)
	assert.True(s.T(), stored.Admin)
	assert.Equal(s.T(), "admin", stored.Name)
}

func (s *IntegrationSuite) Test_AC6_SwaggerShowsAdminAsOptionalForUpdates() {
	code, body := s.send(s.newRequest("GET", "swagger", ""))
	require.Equal(s.T(), 200, code)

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

	admin := update.Properties["admin"]
	assert.Equal(s.T(), "boolean", admin.Type)
	assert.True(s.T(), saysOmissionKeepsStatus(admin.Description),
		"the description must say that the current status is kept when admin is left out, got: %q", admin.Description)

	assert.Contains(s.T(), spec.Definitions["CreateUserExternal"].Required, "admin")
}

var (
	omission = regexp.MustCompile(`(?i)omit|left out|leav\w*( \S+){0,3} (out|off|empty|blank)\b|absent|missing|unset|without|(\bnot|n't) (set|sent|provided|given|specified|present|included)`)
	keeping  = regexp.MustCompile(`(?i)keep|kept|retain|preserv|maintain|remain|stay|unchanged|(\bnot|n't) (be )?chang`)
	// opposite matches statements that the status is not kept, or is kept only when the field is sent.
	opposite = regexp.MustCompile(`(?i)(\bnot|n't|never|no longer|cannot|fails? to|instead of|rather than|without) ((be|been|being|always|automatically) )*(keep|kept|retain|preserv|maintain|remain|stay|unchanged)` +
		`|unless( \S+){0,3} (omitted|left out|absent|missing|unset)` +
		`|(\bnot|n't) (omitted|left out|absent|missing|unset)` +
		`|(omitted|left out|absent|missing|unset)\b.* (is|are|gets?|be) (removed|revoked|lost|reset|cleared|set to false)\b.*(keep|kept|retain|preserv|maintain|remain|stay|unchanged)`)
)

// saysOmissionKeepsStatus accepts free wording, but one sentence must link leaving the
// field out to keeping the status, and no sentence may state the opposite.
func saysOmissionKeepsStatus(description string) bool {
	linked := false
	for _, sentence := range strings.FieldsFunc(description, func(r rune) bool { return r == '.' || r == ';' }) {
		sentence = strings.Join(strings.Fields(sentence), " ")
		if opposite.MatchString(sentence) {
			return false
		}
		linked = linked || omission.MatchString(sentence) && keeping.MatchString(sentence)
	}
	return linked
}

func (s *IntegrationSuite) createUserWithPassword(id uint, name string, admin bool) {
	pw, err := password.CreatePassword("old-pass", 5)
	require.NoError(s.T(), err)
	require.NoError(s.T(), s.db.CreateUser(&model.User{ID: id, Name: name, Pass: pw, Admin: admin}))
}

func (s *IntegrationSuite) storedUser(id uint) *model.User {
	user, err := s.db.GetUserByID(id)
	require.NoError(s.T(), err)
	require.NotNil(s.T(), user)
	return user
}

// updateUser sends POST /user/{id} as the default admin.
func (s *IntegrationSuite) updateUser(id uint, contentType, body string) (int, string) {
	req := s.newRequest("POST", fmt.Sprintf("user/%d", id), body)
	req.Header.Set("Content-Type", contentType)
	req.SetBasicAuth("admin", "pw")
	return s.send(req)
}

func (s *IntegrationSuite) send(req *http.Request) (int, string) {
	res, err := client.Do(req)
	require.NoError(s.T(), err)
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	require.NoError(s.T(), err)
	return res.StatusCode, string(body)
}
