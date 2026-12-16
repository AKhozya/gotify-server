package docs

import (
	"encoding/json"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/gotify/server/v3/mode"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAC7_SwaggerShowsAdminAsOptionalOnlyForUserUpdates(t *testing.T) {
	mode.Set(mode.TestDev)
	recorder := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(recorder)
	withURL(ctx, "http", "example.com")
	ctx.Request = httptest.NewRequest("GET", "/swagger", nil)

	Serve(ctx)

	var served struct {
		Definitions map[string]struct {
			Required   []string `json:"required"`
			Properties map[string]struct {
				Description string `json:"description"`
			} `json:"properties"`
		} `json:"definitions"`
	}
	require.Equal(t, 200, recorder.Code)
	require.NoError(t, json.Unmarshal(recorder.Body.Bytes(), &served))

	update := served.Definitions["UpdateUserExternal"]
	assert.Contains(t, update.Required, "name")
	assert.NotContains(t, update.Required, "admin")
	assert.Equal(t, "If the user is an administrator. Omit to keep the current status.", update.Properties["admin"].Description)
	assert.Contains(t, served.Definitions["CreateUserExternal"].Required, "admin")
	assert.Contains(t, served.Definitions["User"].Required, "admin")
}
