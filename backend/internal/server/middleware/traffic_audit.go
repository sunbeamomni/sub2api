package middleware

import (
	"strings"

	"github.com/Wei-Shaw/sub2api/internal/pkg/ctxkey"
	"github.com/Wei-Shaw/sub2api/internal/pkg/trafficaudit"
	"github.com/gin-gonic/gin"
)

// TrafficAudit records full gateway relay requests and upstream exchanges to
// rotating gzip-compressed JSONL files when enabled in system settings.
// Place it right after API key authentication and before any middleware that
// may reject or rewrite the request body.
func TrafficAudit() gin.HandlerFunc {
	return func(c *gin.Context) {
		if !trafficaudit.Enabled() {
			c.Next()
			return
		}
		var opts trafficaudit.BeginOptions
		if isStagedFilesUploadRoute(c) {
			opts = trafficaudit.BeginOptions{
				SkipRequestBody: true,
				OmittedReason:   trafficaudit.OmittedStagedFileUpload,
			}
		}
		recorder := trafficaudit.Begin(c, opts)
		c.Next()
		if recorder == nil {
			return
		}
		recorder.Finish(c, extractTrafficAuditClientMeta(c))
	}
}

func extractTrafficAuditClientMeta(c *gin.Context) trafficaudit.ClientMeta {
	meta := trafficaudit.ClientMeta{
		ClientIP: SecurityClientIP(c),
	}
	if c == nil || c.Request == nil {
		return meta
	}
	ctx := c.Request.Context()
	if v, ok := ctx.Value(ctxkey.RequestID).(string); ok {
		meta.RequestID = strings.TrimSpace(v)
	}
	if v, ok := ctx.Value(ctxkey.ClientRequestID).(string); ok {
		meta.ClientRequestID = strings.TrimSpace(v)
	}
	if v, ok := ctx.Value(ctxkey.Platform).(string); ok {
		meta.Platform = strings.TrimSpace(v)
	}
	if v, ok := ctx.Value(ctxkey.RequestedPublicModel).(string); ok && strings.TrimSpace(v) != "" {
		meta.Model = strings.TrimSpace(v)
	} else if v, ok := ctx.Value(ctxkey.Model).(string); ok && strings.TrimSpace(v) != "" {
		meta.Model = strings.TrimSpace(v)
	}

	if apiKey, ok := GetAPIKeyFromContext(c); ok && apiKey != nil {
		meta.APIKeyID = apiKey.ID
		meta.APIKeyName = apiKey.Name
		meta.APIKeyRaw = apiKey.Key
		meta.UserID = apiKey.UserID
		meta.GroupID = apiKey.GroupID
		if apiKey.User != nil {
			meta.Username = apiKey.User.Username
			meta.UserEmail = apiKey.User.Email
		}
		if apiKey.Group != nil {
			meta.GroupName = apiKey.Group.Name
			if meta.Platform == "" {
				meta.Platform = apiKey.Group.Platform
			}
		}
	}
	return meta
}
