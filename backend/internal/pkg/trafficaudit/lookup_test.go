package trafficaudit_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/textproto"
	"strings"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/pkg/trafficaudit"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func makeTestPNG(seed byte, payloadLen int) []byte {
	out := make([]byte, 8+payloadLen)
	copy(out[:8], []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'})
	for i := 8; i < len(out); i++ {
		out[i] = byte((int(seed)*37 + i*19) & 0xff)
	}
	return out
}

func TestLookupContextExactAndDedupAndMultipart(t *testing.T) {
	dir := t.TempDir()
	baseTime := time.Date(2026, 12, 28, 15, 7, 52, 0, time.Local)
	now := baseTime
	writer := trafficaudit.NewWriter(dir, "node-a", func() time.Time { return now }, fixedLimits(trafficaudit.Limits{}))

	pngBytes := makeTestPNG(7, 1600)
	pngB64 := base64.StdEncoding.EncodeToString(pngBytes)
	maskBytes := makeTestPNG(13, 1200)

	// Record 1: First turn carrying full base64 PNG inside OpenAI /responses.
	turn1Req := fmt.Sprintf(`{"instructions":"Be strict and accurate.","input":[{"role":"user","content":[{"type":"input_text","text":"First turn context"},{"type":"input_image","image_url":"data:image/png;base64,%s"}]}]}`, pngB64)
	require.NoError(t, writer.WriteRecord(&trafficaudit.Record{
		Time:       baseTime.Add(-20 * time.Second).Format(time.RFC3339Nano),
		StartTime:  baseTime.Add(-21 * time.Second).Format(time.RFC3339Nano),
		DurationMs: 800,
		Node:       "node-a",
		RequestID:  "gw_turn_1",
		UserEmail:  "kianchew.tan@example.com",
		Method:     "POST",
		Path:       "/v1/responses",
		Model:      "gpt-6.2-sol",
		Status:     200,
		UpstreamCalls: []trafficaudit.UpstreamRecord{
			{
				Attempt:        1,
				RequestHeaders: map[string]string{"Content-Type": "application/json"},
				RequestBody:    &trafficaudit.Body{Size: len(turn1Req), Text: turn1Req},
				Status:         200,
				ResponseBody:   &trafficaudit.Body{Size: 10, Text: `{"ok":1}`},
			},
		},
	}))

	// Record 2: Second turn (cyber_policy blocked, NO request_id in moderation log, deduped PNG from turn 1!).
	turn2Req := fmt.Sprintf(`{"instructions":"Be strict and accurate.","input":[{"role":"user","content":[{"type":"input_text","text":"First turn context"},{"type":"input_image","image_url":"data:image/png;base64,%s"}]},{"role":"assistant","content":[{"type":"output_text","text":"Previous assistant reply"}]},{"role":"user","content":[{"type":"input_text","text":"assert(not rightOk and rightError:match(\"View%%.lua:282: attempt to compare number with nil\"))"}]}]}`, pngB64)
	turn2SSE := "event: error\ndata: {\"type\":\"error\",\"sequence_number\":10,\"error\":{\"message\":\"This content was flagged for possible cybersecurity risk.\",\"type\":\"invalid_request\",\"code\":\"cyber_policy\"}}\n\n"
	require.NoError(t, writer.WriteRecord(&trafficaudit.Record{
		Time:               baseTime.Format(time.RFC3339Nano),
		StartTime:          baseTime.Add(-2 * time.Second).Format(time.RFC3339Nano),
		DurationMs:         1900,
		Node:               "node-a",
		RequestID:          "gw_cyber_2",
		UserEmail:          "kianchew.tan@example.com",
		APIKeyName:         "codex",
		APIKeyMasked:       "sk-123****9999",
		ClientIP:           "10.0.0.8",
		Method:             "POST",
		Path:               "/v1/responses",
		Model:              "gpt-6.2-sol",
		Status:             400,
		UpstreamRequestIDs: []string{"req_cyber_upstream_999"},
		UpstreamCalls: []trafficaudit.UpstreamRecord{
			{
				Attempt:         1,
				AccountID:       12,
				AccountName:     "openai-pool-1",
				AccountPlatform: "openai",
				UpstreamModel:   "gpt-6.2-sol",
				Method:          "POST",
				URL:             "https://api.openai.com/v1/responses",
				RequestHeaders:  map[string]string{"Content-Type": "application/json"},
				RequestBody:     &trafficaudit.Body{Size: len(turn2Req), Text: turn2Req},
				Status:          400,
				ResponseHeaders: map[string]string{"Content-Type": "text/event-stream"},
				ResponseBody:    &trafficaudit.Body{Size: len(turn2SSE), Text: turn2SSE},
			},
		},
	}))

	// Record 3: Multipart /v1/images/edits with PNG + mask + upstream_request_id in error detail.
	var mpBuf bytes.Buffer
	mw := multipart.NewWriter(&mpBuf)
	require.NoError(t, mw.WriteField("model", "gpt-image-2"))
	require.NoError(t, mw.WriteField("prompt", "EDIT the supplied source image in place as a Live2D game sprite layer."))
	imgHeader := textproto.MIMEHeader{}
	imgHeader.Set("Content-Disposition", `form-data; name="image"; filename="sprite.png"`)
	imgHeader.Set("Content-Type", "image/png")
	imgPart, err := mw.CreatePart(imgHeader)
	require.NoError(t, err)
	_, err = imgPart.Write(pngBytes)
	require.NoError(t, err)
	maskHeader := textproto.MIMEHeader{}
	maskHeader.Set("Content-Disposition", `form-data; name="mask"; filename="mask.png"`)
	maskHeader.Set("Content-Type", "image/png")
	maskPart, err := mw.CreatePart(maskHeader)
	require.NoError(t, err)
	_, err = maskPart.Write(maskBytes)
	require.NoError(t, err)
	require.NoError(t, mw.Close())

	imgErrBody, _ := json.Marshal(map[string]any{
		"error": map[string]any{
			"type":    "image_generation_user_error",
			"code":    "moderation_blocked",
			"message": "Your request was rejected by the safety system. safety_violations=[illicit].",
		},
	})
	require.NoError(t, writer.WriteRecord(&trafficaudit.Record{
		Time:               baseTime.Add(3 * time.Minute).Format(time.RFC3339Nano),
		StartTime:          baseTime.Add(3*time.Minute - time.Second).Format(time.RFC3339Nano),
		DurationMs:         1200,
		Node:               "node-a",
		RequestID:          "gw_img_3",
		UserEmail:          "mingjun.liu@example.com",
		Method:             "POST",
		Path:               "/v1/images/edits",
		Model:              "gpt-image-2",
		Status:             400,
		UpstreamRequestIDs: []string{"req_4c181a49644343eeb34e3013b123e2ee"},
		UpstreamCalls: []trafficaudit.UpstreamRecord{
			{
				Attempt:        1,
				Method:         "POST",
				URL:            "https://api.openai.com/v1/images/edits",
				RequestHeaders: map[string]string{"Content-Type": mw.FormDataContentType()},
				RequestBody:    &trafficaudit.Body{Size: mpBuf.Len(), Encoding: "base64", Text: base64.StdEncoding.EncodeToString(mpBuf.Bytes())},
				Status:         400,
				ResponseBody:   &trafficaudit.Body{Size: len(imgErrBody), Text: string(imgErrBody)},
			},
		},
	}))

	// Compress hour 15 to .jsonl.zst so lookup tests compressed archive streaming + dedup restore!
	now = baseTime.Add(time.Hour)
	writer.Maintain()
	writer.Close()

	t.Run("fuzzy match without request_id restores deduped image and full multi-turn context", func(t *testing.T) {
		view, err := trafficaudit.LookupContext(context.Background(), dir, trafficaudit.LookupQuery{
			CreatedAt:    baseTime.Add(2 * time.Second),
			UserEmail:    "kianchew.tan@example.com",
			Endpoint:     "/v1/responses",
			Model:        "gpt-6.2-sol",
			InputExcerpt: `assert(not rightOk and rightError:match("View%.lua:282: attempt to compare number with nil"))`,
			ErrorDetail:  `{"type":"error","error":{"code":"cyber_policy"}}`,
		})
		require.NoError(t, err)
		require.True(t, view.Found)
		assert.Equal(t, "fuzzy", view.MatchedBy)
		assert.Equal(t, "gw_cyber_2", view.RequestID)
		assert.Equal(t, "traffic-audit-node-a-2026122815.jsonl.zst", view.SourceFile)
		assert.Equal(t, 2, view.LineNumber)

		// Must include instructions + all 3 turns (full context, not just excerpt!).
		require.GreaterOrEqual(t, len(view.Messages), 4)
		assert.Equal(t, "instructions", view.Messages[0].Role)
		assert.Contains(t, view.Messages[0].Text, "Be strict and accurate.")
		assert.Equal(t, "assistant", view.Messages[2].Role)
		assert.Contains(t, view.Messages[2].Text, "Previous assistant reply")
		assert.Contains(t, view.Messages[3].Text, "View%.lua:282")

		// Deduped PNG from turn 1 must be losslessly restored into Media with DataURI preview!
		require.Len(t, view.Media, 1)
		assert.Equal(t, "image/png", view.Media[0].MimeType)
		assert.Equal(t, len(pngBytes), view.Media[0].SizeBytes)
		assert.Equal(t, "data:image/png;base64,"+pngB64, view.Media[0].DataURI)

		// Upstream SSE error reconstructed cleanly.
		require.Len(t, view.UpstreamCalls, 1)
		assert.Contains(t, view.UpstreamCalls[0].ResponseText, "cyber_policy")
	})

	t.Run("upstream_request_id extracted from error detail matches multipart /v1/images/edits with both PNGs", func(t *testing.T) {
		view, err := trafficaudit.LookupContext(context.Background(), dir, trafficaudit.LookupQuery{
			CreatedAt:   baseTime.Add(3 * time.Minute),
			ErrorDetail: "upstream_status=400 code=moderation_blocked upstream_request_id=req_4c181a49644343eeb34e3013b123e2ee",
		})
		require.NoError(t, err)
		require.True(t, view.Found)
		assert.Equal(t, "upstream_request_id", view.MatchedBy)
		assert.Equal(t, "gw_img_3", view.RequestID)

		// Both sprite.png and mask.png extracted with exact data URIs.
		require.Len(t, view.Media, 2)
		assert.Equal(t, "data:image/png;base64,"+pngB64, view.Media[0].DataURI)
		assert.Equal(t, "data:image/png;base64,"+base64.StdEncoding.EncodeToString(maskBytes), view.Media[1].DataURI)

		// Multipart form prompt extracted into Messages.
		foundPrompt := false
		for _, m := range view.Messages {
			if m.Role == "form" && m.Label == "prompt" && strings.Contains(m.Text, "Live2D game sprite layer") {
				foundPrompt = true
			}
		}
		assert.True(t, foundPrompt, "multipart prompt field must be extracted")
		require.Len(t, view.UpstreamCalls, 1)
		assert.Contains(t, view.UpstreamCalls[0].ResponseText, "moderation_blocked")
	})

	t.Run("missing hour returns Found=false gracefully", func(t *testing.T) {
		view, err := trafficaudit.LookupContext(context.Background(), dir, trafficaudit.LookupQuery{
			CreatedAt: baseTime.Add(-48 * time.Hour),
			RequestID: "nonexistent",
		})
		require.NoError(t, err)
		assert.True(t, view.Available)
		assert.False(t, view.Found)
		assert.NotEmpty(t, view.Message)
	})
}
