package trafficaudit_test

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/pkg/trafficaudit"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func makeTestBase64(seed byte, rawBytes int) string {
	raw := make([]byte, rawBytes)
	for i := range raw {
		raw[i] = byte((int(seed)*31 + i*17 + (i >> 3)) & 0xff)
	}
	return base64.StdEncoding.EncodeToString(raw)
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return fmt.Sprintf("%x", sum)
}

func TestCompactEncryptedContentJSONAndSSE(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 23, 14, 10, 0, 0, time.Local)
	writer := trafficaudit.NewWriter(dir, "node-a", func() time.Time { return now }, fixedLimits(trafficaudit.Limits{}))

	enc1 := makeTestBase64(1, 2048)
	enc2 := makeTestBase64(2, 1024)
	enc2Escaped := strings.ReplaceAll(enc2, "/", `\/`)
	shortEnc := "short-val"
	alreadyOmitted := fmt.Sprintf("[omitted encrypted_content: %d bytes, sha256=%s]", len(enc1), sha256Hex(enc1))

	reqJSON := fmt.Sprintf(
		`{"model":"gpt-5.3-codex","input":[{"type":"reasoning","encrypted_content":"%s","summary":[{"type":"summary_text","text":"Explain \"encrypted_content\": \"%s\""}]},{"type":"reasoning","encrypted_content":"%s"},{"type":"reasoning","encrypted_content":null},{"type":"reasoning","encrypted_content":"%s"},{"type":"reasoning","encrypted_content":"%s"}]}`,
		enc1, enc1, enc2Escaped, shortEnc, alreadyOmitted,
	)
	respSSE := fmt.Sprintf(
		"event: response.output_item.done\ndata: {\"type\":\"response.output_item.done\",\"item\":{\"type\":\"reasoning\",\"encrypted_content\":\"%s\"}}\n\nevent: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"output\":[{\"type\":\"reasoning\",\"encrypted_content\":\"%s\"}]}}\n\n",
		enc1, enc1,
	)

	rec := &trafficaudit.Record{
		Node:   "node-a",
		Method: "POST",
		Path:   "/responses",
		UpstreamCalls: []trafficaudit.UpstreamRecord{
			{
				Attempt:      1,
				RequestBody:  &trafficaudit.Body{Size: len(reqJSON), Text: reqJSON},
				ResponseBody: &trafficaudit.Body{Size: len(respSSE), Text: respSSE},
			},
		},
	}
	require.NoError(t, writer.WriteRecord(rec))
	writer.Close()

	raw := readAuditFile(t, filepath.Join(dir, "traffic-audit-node-a-2026122314.jsonl"))
	var got trafficaudit.Record
	require.NoError(t, json.Unmarshal([]byte(strings.TrimSpace(raw)), &got))
	require.Len(t, got.UpstreamCalls, 1)

	gotReq := got.UpstreamCalls[0].RequestBody
	assert.Equal(t, len(reqJSON), gotReq.Size, "original Body.Size must be preserved")

	// Compacted request body must remain valid JSON.
	var parsedReq struct {
		Input []struct {
			EncryptedContent *string `json:"encrypted_content"`
			Summary          []struct {
				Text string `json:"text"`
			} `json:"summary"`
		} `json:"input"`
	}
	require.NoError(t, json.Unmarshal([]byte(gotReq.Text), &parsedReq))
	require.Len(t, parsedReq.Input, 5)

	wantEnc1 := fmt.Sprintf("[omitted encrypted_content: %d bytes, sha256=%s]", len(enc1), sha256Hex(enc1))
	wantEnc2 := fmt.Sprintf("[omitted encrypted_content: %d bytes, sha256=%s]", len(enc2), sha256Hex(enc2))

	require.NotNil(t, parsedReq.Input[0].EncryptedContent)
	assert.Equal(t, wantEnc1, *parsedReq.Input[0].EncryptedContent)
	// User/summary text literally talking about "encrypted_content" must stay untouched.
	assert.Equal(t, fmt.Sprintf(`Explain "encrypted_content": "%s"`, enc1), parsedReq.Input[0].Summary[0].Text)

	require.NotNil(t, parsedReq.Input[1].EncryptedContent)
	assert.Equal(t, wantEnc2, *parsedReq.Input[1].EncryptedContent, "escaped \\/ should hash identically to unescaped /")

	assert.Nil(t, parsedReq.Input[2].EncryptedContent, "null encrypted_content stays null")

	require.NotNil(t, parsedReq.Input[3].EncryptedContent)
	assert.Equal(t, shortEnc, *parsedReq.Input[3].EncryptedContent, "short encrypted_content stays untouched")

	require.NotNil(t, parsedReq.Input[4].EncryptedContent)
	assert.Equal(t, alreadyOmitted, *parsedReq.Input[4].EncryptedContent, "already-omitted value is idempotent")

	// SSE response events must both have encrypted_content summarized.
	gotResp := got.UpstreamCalls[0].ResponseBody
	assert.Equal(t, len(respSSE), gotResp.Size)
	assert.NotContains(t, gotResp.Text, enc1)
	assert.Equal(t, 2, strings.Count(gotResp.Text, wantEnc1))
}

func TestCompactBase64PerFileLosslessDedupAndReconstruction(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 23, 14, 10, 0, 0, time.Local)
	writer := trafficaudit.NewWriter(dir, "node-a", func() time.Time { return now }, fixedLimits(trafficaudit.Limits{}))

	imgA := makeTestBase64(10, 4096) // ~5464 base64 chars
	imgAEscaped := strings.ReplaceAll(imgA, "/", `\/`)
	pdfB := makeTestBase64(20, 6144) // ~8192 base64 chars
	binC := makeTestBase64(30, 5000) // ~6668 base64 chars
	imgD := makeTestBase64(40, 4096)

	wantRefA := fmt.Sprintf("[dedup base64: %d bytes, sha256=%s]", len(imgA), sha256Hex(imgA))
	wantRefB := fmt.Sprintf("[dedup base64: %d bytes, sha256=%s]", len(pdfB), sha256Hex(pdfB))
	wantOmitC := fmt.Sprintf("dedup base64: %d bytes, sha256=%s", len(binC), sha256Hex(binC))
	wantRefD := fmt.Sprintf("[dedup base64: %d bytes, sha256=%s]", len(imgD), sha256Hex(imgD))

	// Turn 1: imgA via data URI, pdfB via raw base64, binC via binary Body.
	turn1Req := fmt.Sprintf(`{"input":[{"type":"input_image","image_url":"data:image/png;base64,%s"},{"inlineData":{"mimeType":"application/pdf","data":"%s"}}]}`, imgA, pdfB)
	require.NoError(t, writer.WriteRecord(&trafficaudit.Record{
		Node:   "node-a",
		Method: "POST",
		Path:   "/v1/responses",
		UpstreamCalls: []trafficaudit.UpstreamRecord{
			{
				Attempt:      1,
				RequestBody:  &trafficaudit.Body{Size: len(turn1Req), Text: turn1Req},
				ResponseBody: &trafficaudit.Body{Size: 5000, Encoding: "base64", Text: binC},
			},
		},
	}))

	// Turn 2: repeats imgA (escaped data URI AND raw Anthropic data field), repeats pdfB, repeats binC,
	// AND retries imgD across two upstream attempts inside the same record.
	turn2Req1 := fmt.Sprintf(`{"input":[{"image_url":"data:image\/png;base64,%s"},{"type":"base64","data":"%s"},{"data":"%s"},{"image_url":"data:image/jpeg;base64,%s"}]}`, imgAEscaped, imgA, pdfB, imgD)
	turn2Req2 := fmt.Sprintf(`{"input":[{"image_url":"data:image/jpeg;base64,%s"}]}`, imgD)
	require.NoError(t, writer.WriteRecord(&trafficaudit.Record{
		Node:   "node-a",
		Method: "POST",
		Path:   "/v1/responses",
		UpstreamCalls: []trafficaudit.UpstreamRecord{
			{
				Attempt:     1,
				RequestBody: &trafficaudit.Body{Size: len(turn2Req1), Text: turn2Req1},
				Error:       "timeout",
			},
			{
				Attempt:      2,
				RequestBody:  &trafficaudit.Body{Size: len(turn2Req2), Text: turn2Req2},
				ResponseBody: &trafficaudit.Body{Size: 5000, Encoding: "base64", Text: binC},
			},
		},
	}))

	// Compress past hour and read back from .jsonl.zst.
	now = now.Add(time.Hour)
	writer.Maintain()
	writer.Close()

	zstPath := filepath.Join(dir, "traffic-audit-node-a-2026122314.jsonl.zst")
	content := readAuditFile(t, zstPath)
	lines := strings.Split(strings.TrimSuffix(content, "\n"), "\n")
	require.Len(t, lines, 2)

	var rec1, rec2 trafficaudit.Record
	require.NoError(t, json.Unmarshal([]byte(lines[0]), &rec1))
	require.NoError(t, json.Unmarshal([]byte(lines[1]), &rec2))

	// Turn 1 keeps every base64 payload verbatim.
	assert.Contains(t, rec1.UpstreamCalls[0].RequestBody.Text, "data:image/png;base64,"+imgA)
	assert.Contains(t, rec1.UpstreamCalls[0].RequestBody.Text, pdfB)
	assert.Equal(t, binC, rec1.UpstreamCalls[0].ResponseBody.Text)
	assert.Empty(t, rec1.UpstreamCalls[0].ResponseBody.Omitted)

	// Turn 2 deduplicates imgA (both data URI preserving MIME prefix and raw data), pdfB, and binC.
	attempt1Text := rec2.UpstreamCalls[0].RequestBody.Text
	assert.Contains(t, attempt1Text, `data:image\/png;base64,`+wantRefA)
	assert.Contains(t, attempt1Text, `"data":"`+wantRefA+`"`)
	assert.Contains(t, attempt1Text, `"data":"`+wantRefB+`"`)
	assert.NotContains(t, attempt1Text, imgA)
	assert.NotContains(t, attempt1Text, pdfB)
	// First occurrence of imgD in attempt 1 is kept in full; retry in attempt 2 is deduplicated!
	assert.Contains(t, attempt1Text, "data:image/jpeg;base64,"+imgD)
	assert.Equal(t, fmt.Sprintf(`{"input":[{"image_url":"data:image/jpeg;base64,%s"}]}`, wantRefD), rec2.UpstreamCalls[1].RequestBody.Text)

	// Binary Body dedup preserves Size and Encoding, clears Text, sets Omitted.
	resp2 := rec2.UpstreamCalls[1].ResponseBody
	assert.Equal(t, 5000, resp2.Size)
	assert.Equal(t, "base64", resp2.Encoding)
	assert.Empty(t, resp2.Text)
	assert.Equal(t, wantOmitC, resp2.Omitted)

	// Prove 100% lossless single-pass reconstruction strictly from this single file.
	reconstructed := reconstructFileRecords(t, []trafficaudit.Record{rec1, rec2})
	assert.Equal(t, turn1Req, reconstructed[0].UpstreamCalls[0].RequestBody.Text)
	assert.Equal(t, binC, reconstructed[0].UpstreamCalls[0].ResponseBody.Text)
	expectedTurn2Req1 := strings.ReplaceAll(turn2Req1, imgAEscaped, imgA)
	assert.Equal(t, expectedTurn2Req1, reconstructed[1].UpstreamCalls[0].RequestBody.Text)
	assert.Equal(t, turn2Req2, reconstructed[1].UpstreamCalls[1].RequestBody.Text)
	assert.Equal(t, binC, reconstructed[1].UpstreamCalls[1].ResponseBody.Text)
}

func reconstructFileRecords(t *testing.T, records []trafficaudit.Record) []trafficaudit.Record {
	t.Helper()
	dict := make(map[string]string)
	b64Pattern := regexp.MustCompile(`[A-Za-z0-9+/_-]+={0,2}`)
	refPattern := regexp.MustCompile(`\[dedup base64: \d+ bytes, sha256=([0-9a-f]{64})\]`)
	omitPattern := regexp.MustCompile(`^dedup base64: \d+ bytes, sha256=([0-9a-f]{64})$`)

	processBody := func(body *trafficaudit.Body) {
		if body == nil {
			return
		}
		if body.Encoding == "base64" {
			if body.Omitted != "" {
				m := omitPattern.FindStringSubmatch(body.Omitted)
				require.NotNil(t, m)
				orig, ok := dict[m[1]]
				require.True(t, ok, "missing base64 blob for sha256=%s", m[1])
				body.Text = orig
				body.Omitted = ""
				return
			}
			if len(body.Text) >= 1024 {
				dict[sha256Hex(body.Text)] = body.Text
			}
			return
		}
		if body.Omitted != "" || body.Text == "" {
			return
		}
		// Index any full base64 blobs before resolving references in subsequent payloads.
		for _, match := range b64Pattern.FindAllString(body.Text, -1) {
			if len(match) >= 1024 {
				dict[sha256Hex(match)] = match
			}
		}
		body.Text = refPattern.ReplaceAllStringFunc(body.Text, func(ref string) string {
			m := refPattern.FindStringSubmatch(ref)
			orig, ok := dict[m[1]]
			require.True(t, ok, "missing base64 blob for sha256=%s", m[1])
			return orig
		})
	}

	out := make([]trafficaudit.Record, len(records))
	copy(out, records)
	for i := range out {
		processBody(out[i].ClientRequest.Body)
		processBody(out[i].ClientResponse.Body)
		for j := range out[i].UpstreamCalls {
			processBody(out[i].UpstreamCalls[j].RequestBody)
			processBody(out[i].UpstreamCalls[j].ResponseBody)
		}
	}
	return out
}

func TestCompactBase64ResetsOnHourAndSizeRotation(t *testing.T) {
	imgA := makeTestBase64(55, 2048) // ~2732 base64 chars (data URI threshold is 1024)
	wantRefA := fmt.Sprintf("[dedup base64: %d bytes, sha256=%s]", len(imgA), sha256Hex(imgA))
	makeRec := func(pad string) *trafficaudit.Record {
		body := fmt.Sprintf(`{"image":"data:image/png;base64,%s","note":"%s"}`, imgA, pad)
		return &trafficaudit.Record{
			Node:   "node-a",
			Method: "POST",
			Path:   "/responses",
			ClientRequest: trafficaudit.Exchange{
				Body: &trafficaudit.Body{Size: len(body), Text: body},
			},
		}
	}

	t.Run("hourly rotation resets dedup set", func(t *testing.T) {
		dir := t.TempDir()
		now := time.Date(2026, 12, 23, 14, 55, 0, 0, time.Local)
		writer := trafficaudit.NewWriter(dir, "node-a", func() time.Time { return now }, fixedLimits(trafficaudit.Limits{}))

		require.NoError(t, writer.WriteRecord(makeRec("h14-1")))
		require.NoError(t, writer.WriteRecord(makeRec("h14-2")))

		now = now.Add(10 * time.Minute) // crosses into hour 15
		require.NoError(t, writer.WriteRecord(makeRec("h15-1")))
		require.NoError(t, writer.WriteRecord(makeRec("h15-2")))
		writer.Maintain()
		writer.Close()

		h14Lines := strings.Split(strings.TrimSuffix(readAuditFile(t, filepath.Join(dir, "traffic-audit-node-a-2026122314.jsonl.zst")), "\n"), "\n")
		h15Lines := strings.Split(strings.TrimSuffix(readAuditFile(t, filepath.Join(dir, "traffic-audit-node-a-2026122315.jsonl")), "\n"), "\n")
		require.Len(t, h14Lines, 2)
		require.Len(t, h15Lines, 2)

		assert.Contains(t, h14Lines[0], imgA)
		assert.Contains(t, h14Lines[1], wantRefA)
		assert.NotContains(t, h14Lines[1], imgA)

		// New hour file MUST record imgA in full on its first appearance.
		assert.Contains(t, h15Lines[0], imgA)
		assert.NotContains(t, h15Lines[0], wantRefA)
		assert.Contains(t, h15Lines[1], wantRefA)
	})

	t.Run("size rotation re-compacts overflowing record against fresh file", func(t *testing.T) {
		dir := t.TempDir()
		now := time.Date(2026, 12, 23, 14, 10, 0, 0, time.Local)
		// First record is ~3 KiB; set MaxFileBytes to 3600 so record 2 overflows even if deduped.
		writer := trafficaudit.NewWriter(dir, "node-a", func() time.Time { return now }, fixedLimits(trafficaudit.Limits{MaxFileBytes: 3600}))

		require.NoError(t, writer.WriteRecord(makeRec("part0-1")))
		// Record 2 carries imgA + 2000 bytes of prose -> overflows MaxFileBytes -> rotates to .1.jsonl!
		require.NoError(t, writer.WriteRecord(makeRec(strings.Repeat("hello world ", 180))))
		// Record 3 fits into .1.jsonl (if deduped!) or wait: part1 already has ~5 KiB > 3600, so
		// use a second scenario with larger MaxFileBytes where part1 holds 2 records.
		writer.Maintain()
		writer.Close()

		part0 := readAuditFile(t, filepath.Join(dir, "traffic-audit-node-a-2026122314.jsonl.zst"))
		part1 := readAuditFile(t, filepath.Join(dir, "traffic-audit-node-a-2026122314.1.jsonl"))
		assert.Contains(t, part0, imgA)
		// Critical self-contained invariant: first line of .1.jsonl MUST contain full imgA, NOT a dedup ref!
		assert.Contains(t, part1, imgA)
		assert.NotContains(t, part1, wantRefA)
	})

	t.Run("size rotation deduplicates subsequent records inside new part file", func(t *testing.T) {
		dir := t.TempDir()
		now := time.Date(2026, 12, 23, 14, 10, 0, 0, time.Local)
		// MaxFileBytes = 5000: rec1 (~5.3 KiB) occupies part0 alone; rec2 overflows into
		// part1 (~3.0 KiB with full imgA); rec3 deduplicates imgA (~400 B) and stays in part1.
		writer := trafficaudit.NewWriter(dir, "node-a", func() time.Time { return now }, fixedLimits(trafficaudit.Limits{MaxFileBytes: 5000}))

		require.NoError(t, writer.WriteRecord(makeRec(strings.Repeat("x ", 1200))))
		require.NoError(t, writer.WriteRecord(makeRec("part1-first")))
		require.NoError(t, writer.WriteRecord(makeRec("part1-second")))
		writer.Maintain()
		writer.Close()

		part0 := readAuditFile(t, filepath.Join(dir, "traffic-audit-node-a-2026122314.jsonl.zst"))
		part1Lines := strings.Split(strings.TrimSuffix(readAuditFile(t, filepath.Join(dir, "traffic-audit-node-a-2026122314.1.jsonl")), "\n"), "\n")
		assert.Contains(t, part0, imgA)
		require.Len(t, part1Lines, 2)
		assert.Contains(t, part1Lines[0], imgA)
		assert.NotContains(t, part1Lines[0], wantRefA)
		assert.Contains(t, part1Lines[1], wantRefA)
		assert.NotContains(t, part1Lines[1], imgA)
	})
}

func TestCompactPreservesNormalTextCodeAndMalformedPayloads(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 23, 14, 10, 0, 0, time.Local)
	writer := trafficaudit.NewWriter(dir, "node-a", func() time.Time { return now }, fixedLimits(trafficaudit.Limits{}))

	longCode := strings.Repeat("func hello(x int) string { return fmt.Sprintf(\"val=%d\", x) }\n", 120)
	longChinese := strings.Repeat("这是一段正常的企业合规审计中文文本内容，包含标点符号和空格。", 200)
	shortB64 := makeTestBase64(77, 1000) // ~1336 chars, below 4096 raw threshold
	malformedSSE := "data: {\"partial\": \"unterminated quote\ndata: {\"ok\":\"still valid\"}\n"

	payload1 := fmt.Sprintf(`{"code":%q,"zh":%q,"small":"%s"}`, longCode, longChinese, shortB64)
	for i := 0; i < 2; i++ {
		require.NoError(t, writer.WriteRecord(&trafficaudit.Record{
			Node:   "node-a",
			Method: "POST",
			Path:   "/v1/chat/completions",
			UpstreamCalls: []trafficaudit.UpstreamRecord{
				{
					Attempt:      1,
					RequestBody:  &trafficaudit.Body{Size: len(payload1), Text: payload1},
					ResponseBody: &trafficaudit.Body{Size: len(malformedSSE), Text: malformedSSE},
				},
			},
		}))
	}
	writer.Close()

	lines := strings.Split(strings.TrimSuffix(readAuditFile(t, filepath.Join(dir, "traffic-audit-node-a-2026122314.jsonl")), "\n"), "\n")
	require.Len(t, lines, 2)
	for i, line := range lines {
		var rec trafficaudit.Record
		require.NoError(t, json.Unmarshal([]byte(line), &rec), "line %d", i)
		assert.Equal(t, payload1, rec.UpstreamCalls[0].RequestBody.Text)
		assert.Equal(t, malformedSSE, rec.UpstreamCalls[0].ResponseBody.Text)
	}
}

func TestCompactAndZstdCLICompatibility(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 23, 14, 10, 0, 0, time.Local)
	writer := trafficaudit.NewWriter(dir, "node-a", func() time.Time { return now }, fixedLimits(trafficaudit.Limits{}))

	sharedImage := makeTestBase64(99, 75*1024) // ~100 KiB base64 image carried across all turns
	var historyItems []string
	historyItems = append(historyItems, fmt.Sprintf(`{"type":"input_image","image_url":"data:image/png;base64,%s"}`, sharedImage))

	var totalRawBytes int
	const turns = 15
	for turn := 1; turn <= turns; turn++ {
		enc := makeTestBase64(byte(turn), 48*1024) // ~64 KiB encrypted_content per reasoning turn
		historyItems = append(historyItems,
			fmt.Sprintf(`{"type":"reasoning","id":"rs_%02d","encrypted_content":"%s","summary":[{"type":"summary_text","text":"Step %d analysis of repository code and architecture."}]}`, turn, enc, turn),
			fmt.Sprintf(`{"type":"message","role":"user","content":"Turn %d follow-up question referencing previous analysis."}`, turn),
		)
		reqBody := `{"model":"gpt-5.3-codex","input":[` + strings.Join(historyItems, ",") + `]}`
		respSSE := fmt.Sprintf("event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"output\":[{\"type\":\"reasoning\",\"encrypted_content\":\"%s\"}]}}\n\n", enc)
		totalRawBytes += len(reqBody) + len(respSSE)

		require.NoError(t, writer.WriteRecord(&trafficaudit.Record{
			Node:   "node-a",
			Method: "POST",
			Path:   "/responses",
			Model:  "gpt-5.3-codex",
			Status: 200,
			UpstreamCalls: []trafficaudit.UpstreamRecord{
				{
					Attempt:      1,
					RequestBody:  &trafficaudit.Body{Size: len(reqBody), Text: reqBody},
					ResponseBody: &trafficaudit.Body{Size: len(respSSE), Text: respSSE},
				},
			},
		}))
	}

	now = now.Add(time.Hour)
	writer.Maintain()
	writer.Close()

	zstPath := filepath.Join(dir, "traffic-audit-node-a-2026122314.jsonl.zst")
	stat, err := os.Stat(zstPath)
	require.NoError(t, err)
	// Raw payloads exceed 10 MiB; compacted + zstd archive should be well under 256 KiB.
	assert.Greater(t, totalRawBytes, 8*1024*1024)
	assert.Less(t, stat.Size(), int64(256*1024), "expected high compression ratio: raw=%d zst=%d", totalRawBytes, stat.Size())

	decoded := readAuditFile(t, zstPath)
	lines := strings.Split(strings.TrimSuffix(decoded, "\n"), "\n")
	require.Len(t, lines, turns)

	var records []trafficaudit.Record
	for _, line := range lines {
		var rec trafficaudit.Record
		require.NoError(t, json.Unmarshal([]byte(line), &rec))
		records = append(records, rec)
	}
	reconstructed := reconstructFileRecords(t, records)
	for i, rec := range reconstructed {
		assert.Contains(t, rec.UpstreamCalls[0].RequestBody.Text, "data:image/png;base64,"+sharedImage, "turn %d must losslessly restore shared image", i+1)
	}

	// Verify standard zstd CLI decompresses our archive with zero extra flags.
	if _, err := exec.LookPath("zstd"); err == nil {
		//nolint:gosec // test verifies local zstd CLI compatibility on a temp archive path
		testCmd := exec.Command("zstd", "-t", zstPath)
		out, err := testCmd.CombinedOutput()
		require.NoError(t, err, "zstd -t failed: %s", string(out))

		//nolint:gosec // test verifies local zstd CLI compatibility on a temp archive path
		decCmd := exec.Command("zstd", "-dc", zstPath)
		cliDecoded, err := decCmd.Output()
		require.NoError(t, err)
		assert.Equal(t, decoded, string(cliDecoded))
	}
}
