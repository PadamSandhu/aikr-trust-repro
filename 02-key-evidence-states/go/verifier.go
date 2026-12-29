// Package kesverify implements a clean-room Go verifier for the W3C AI KR
// Trust Task Force key-evidence-states-v0 fixture suite, built directly from
// README.md without reading the Python reference script check.py.
package kesverify

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
)

var (
	durationPattern  = regexp.MustCompile(`^P(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)S)?)?$`)
	sha256SumsLineRE = regexp.MustCompile(`^([0-9a-f]{64}) [ *](.+)$`)
)

// Outcome holds the three-valued result, relying-party decision, and reason code.
type Outcome struct {
	Result   string `json:"result"`
	Decision string `json:"decision"`
	Reason   string `json:"reason"`
}

// ExpectedSuite models expected.json for C01..C11 and M01..M11.
type ExpectedSuite struct {
	Cases     map[string]Outcome         `json:"cases"`
	Mutations map[string]ExpectedMutItem `json:"mutations"`
}

// ExpectedMutItem adds the base case ID to an Outcome.
type ExpectedMutItem struct {
	Base     string `json:"base"`
	Result   string `json:"result"`
	Decision string `json:"decision"`
	Reason   string `json:"reason"`
}

// PolicyDoc models fixtures/policy.json and policy-open.json.
type PolicyDoc struct {
	Anchor             AnchorKey `json:"anchor"`
	Identifier         string    `json:"identifier"`
	LineageComplete    bool      `json:"lineageComplete"`
	OnUnknown          string    `json:"onUnknown"`
	StalenessBound     string    `json:"stalenessBound"`
	TimestampAuthority TSAKey    `json:"timestampAuthority"`
}

// AnchorKey defines the pinned trust anchor key and its validity window.
type AnchorKey struct {
	Kid        string  `json:"kid"`
	PublicKey  string  `json:"publicKey"`
	ValidFrom  string  `json:"validFrom"`
	ValidUntil *string `json:"validUntil"`
}

// TSAKey defines the pinned timestamp authority key.
type TSAKey struct {
	Kid       string `json:"kid"`
	PublicKey string `json:"publicKey"`
}

// CaseDoc models fixtures/cases/C*.json.
type CaseDoc struct {
	EvaluationInstant string     `json:"evaluationInstant"`
	ID                string     `json:"id"`
	Lookup            LookupInfo `json:"lookup"`
	Policy            string     `json:"policy"`
	Situation         string     `json:"situation"`
	Statement         string     `json:"statement"`
}

// LookupInfo records how and when the key history was fetched.
type LookupInfo struct {
	Document  string `json:"document,omitempty"`
	Error     string `json:"error,omitempty"`
	FetchedAt string `json:"fetchedAt"`
	Method    string `json:"method"`
	SHA256    string `json:"sha256,omitempty"`
	Source    string `json:"source"`
	Status    string `json:"status"`
}

// SignatureBlock holds an Ed25519 signature over RFC 8785 JCS payload bytes.
type SignatureBlock struct {
	Alg   string `json:"alg"`
	Kid   string `json:"kid"`
	Value string `json:"value"`
}

// TimestampToken attaches a TSA signature over {"payload","sig"} of a signed object.
type TimestampToken struct {
	Payload json.RawMessage `json:"payload"`
	Sig     json.RawMessage `json:"sig"`
}

// StatementDoc models fixtures/statements/*.json.
type StatementDoc struct {
	Payload   json.RawMessage `json:"payload"`
	Sig       json.RawMessage `json:"sig"`
	Timestamp *TimestampToken `json:"timestamp,omitempty"`
}

// LineageEntry models one signed key-succession link in history.lineage.
type LineageEntry struct {
	Payload   json.RawMessage `json:"payload"`
	Sig       json.RawMessage `json:"sig"`
	Timestamp *TimestampToken `json:"timestamp,omitempty"`
}

// RevocationEntry models one signed revocation item in history.revocations.
type RevocationEntry struct {
	Payload json.RawMessage `json:"payload"`
	Sig     json.RawMessage `json:"sig"`
}

// HistoryDoc models fixtures/history/*.json. A nil Revocations pointer indicates
// an absent revocation list (NO_STATUS_SOURCE), distinct from an empty slice.
type HistoryDoc struct {
	Identifier  string             `json:"identifier"`
	Keys        []json.RawMessage  `json:"keys"`
	Lineage     []LineageEntry     `json:"lineage"`
	Revocations *[]RevocationEntry `json:"revocations,omitempty"`
}

// Bundle groups the in-memory inputs for evaluating a single case or mutation.
type Bundle struct {
	CaseDoc         CaseDoc
	PolicyDoc       PolicyDoc
	StatementDoc    StatementDoc
	RawHistoryBytes []byte
}

// Mismatch records any divergence from expected.json.
type Mismatch struct {
	ID   string  `json:"id"`
	Want Outcome `json:"want"`
	Got  Outcome `json:"got"`
}

// SuiteReport summarizes a full verification run against SHA256SUMS and expected.json.
type SuiteReport struct {
	Engine              string             `json:"engine"`
	SHA256FilesVerified int                `json:"sha256FilesVerified"`
	Passed              int                `json:"passed"`
	Total               int                `json:"total"`
	Cases               map[string]Outcome `json:"cases"`
	Mutations           map[string]Outcome `json:"mutations"`
	Mismatches          []Mismatch         `json:"mismatches"`
}

type resolvedKey struct {
	kid        string
	publicKey  string
	validFrom  string
	validUntil *string
}

type lineageOutcome struct {
	status string
	reason string
	hasKey bool
	key    resolvedKey
}

type revocationOutcome struct {
	status        string
	effectiveTime *time.Time
}

type signedEnvelope struct {
	payload json.RawMessage
	sig     json.RawMessage
}

func checkNoRawUnpairedSurrogates(rawJSON []byte) error {
	var inStr bool
	for i := 0; i < len(rawJSON); i++ {
		b := rawJSON[i]
		if !inStr {
			if b == '"' {
				inStr = true
			}
			continue
		}
		if b == '"' {
			inStr = false
			continue
		}
		if b != '\\' {
			continue
		}
		if i+1 >= len(rawJSON) {
			return errors.New("unterminated json escape")
		}
		if rawJSON[i+1] != 'u' {
			i++
			continue
		}
		if i+5 >= len(rawJSON) {
			return errors.New("truncated unicode escape")
		}
		u1, err := strconv.ParseUint(string(rawJSON[i+2:i+6]), 16, 16)
		if err != nil {
			return fmt.Errorf("invalid unicode escape: %w", err)
		}
		if u1 >= 0xDC00 && u1 <= 0xDFFF {
			return errors.New("rfc 8785 forbids lone low utf-16 surrogate")
		}
		if u1 >= 0xD800 && u1 <= 0xDBFF {
			if i+11 >= len(rawJSON) || rawJSON[i+6] != '\\' || rawJSON[i+7] != 'u' {
				return errors.New("rfc 8785 forbids unpaired high utf-16 surrogate")
			}
			u2, err := strconv.ParseUint(string(rawJSON[i+8:i+12]), 16, 16)
			if err != nil || u2 < 0xDC00 || u2 > 0xDFFF {
				return errors.New("rfc 8785 forbids invalid utf-16 surrogate pair")
			}
			i += 11
			continue
		}
		i += 5
	}
	return nil
}

// DecodeStrictJSON parses rawJSON enforcing I-JSON / RFC 8785 rules:
// no duplicate object keys, no unpaired UTF-16 surrogates, and no trailing tokens.
func DecodeStrictJSON(rawJSON []byte) (any, error) {
	if err := checkNoRawUnpairedSurrogates(rawJSON); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(rawJSON))
	dec.UseNumber()

	val, err := readStrictTokenValue(dec)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("trailing data after root json value")
	}
	return val, nil
}

func readStrictTokenValue(dec *json.Decoder) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	delim, isDelim := tok.(json.Delim)
	if !isDelim {
		return tok, nil
	}
	switch delim {
	case '{':
		obj := map[string]any{}
		for dec.More() {
			kTok, err := dec.Token()
			if err != nil {
				return nil, err
			}
			key, ok := kTok.(string)
			if !ok {
				return nil, errors.New("expected string key in json object")
			}
			if _, dup := obj[key]; dup {
				return nil, fmt.Errorf("duplicate json object key %q", key)
			}
			v, err := readStrictTokenValue(dec)
			if err != nil {
				return nil, err
			}
			obj[key] = v
		}
		endTok, err := dec.Token()
		if err != nil || endTok != json.Delim('}') {
			return nil, errors.New("expected closing '}' in json object")
		}
		return obj, nil
	case '[':
		arr := []any{}
		for dec.More() {
			item, err := readStrictTokenValue(dec)
			if err != nil {
				return nil, err
			}
			arr = append(arr, item)
		}
		endTok, err := dec.Token()
		if err != nil || endTok != json.Delim(']') {
			return nil, errors.New("expected closing ']' in json array")
		}
		return arr, nil
	default:
		return nil, fmt.Errorf("unexpected json delimiter %v", delim)
	}
}

// CanonicalizeJCS converts arbitrary JSON bytes into RFC 8785 (JCS) canonical UTF-8 bytes.
func CanonicalizeJCS(rawJSON []byte) ([]byte, error) {
	val, err := DecodeStrictJSON(rawJSON)
	if err != nil {
		return nil, fmt.Errorf("decoding json for jcs: %w", err)
	}
	var buf bytes.Buffer
	if err := writeJCSValue(&buf, val); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func writeJCSValue(buf *bytes.Buffer, v any) error {
	switch val := v.(type) {
	case nil:
		buf.WriteString("null")
		return nil
	case bool:
		if val {
			buf.WriteString("true")
			return nil
		}
		buf.WriteString("false")
		return nil
	case json.Number:
		return writeJCSNumber(buf, val)
	case string:
		writeJCSString(buf, val)
		return nil
	case []any:
		buf.WriteByte('[')
		for i, item := range val {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeJCSValue(buf, item); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
		return nil
	case map[string]any:
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		slices.SortFunc(keys, compareUTF16CodeUnits)
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			writeJCSString(buf, k)
			buf.WriteByte(':')
			if err := writeJCSValue(buf, val[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
		return nil
	default:
		return fmt.Errorf("unsupported jcs value type %T", v)
	}
}

// writeJCSNumber implements RFC 8785 Section 3.2.2.3 (ECMA-262 Number::toString on IEEE-754 binary64).
func writeJCSNumber(buf *bytes.Buffer, num json.Number) error {
	f64, err := num.Float64()
	if err != nil || math.IsNaN(f64) || math.IsInf(f64, 0) {
		return fmt.Errorf("invalid jcs number %q", num.String())
	}
	if f64 == 0 {
		buf.WriteByte('0')
		return nil
	}
	if f64 < 0 {
		buf.WriteByte('-')
		f64 = -f64
	}
	sci := strconv.FormatFloat(f64, 'e', -1, 64)
	eIdx := strings.IndexByte(sci, 'e')
	mantissa := strings.ReplaceAll(sci[:eIdx], ".", "")
	exp, err := strconv.Atoi(sci[eIdx+1:])
	if err != nil {
		return err
	}
	k := len(mantissa)
	n := exp + 1

	switch {
	case k <= n && n <= 21:
		buf.WriteString(mantissa)
		buf.WriteString(strings.Repeat("0", n-k))
	case 0 < n && n < k:
		buf.WriteString(mantissa[:n])
		buf.WriteByte('.')
		buf.WriteString(mantissa[n:])
	case -5 <= n && n <= 0:
		buf.WriteString("0.")
		buf.WriteString(strings.Repeat("0", -n))
		buf.WriteString(mantissa)
	default:
		if k == 1 {
			buf.WriteString(mantissa)
		} else {
			buf.WriteByte(mantissa[0])
			buf.WriteByte('.')
			buf.WriteString(mantissa[1:])
		}
		buf.WriteByte('e')
		if exp >= 0 {
			buf.WriteByte('+')
			buf.WriteString(strconv.Itoa(exp))
		} else {
			buf.WriteByte('-')
			buf.WriteString(strconv.Itoa(-exp))
		}
	}
	return nil
}

func writeJCSString(buf *bytes.Buffer, s string) {
	buf.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			buf.WriteString(`\"`)
		case '\\':
			buf.WriteString(`\\`)
		case '\b':
			buf.WriteString(`\b`)
		case '\f':
			buf.WriteString(`\f`)
		case '\n':
			buf.WriteString(`\n`)
		case '\r':
			buf.WriteString(`\r`)
		case '\t':
			buf.WriteString(`\t`)
		default:
			if r < 0x20 {
				buf.WriteString(fmt.Sprintf(`\u%04x`, r))
				continue
			}
			buf.WriteRune(r)
		}
	}
	buf.WriteByte('"')
}

func compareUTF16CodeUnits(a, b string) int {
	au := utf16.Encode([]rune(a))
	bu := utf16.Encode([]rune(b))
	return slices.Compare(au, bu)
}

func sha256HexBytes(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// ReadContainedFile reads relPath strictly within baseDir, rejecting traversal and external symlinks.
func ReadContainedFile(baseDir, relPath string) ([]byte, error) {
	if relPath == "" || strings.ContainsRune(relPath, '\\') || filepath.IsAbs(relPath) {
		return nil, fmt.Errorf("disallowed path %q", relPath)
	}
	nativeRel := filepath.FromSlash(relPath)
	if !filepath.IsLocal(nativeRel) {
		return nil, fmt.Errorf("non-local path %q", relPath)
	}
	realBase, err := filepath.EvalSymlinks(baseDir)
	if err != nil {
		return nil, err
	}
	realTarget, err := filepath.EvalSymlinks(filepath.Join(realBase, nativeRel))
	if err != nil {
		return nil, err
	}
	prefix := realBase + string(filepath.Separator)
	if !strings.HasPrefix(realTarget, prefix) {
		return nil, fmt.Errorf("path %q escapes suite directory", relPath)
	}
	return os.ReadFile(realTarget)
}

// DecodeBase64URLExact decodes canonical unpadded base64url bytes of exactLen, rejecting non-zero trailing bits.
func DecodeBase64URLExact(input string, exactLen int) ([]byte, error) {
	if input == "" || strings.ContainsAny(input, "=\r\n") {
		return nil, errors.New("non-canonical base64url input")
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(input)
	if err != nil || len(decoded) != exactLen {
		return nil, errors.New("invalid base64url length or encoding")
	}
	return decoded, nil
}

func decodeExactObject(rawJSON json.RawMessage) (map[string]any, error) {
	val, err := DecodeStrictJSON(rawJSON)
	if err != nil {
		return nil, err
	}
	obj, ok := val.(map[string]any)
	if !ok {
		return nil, errors.New("expected json object")
	}
	return obj, nil
}

func mapString(m map[string]any, key string) (string, bool) {
	v, exists := m[key]
	if !exists {
		return "", false
	}
	s, ok := v.(string)
	return s, ok
}

func mapOptionalStringPtr(m map[string]any, key string) (*string, bool) {
	v, exists := m[key]
	if !exists || v == nil {
		return nil, true
	}
	s, ok := v.(string)
	if !ok {
		return nil, false
	}
	return &s, true
}

func parseSigBlockExact(rawSig json.RawMessage) (SignatureBlock, bool) {
	m, err := decodeExactObject(rawSig)
	if err != nil {
		return SignatureBlock{}, false
	}
	alg, okAlg := mapString(m, "alg")
	kid, okKid := mapString(m, "kid")
	val, okVal := mapString(m, "value")
	if !okAlg || !okKid || !okVal {
		return SignatureBlock{}, false
	}
	return SignatureBlock{Alg: alg, Kid: kid, Value: val}, true
}

func verifyEd25519JCS(pubKeyB64u string, env signedEnvelope, wantKid string) bool {
	sig, ok := parseSigBlockExact(env.sig)
	if !ok || sig.Alg != "Ed25519" || sig.Kid != wantKid {
		return false
	}
	pubBytes, err := DecodeBase64URLExact(pubKeyB64u, ed25519.PublicKeySize)
	if err != nil {
		return false
	}
	sigBytes, err := DecodeBase64URLExact(sig.Value, ed25519.SignatureSize)
	if err != nil {
		return false
	}
	jcsBytes, err := CanonicalizeJCS(env.payload)
	if err != nil {
		return false
	}
	return ed25519.Verify(ed25519.PublicKey(pubBytes), jcsBytes, sigBytes)
}

func verifyTimestampToken(stamped signedEnvelope, ts *TimestampToken, tsa TSAKey) (time.Time, bool) {
	if ts == nil {
		return time.Time{}, false
	}
	m, err := decodeExactObject(ts.Payload)
	if err != nil {
		return time.Time{}, false
	}
	tsType, okType := mapString(m, "type")
	digest, okDig := mapString(m, "digest")
	timeStr, okTime := mapString(m, "time")
	if !okType || !okDig || !okTime || tsType != "timestamp" {
		return time.Time{}, false
	}

	envRaw, err := json.Marshal(struct {
		Payload json.RawMessage `json:"payload"`
		Sig     json.RawMessage `json:"sig"`
	}{
		Payload: stamped.payload,
		Sig:     stamped.sig,
	})
	if err != nil {
		return time.Time{}, false
	}
	envJCS, err := CanonicalizeJCS(envRaw)
	if err != nil {
		return time.Time{}, false
	}
	if digest != "sha256:"+sha256HexBytes(envJCS) {
		return time.Time{}, false
	}
	if !verifyEd25519JCS(tsa.PublicKey, signedEnvelope{payload: ts.Payload, sig: ts.Sig}, tsa.Kid) {
		return time.Time{}, false
	}
	parsedTime, err := time.Parse(time.RFC3339Nano, timeStr)
	if err != nil || !strings.HasSuffix(timeStr, "Z") {
		return time.Time{}, false
	}
	return parsedTime.UTC(), true
}

// ParseISODuration parses PnDTnHnMnS durations, rejecting empty P / PT and int64 overflow.
func ParseISODuration(iso string) (time.Duration, error) {
	if iso == "P" || strings.HasSuffix(iso, "T") {
		return 0, fmt.Errorf("unsupported iso-8601 duration %q", iso)
	}
	m := durationPattern.FindStringSubmatch(iso)
	if m == nil {
		return 0, fmt.Errorf("unsupported iso-8601 duration %q", iso)
	}
	parsePart := func(s string) (int64, error) {
		if s == "" {
			return 0, nil
		}
		v, err := strconv.ParseInt(s, 10, 64)
		if err != nil || v > 10_000_000 {
			return 0, fmt.Errorf("duration component out of range %q", s)
		}
		return v, nil
	}
	days, err := parsePart(m[1])
	if err != nil {
		return 0, err
	}
	hours, err := parsePart(m[2])
	if err != nil {
		return 0, err
	}
	minutes, err := parsePart(m[3])
	if err != nil {
		return 0, err
	}
	seconds, err := parsePart(m[4])
	if err != nil {
		return 0, err
	}
	totalSeconds := ((days*24+hours)*60+minutes)*60 + seconds
	if totalSeconds > math.MaxInt64/int64(time.Second) {
		return 0, fmt.Errorf("duration overflow %q", iso)
	}
	return time.Duration(totalSeconds) * time.Second, nil
}

func parseUTCInstant(iso string) (time.Time, error) {
	if !strings.HasSuffix(iso, "Z") {
		return time.Time{}, fmt.Errorf("timestamp must end with Z: %q", iso)
	}
	t, err := time.Parse(time.RFC3339Nano, iso)
	if err != nil {
		return time.Time{}, err
	}
	return t.UTC(), nil
}

func inInterval(t time.Time, validFrom string, validUntil *string) (bool, error) {
	from, err := parseUTCInstant(validFrom)
	if err != nil {
		return false, err
	}
	if t.Before(from) {
		return false, nil
	}
	if validUntil != nil {
		until, err := parseUTCInstant(*validUntil)
		if err != nil {
			return false, err
		}
		if !t.Before(until) {
			return false, nil
		}
	}
	return true, nil
}

func evaluateRevocationsForKey(history HistoryDoc, policyID string, key resolvedKey) revocationOutcome {
	if history.Revocations == nil {
		return revocationOutcome{status: "no_source"}
	}
	var earliest *time.Time
	for _, entry := range *history.Revocations {
		pm, pErr := decodeExactObject(entry.Payload)
		sig, sigOK := parseSigBlockExact(entry.Sig)
		payloadKid, hasPayloadKid := "", false
		if pErr == nil {
			payloadKid, hasPayloadKid = mapString(pm, "kid")
		}
		targetsKey := (hasPayloadKid && payloadKid == key.kid) || (sigOK && sig.Kid == key.kid)
		if !targetsKey {
			continue
		}
		if pErr != nil {
			return revocationOutcome{status: "unverifiable"}
		}
		rType, okType := mapString(pm, "type")
		rID, okID := mapString(pm, "identifier")
		effStr, okEff := mapString(pm, "effectiveFrom")
		validShape := okType && okID && okEff && hasPayloadKid &&
			rType == "revocation" &&
			rID == policyID &&
			payloadKid == key.kid
		if !validShape {
			return revocationOutcome{status: "unverifiable"}
		}
		effTime, err := parseUTCInstant(effStr)
		if err != nil {
			return revocationOutcome{status: "unverifiable"}
		}
		if !verifyEd25519JCS(key.publicKey, signedEnvelope{payload: entry.Payload, sig: entry.Sig}, key.kid) {
			return revocationOutcome{status: "unverifiable"}
		}
		if earliest == nil || effTime.Before(*earliest) {
			tCopy := effTime
			earliest = &tCopy
		}
	}
	return revocationOutcome{status: "ok", effectiveTime: earliest}
}

type parsedLineageLink struct {
	entry       LineageEntry
	predecessor string
	nextKey     resolvedKey
}

func extractMatchingLineageLinks(history HistoryDoc, policyID string) []parsedLineageLink {
	links := []parsedLineageLink{}
	for _, entry := range history.Lineage {
		pm, err := decodeExactObject(entry.Payload)
		if err != nil {
			continue
		}
		lType, okType := mapString(pm, "type")
		lID, okID := mapString(pm, "identifier")
		pred, okPred := mapString(pm, "predecessor")
		succ, okSucc := mapString(pm, "successor")
		succPub, okPub := mapString(pm, "successorPublicKey")
		succFrom, okFrom := mapString(pm, "successorValidFrom")
		succUntil, okUntil := mapOptionalStringPtr(pm, "successorValidUntil")
		isValid := okType && okID && okPred && okSucc && okPub && okFrom && okUntil &&
			lType == "lineage" && lID == policyID && succ != ""
		if !isValid {
			continue
		}
		links = append(links, parsedLineageLink{
			entry:       entry,
			predecessor: pred,
			nextKey: resolvedKey{
				kid:        succ,
				publicKey:  succPub,
				validFrom:  succFrom,
				validUntil: succUntil,
			},
		})
	}
	return links
}

func hasStructuralLineagePath(links []parsedLineageLink, anchorKid, targetKid string) bool {
	visited := map[string]bool{anchorKid: true}
	queue := []string{anchorKid}
	for len(queue) > 0 {
		curr := queue[0]
		queue = queue[1:]
		for _, link := range links {
			if link.predecessor != curr {
				continue
			}
			if link.nextKey.kid == targetKid {
				return true
			}
			if !visited[link.nextKey.kid] {
				visited[link.nextKey.kid] = true
				queue = append(queue, link.nextKey.kid)
			}
		}
	}
	return false
}

func resolveLineageChain(policy PolicyDoc, history HistoryDoc, targetKid string) lineageOutcome {
	if targetKid == "" {
		return lineageOutcome{status: "fail", reason: "BAD_LINEAGE"}
	}
	anchor := resolvedKey{
		kid:        policy.Anchor.Kid,
		publicKey:  policy.Anchor.PublicKey,
		validFrom:  policy.Anchor.ValidFrom,
		validUntil: policy.Anchor.ValidUntil,
	}
	if targetKid == anchor.kid {
		return lineageOutcome{status: "pass", hasKey: true, key: anchor}
	}

	links := extractMatchingLineageLinks(history, policy.Identifier)
	if !hasStructuralLineagePath(links, anchor.kid, targetKid) {
		if policy.LineageComplete {
			return lineageOutcome{status: "fail", reason: "NO_LINEAGE"}
		}
		return lineageOutcome{status: "unknown", reason: "LINEAGE_NOT_ESTABLISHED"}
	}

	type queueNode struct {
		key           resolvedKey
		visited       []string
		unknownReason string
	}
	stateKey := func(k resolvedKey, unk string) string {
		untilStr := ""
		if k.validUntil != nil {
			untilStr = *k.validUntil
		}
		return k.kid + "|" + k.publicKey + "|" + k.validFrom + "|" + untilStr + "|" + unk
	}

	seen := map[string]bool{stateKey(anchor, ""): true}
	queue := []queueNode{{
		key:     anchor,
		visited: []string{anchor.kid},
	}}

	var sawOutsideInterval bool
	var fallbackUnknown *lineageOutcome

	for len(queue) > 0 {
		curr := queue[0]
		queue = queue[1:]

		for _, link := range links {
			if link.predecessor != curr.key.kid || slices.Contains(curr.visited, link.nextKey.kid) {
				continue
			}
			env := signedEnvelope{payload: link.entry.Payload, sig: link.entry.Sig}
			if !verifyEd25519JCS(curr.key.publicKey, env, curr.key.kid) {
				continue
			}
			tsTime, tsOK := verifyTimestampToken(env, link.entry.Timestamp, policy.TimestampAuthority)
			if !tsOK {
				continue
			}
			inside, err := inInterval(tsTime, curr.key.validFrom, curr.key.validUntil)
			if err != nil || !inside {
				sawOutsideInterval = true
				continue
			}

			predRev := evaluateRevocationsForKey(history, policy.Identifier, curr.key)
			nextUnknown := curr.unknownReason
			switch predRev.status {
			case "unverifiable":
				if nextUnknown == "" {
					nextUnknown = "REVOCATION_UNVERIFIABLE"
				}
			case "no_source":
				if nextUnknown == "" {
					nextUnknown = "NO_STATUS_SOURCE"
				}
			default:
				if predRev.effectiveTime != nil && !tsTime.Before(*predRev.effectiveTime) {
					continue
				}
			}

			if link.nextKey.kid == targetKid {
				if nextUnknown == "" {
					return lineageOutcome{status: "pass", hasKey: true, key: link.nextKey}
				}
				if fallbackUnknown == nil {
					fallbackUnknown = &lineageOutcome{
						status: "unknown",
						reason: nextUnknown,
						hasKey: true,
						key:    link.nextKey,
					}
				}
				continue
			}

			sk := stateKey(link.nextKey, nextUnknown)
			if !seen[sk] {
				seen[sk] = true
				queue = append(queue, queueNode{
					key:           link.nextKey,
					visited:       append(slices.Clone(curr.visited), link.nextKey.kid),
					unknownReason: nextUnknown,
				})
			}
		}
	}

	if fallbackUnknown != nil {
		return *fallbackUnknown
	}
	failReason := "BAD_LINEAGE"
	if sawOutsideInterval {
		failReason = "LINEAGE_OUTSIDE_INTERVAL"
	}
	return lineageOutcome{status: "fail", reason: failReason}
}

func makeDecision(result string, policy PolicyDoc) string {
	switch result {
	case "pass":
		return "admit"
	case "fail":
		return "refuse"
	default:
		if policy.OnUnknown != "" {
			return policy.OnUnknown
		}
		return "hold"
	}
}

// EvaluateBundle runs the 8 ordered checks in key-evidence-states-v0/README.md.
func EvaluateBundle(b Bundle) (Outcome, error) {
	evalTime, err := parseUTCInstant(b.CaseDoc.EvaluationInstant)
	if err != nil {
		return Outcome{}, fmt.Errorf("parsing evaluationInstant: %w", err)
	}
	stalenessBound, err := ParseISODuration(b.PolicyDoc.StalenessBound)
	if err != nil {
		return Outcome{}, err
	}

	// 1. source
	if b.CaseDoc.Lookup.Status != "ok" || b.RawHistoryBytes == nil {
		return Outcome{
			Result:   "could-not-determine",
			Decision: makeDecision("could-not-determine", b.PolicyDoc),
			Reason:   "SOURCE_UNAVAILABLE",
		}, nil
	}

	// 2. history-digest
	if sha256HexBytes(b.RawHistoryBytes) != b.CaseDoc.Lookup.SHA256 {
		return Outcome{
			Result:   "fail",
			Decision: makeDecision("fail", b.PolicyDoc),
			Reason:   "HISTORY_DIGEST_MISMATCH",
		}, nil
	}

	if _, err := DecodeStrictJSON(b.RawHistoryBytes); err != nil {
		return Outcome{}, fmt.Errorf("validating strict history json: %w", err)
	}
	var history HistoryDoc
	if err := json.Unmarshal(b.RawHistoryBytes, &history); err != nil {
		return Outcome{}, fmt.Errorf("decoding history json: %w", err)
	}

	failures := []string{}
	unknowns := []string{}

	// 3. freshness
	fetchedAt, err := parseUTCInstant(b.CaseDoc.Lookup.FetchedAt)
	if err != nil {
		return Outcome{}, fmt.Errorf("parsing fetchedAt: %w", err)
	}
	lookupAge := evalTime.Sub(fetchedAt)
	if lookupAge > stalenessBound || lookupAge < 0 {
		unknowns = append(unknowns, "STALE_LOOKUP")
	}

	// 4. lineage
	stmtSig, stmtSigOK := parseSigBlockExact(b.StatementDoc.Sig)
	targetKid := ""
	if stmtSigOK {
		targetKid = stmtSig.Kid
	}
	lin := resolveLineageChain(b.PolicyDoc, history, targetKid)
	switch lin.status {
	case "fail":
		failures = append(failures, lin.reason)
	case "unknown":
		unknowns = append(unknowns, lin.reason)
	}

	// 5. signature (runs whenever leaf key was resolved so fail outranks could-not-determine)
	if lin.hasKey {
		pm, pErr := decodeExactObject(b.StatementDoc.Payload)
		domainOK := false
		if pErr == nil {
			sType, okType := mapString(pm, "type")
			sID, okID := mapString(pm, "identifier")
			sKid, hasKid := mapString(pm, "kid")
			_, rawHasKid := pm["kid"]
			kidOK := !rawHasKid || (hasKid && sKid == lin.key.kid)
			domainOK = okType && sType == "statement" && okID && sID == b.PolicyDoc.Identifier && kidOK
		}
		stmtEnv := signedEnvelope{payload: b.StatementDoc.Payload, sig: b.StatementDoc.Sig}
		if !domainOK || !verifyEd25519JCS(lin.key.publicKey, stmtEnv, lin.key.kid) {
			failures = append(failures, "BAD_SIGNATURE")
		}
	}

	// 6. signing-time
	signingTime := evalTime
	var signingTimeAttested bool
	var timestampFailed bool
	if b.StatementDoc.Timestamp != nil {
		stmtEnv := signedEnvelope{payload: b.StatementDoc.Payload, sig: b.StatementDoc.Sig}
		tsTime, tsOK := verifyTimestampToken(stmtEnv, b.StatementDoc.Timestamp, b.PolicyDoc.TimestampAuthority)
		if !tsOK {
			failures = append(failures, "BAD_TIMESTAMP")
			timestampFailed = true
		} else {
			signingTime = tsTime
			signingTimeAttested = true
		}
	}

	// 7. interval & 8. revocation
	if lin.hasKey && !timestampFailed {
		inside, err := inInterval(signingTime, lin.key.validFrom, lin.key.validUntil)
		if err != nil {
			return Outcome{}, err
		}
		if !inside {
			if signingTimeAttested {
				failures = append(failures, "KEY_OUTSIDE_VALIDITY")
			} else {
				unknowns = append(unknowns, "SIGNING_TIME_UNATTESTED")
			}
		}

		rev := evaluateRevocationsForKey(history, b.PolicyDoc.Identifier, lin.key)
		switch rev.status {
		case "no_source":
			unknowns = append(unknowns, "NO_STATUS_SOURCE")
		case "unverifiable":
			unknowns = append(unknowns, "REVOCATION_UNVERIFIABLE")
		default:
			if rev.effectiveTime != nil && !signingTime.Before(*rev.effectiveTime) {
				if signingTimeAttested {
					failures = append(failures, "KEY_REVOKED")
				} else {
					unknowns = append(unknowns, "SIGNING_TIME_UNATTESTED")
				}
			}
		}
	}

	if len(failures) > 0 {
		return Outcome{
			Result:   "fail",
			Decision: makeDecision("fail", b.PolicyDoc),
			Reason:   failures[0],
		}, nil
	}
	if len(unknowns) > 0 {
		return Outcome{
			Result:   "could-not-determine",
			Decision: makeDecision("could-not-determine", b.PolicyDoc),
			Reason:   unknowns[0],
		}, nil
	}

	validNow, err := inInterval(evalTime, lin.key.validFrom, lin.key.validUntil)
	if err != nil {
		return Outcome{}, err
	}
	revNow := evaluateRevocationsForKey(history, b.PolicyDoc.Identifier, lin.key)
	unrevokedNow := revNow.effectiveTime == nil || evalTime.Before(*revNow.effectiveTime)

	passReason := "OK_HISTORICAL"
	if validNow && unrevokedNow {
		passReason = "OK_CURRENT"
	}
	return Outcome{
		Result:   "pass",
		Decision: makeDecision("pass", b.PolicyDoc),
		Reason:   passReason,
	}, nil
}

// VerifySHA256Sums checks every file listed in SHA256SUMS inside suiteDir with path containment.
func VerifySHA256Sums(suiteDir string) (int, error) {
	sumsRaw, err := ReadContainedFile(suiteDir, "SHA256SUMS")
	if err != nil {
		return 0, err
	}

	var count int
	scanner := bufio.NewScanner(bytes.NewReader(sumsRaw))
	for scanner.Scan() {
		line := strings.TrimRight(scanner.Text(), "\r\n")
		if strings.TrimSpace(line) == "" {
			continue
		}
		m := sha256SumsLineRE.FindStringSubmatch(line)
		if m == nil {
			return 0, fmt.Errorf("malformed SHA256SUMS line %q", line)
		}
		wantHex, relPath := m[1], m[2]
		raw, err := ReadContainedFile(suiteDir, relPath)
		if err != nil {
			return 0, err
		}
		got := sha256HexBytes(raw)
		if got != wantHex {
			return 0, fmt.Errorf("sha256 mismatch on %s: want %s, got %s", relPath, wantHex, got)
		}
		count++
	}
	if err := scanner.Err(); err != nil {
		return 0, err
	}
	return count, nil
}

func unmarshalStrictContained(baseDir, relPath string, dst any) error {
	raw, err := ReadContainedFile(baseDir, relPath)
	if err != nil {
		return err
	}
	if _, err := DecodeStrictJSON(raw); err != nil {
		return fmt.Errorf("%s: %w", relPath, err)
	}
	return json.Unmarshal(raw, dst)
}

// LoadCaseBundle reads fixtures/cases/<caseID>.json and its referenced files inside suiteDir/fixtures.
func LoadCaseBundle(suiteDir, caseID string) (Bundle, error) {
	fixturesDir := filepath.Join(suiteDir, "fixtures")
	var cDoc CaseDoc
	if err := unmarshalStrictContained(fixturesDir, "cases/"+caseID+".json", &cDoc); err != nil {
		return Bundle{}, err
	}
	var pDoc PolicyDoc
	if err := unmarshalStrictContained(fixturesDir, cDoc.Policy, &pDoc); err != nil {
		return Bundle{}, err
	}
	var sDoc StatementDoc
	if err := unmarshalStrictContained(fixturesDir, cDoc.Statement, &sDoc); err != nil {
		return Bundle{}, err
	}

	var rawHist []byte
	if cDoc.Lookup.Status == "ok" && cDoc.Lookup.Document != "" {
		var err error
		rawHist, err = ReadContainedFile(fixturesDir, cDoc.Lookup.Document)
		if err != nil {
			return Bundle{}, err
		}
	}
	return Bundle{
		CaseDoc:         cDoc,
		PolicyDoc:       pDoc,
		StatementDoc:    sDoc,
		RawHistoryBytes: rawHist,
	}, nil
}

func flipFirstB64UByte(b64u string) (string, error) {
	raw, err := base64.RawURLEncoding.Strict().DecodeString(b64u)
	if err != nil || len(raw) == 0 {
		return "", errors.New("invalid base64url for bit flip")
	}
	raw[0] ^= 0xff
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

func flipSigBlockValue(rawSig json.RawMessage) (json.RawMessage, error) {
	sig, ok := parseSigBlockExact(rawSig)
	if !ok {
		return nil, errors.New("invalid signature block")
	}
	flipped, err := flipFirstB64UByte(sig.Value)
	if err != nil {
		return nil, err
	}
	sig.Value = flipped
	return json.Marshal(sig)
}

func updateHistoryWithDigest(b *Bundle, fn func(*HistoryDoc) error) error {
	var h HistoryDoc
	if err := json.Unmarshal(b.RawHistoryBytes, &h); err != nil {
		return err
	}
	if err := fn(&h); err != nil {
		return err
	}
	updated, err := json.MarshalIndent(h, "", "  ")
	if err != nil {
		return err
	}
	updated = append(updated, '\n')
	b.RawHistoryBytes = updated
	b.CaseDoc.Lookup.SHA256 = sha256HexBytes(updated)
	return nil
}

// ApplyMutation transforms a base Bundle according to mutation ID M01..M11.
func ApplyMutation(mutID string, b *Bundle) error {
	switch mutID {
	case "M01":
		raw, err := flipSigBlockValue(b.StatementDoc.Sig)
		if err != nil {
			return err
		}
		b.StatementDoc.Sig = raw
		return nil
	case "M02":
		t, err := parseUTCInstant(b.CaseDoc.EvaluationInstant)
		if err != nil {
			return err
		}
		b.CaseDoc.EvaluationInstant = t.Add(72 * time.Hour).UTC().Format(time.RFC3339)
		return nil
	case "M03":
		return updateHistoryWithDigest(b, func(h *HistoryDoc) error {
			filtered := make([]LineageEntry, 0, len(h.Lineage))
			for _, l := range h.Lineage {
				pm, err := decodeExactObject(l.Payload)
				if err == nil {
					if succ, ok := mapString(pm, "successor"); ok && succ == "k-2026" {
						continue
					}
				}
				filtered = append(filtered, l)
			}
			h.Lineage = filtered
			return nil
		})
	case "M04":
		return updateHistoryWithDigest(b, func(h *HistoryDoc) error {
			raw, err := flipSigBlockValue(h.Lineage[0].Sig)
			if err != nil {
				return err
			}
			h.Lineage[0].Sig = raw
			return nil
		})
	case "M05":
		closed := "2026-01-15T00:00:00Z"
		b.PolicyDoc.Anchor.ValidUntil = &closed
		return nil
	case "M06":
		pm, err := decodeExactObject(b.StatementDoc.Timestamp.Payload)
		if err != nil {
			return err
		}
		timeStr, ok := mapString(pm, "time")
		if !ok {
			return errors.New("missing timestamp time")
		}
		t, err := parseUTCInstant(timeStr)
		if err != nil {
			return err
		}
		pm["time"] = t.Add(time.Second).UTC().Format(time.RFC3339)
		raw, err := json.Marshal(pm)
		if err != nil {
			return err
		}
		b.StatementDoc.Timestamp.Payload = raw
		return nil
	case "M07":
		b.StatementDoc.Timestamp = nil
		return nil
	case "M08":
		return updateHistoryWithDigest(b, func(h *HistoryDoc) error {
			revs := *h.Revocations
			pm, err := decodeExactObject(revs[0].Payload)
			if err != nil {
				return err
			}
			effStr, ok := mapString(pm, "effectiveFrom")
			if !ok {
				return errors.New("missing effectiveFrom")
			}
			t, err := parseUTCInstant(effStr)
			if err != nil {
				return err
			}
			pm["effectiveFrom"] = t.Add(time.Second).UTC().Format(time.RFC3339)
			raw, err := json.Marshal(pm)
			if err != nil {
				return err
			}
			revs[0].Payload = raw
			return nil
		})
	case "M09":
		b.CaseDoc.Lookup = LookupInfo{
			Status:    "unavailable",
			Error:     "connection timed out",
			FetchedAt: b.CaseDoc.Lookup.FetchedAt,
			Method:    b.CaseDoc.Lookup.Method,
			Source:    b.CaseDoc.Lookup.Source,
		}
		b.RawHistoryBytes = nil
		return nil
	case "M10":
		return updateHistoryWithDigest(b, func(h *HistoryDoc) error {
			h.Revocations = nil
			return nil
		})
	case "M11":
		b.RawHistoryBytes = append(slices.Clone(b.RawHistoryBytes), []byte("\n ")...)
		return nil
	default:
		return fmt.Errorf("unknown mutation id %q", mutID)
	}
}

// RunSuite verifies SHA256SUMS and evaluates all cases and mutations in expected.json.
func RunSuite(suiteDir string) (SuiteReport, error) {
	verifiedCount, err := VerifySHA256Sums(suiteDir)
	if err != nil {
		return SuiteReport{}, err
	}

	var exp ExpectedSuite
	if err := unmarshalStrictContained(suiteDir, "expected.json", &exp); err != nil {
		return SuiteReport{}, err
	}

	caseKeys := make([]string, 0, len(exp.Cases))
	for k := range exp.Cases {
		caseKeys = append(caseKeys, k)
	}
	slices.Sort(caseKeys)

	mutKeys := make([]string, 0, len(exp.Mutations))
	for k := range exp.Mutations {
		mutKeys = append(mutKeys, k)
	}
	slices.Sort(mutKeys)

	report := SuiteReport{
		Engine:              "aikr-trust-repro/go-cleanroom",
		SHA256FilesVerified: verifiedCount,
		Cases:               make(map[string]Outcome, len(caseKeys)),
		Mutations:           make(map[string]Outcome, len(mutKeys)),
		Mismatches:          []Mismatch{},
	}

	for _, caseID := range caseKeys {
		want := exp.Cases[caseID]
		bundle, err := LoadCaseBundle(suiteDir, caseID)
		if err != nil {
			return SuiteReport{}, err
		}
		got, err := EvaluateBundle(bundle)
		if err != nil {
			return SuiteReport{}, err
		}
		report.Cases[caseID] = got
		if got != want {
			report.Mismatches = append(report.Mismatches, Mismatch{
				ID:   caseID,
				Want: want,
				Got:  got,
			})
		}
	}

	for _, mutID := range mutKeys {
		wantItem := exp.Mutations[mutID]
		want := Outcome{
			Result:   wantItem.Result,
			Decision: wantItem.Decision,
			Reason:   wantItem.Reason,
		}
		bundle, err := LoadCaseBundle(suiteDir, wantItem.Base)
		if err != nil {
			return SuiteReport{}, err
		}
		if err := ApplyMutation(mutID, &bundle); err != nil {
			return SuiteReport{}, err
		}
		got, err := EvaluateBundle(bundle)
		if err != nil {
			return SuiteReport{}, err
		}
		report.Mutations[mutID] = got
		if got != want {
			report.Mismatches = append(report.Mismatches, Mismatch{
				ID:   mutID,
				Want: want,
				Got:  got,
			})
		}
	}

	report.Total = len(caseKeys) + len(mutKeys)
	report.Passed = report.Total - len(report.Mismatches)
	return report, nil
}
