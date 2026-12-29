package kesverify_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"

	kesverify "github.com/PadamSandhu/aikr-trust-repro/kesverify"
)

func TestCanonicalizeJCS(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		input   string
		want    string
		wantErr bool
	}{
		{
			name:  "sorts keys by UTF-16 code units across BMP and supplementary plane",
			input: "{\"\\uE000\":\"bmp-high\",\"\\uD83D\\uDE00\":\"emoji\",\"a\":\"ascii\"}",
			want:  "{\"a\":\"ascii\",\"😀\":\"emoji\",\"\uE000\":\"bmp-high\"}",
		},
		{
			name:  "strips whitespace and canonicalizes nested arrays and numbers",
			input: "{ \"z\" : [ 1 , -0 , true , null ] , \"a\" : \"ok\" }",
			want:  "{\"a\":\"ok\",\"z\":[1,0,true,null]}",
		},
		{
			name:  "formats IEEE-754 numbers according to ECMA-262 and RFC 8785 Section 3.2.2.3",
			input: "[0,-0,0.000001,1e-7,1000000.0,1e20,1e21,9007199254740993]",
			want:  "[0,0,0.000001,1e-7,1000000,100000000000000000000,1e+21,9007199254740992]",
		},
		{
			name:    "rejects duplicate object keys",
			input:   `{"a":1,"a":2}`,
			wantErr: true,
		},
		{
			name:    "rejects unpaired UTF-16 high surrogate",
			input:   `"bad \uD800 surrogate"`,
			wantErr: true,
		},
		{
			name:    "rejects trailing tokens after root JSON value",
			input:   `{"a":1} {"b":2}`,
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := kesverify.CanonicalizeJCS([]byte(tt.input))
			if tt.wantErr {
				if err == nil {
					t.Fatalf("CanonicalizeJCS(%q) expected error, got %q", tt.input, string(got))
				}
				return
			}
			if err != nil {
				t.Fatalf("CanonicalizeJCS(%q) unexpected error: %v", tt.input, err)
			}
			if string(got) != tt.want {
				t.Errorf("CanonicalizeJCS(%q) = %q, want %q", tt.input, string(got), tt.want)
			}
		})
	}
}

func TestSecurityHardeningControls(t *testing.T) {
	t.Parallel()

	suiteDir := filepath.Clean("..")

	t.Run("rejects path traversal and absolute paths in ReadContainedFile", func(t *testing.T) {
		t.Parallel()
		if _, err := kesverify.ReadContainedFile(suiteDir, "../README.md"); err == nil {
			t.Fatal("expected error for ../ traversal")
		}
		if _, err := kesverify.ReadContainedFile(suiteDir, "/etc/hosts"); err == nil {
			t.Fatal("expected error for absolute path")
		}
	})

	t.Run("rejects non-canonical base64url trailing bits and newlines", func(t *testing.T) {
		t.Parallel()
		canonical := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
		nonCanonical := canonical[:len(canonical)-1] + "B"
		if _, err := kesverify.DecodeBase64URLExact(canonical, 32); err != nil {
			t.Fatalf("expected canonical key to decode: %v", err)
		}
		if _, err := kesverify.DecodeBase64URLExact(nonCanonical, 32); err == nil {
			t.Fatal("expected non-canonical trailing bits to fail")
		}
		if _, err := kesverify.DecodeBase64URLExact(canonical[:10]+"\n"+canonical[10:], 32); err == nil {
			t.Fatal("expected embedded newline to fail")
		}
	})

	t.Run("rejects empty P and PT durations", func(t *testing.T) {
		t.Parallel()
		for _, bad := range []string{"P", "PT", "P1DT"} {
			if _, err := kesverify.ParseISODuration(bad); err == nil {
				t.Errorf("ParseISODuration(%q) expected error", bad)
			}
		}
	})
}

func TestEvaluateBundle_UpstreamSuite(t *testing.T) {
	t.Parallel()

	suiteDir := filepath.Clean("..")
	if _, err := kesverify.VerifySHA256Sums(suiteDir); err != nil {
		t.Fatalf("VerifySHA256Sums(%q) failed: %v", suiteDir, err)
	}

	expRaw, err := os.ReadFile(filepath.Join(suiteDir, "expected.json"))
	if err != nil {
		t.Fatalf("reading expected.json: %v", err)
	}
	var exp kesverify.ExpectedSuite
	if err := json.Unmarshal(expRaw, &exp); err != nil {
		t.Fatalf("unmarshaling expected.json: %v", err)
	}

	caseIDs := make([]string, 0, len(exp.Cases))
	for id := range exp.Cases {
		caseIDs = append(caseIDs, id)
	}
	slices.Sort(caseIDs)

	for _, id := range caseIDs {
		want := exp.Cases[id]
		t.Run("case_"+id, func(t *testing.T) {
			t.Parallel()
			bundle, err := kesverify.LoadCaseBundle(suiteDir, id)
			if err != nil {
				t.Fatalf("LoadCaseBundle(%q): %v", id, err)
			}
			got, err := kesverify.EvaluateBundle(bundle)
			if err != nil {
				t.Fatalf("EvaluateBundle(%q): %v", id, err)
			}
			if got != want {
				t.Errorf("case %s = %+v, want %+v", id, got, want)
			}
		})
	}

	mutIDs := make([]string, 0, len(exp.Mutations))
	for id := range exp.Mutations {
		mutIDs = append(mutIDs, id)
	}
	slices.Sort(mutIDs)

	for _, id := range mutIDs {
		wantItem := exp.Mutations[id]
		want := kesverify.Outcome{
			Result:   wantItem.Result,
			Decision: wantItem.Decision,
			Reason:   wantItem.Reason,
		}
		t.Run("mutation_"+id, func(t *testing.T) {
			t.Parallel()
			bundle, err := kesverify.LoadCaseBundle(suiteDir, wantItem.Base)
			if err != nil {
				t.Fatalf("LoadCaseBundle(%q): %v", wantItem.Base, err)
			}
			if err := kesverify.ApplyMutation(id, &bundle); err != nil {
				t.Fatalf("ApplyMutation(%q): %v", id, err)
			}
			got, err := kesverify.EvaluateBundle(bundle)
			if err != nil {
				t.Fatalf("EvaluateBundle(%q): %v", id, err)
			}
			if got != want {
				t.Errorf("mutation %s (base %s) = %+v, want %+v", id, wantItem.Base, got, want)
			}
		})
	}
}

type testSigner struct {
	kid  string
	pub  string
	priv ed25519.PrivateKey
}

type signedBlob struct {
	payload json.RawMessage
	sig     json.RawMessage
}

func newTestSigner(t *testing.T, kid string) testSigner {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generating ed25519 key: %v", err)
	}
	return testSigner{
		kid:  kid,
		pub:  base64.RawURLEncoding.EncodeToString(pub),
		priv: priv,
	}
}

func signTestPayload(t *testing.T, payload any, s testSigner) signedBlob {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshaling payload: %v", err)
	}
	jcs, err := kesverify.CanonicalizeJCS(raw)
	if err != nil {
		t.Fatalf("canonicalizing payload: %v", err)
	}
	sig := ed25519.Sign(s.priv, jcs)
	sigRaw, err := json.Marshal(kesverify.SignatureBlock{
		Alg:   "Ed25519",
		Kid:   s.kid,
		Value: base64.RawURLEncoding.EncodeToString(sig),
	})
	if err != nil {
		t.Fatalf("marshaling signature block: %v", err)
	}
	return signedBlob{
		payload: raw,
		sig:     sigRaw,
	}
}

func stampTestObject(
	t *testing.T,
	signed signedBlob,
	tsa testSigner,
	timeISO string,
) *kesverify.TimestampToken {
	t.Helper()
	envRaw, err := json.Marshal(struct {
		Payload json.RawMessage `json:"payload"`
		Sig     json.RawMessage `json:"sig"`
	}{
		Payload: signed.payload,
		Sig:     signed.sig,
	})
	if err != nil {
		t.Fatalf("marshaling timestamp envelope: %v", err)
	}
	envJCS, err := kesverify.CanonicalizeJCS(envRaw)
	if err != nil {
		t.Fatalf("canonicalizing timestamp envelope: %v", err)
	}
	sum := sha256.Sum256(envJCS)
	tsBlob := signTestPayload(t, map[string]string{
		"digest": "sha256:" + hex.EncodeToString(sum[:]),
		"time":   timeISO,
		"type":   "timestamp",
	}, tsa)
	return &kesverify.TimestampToken{
		Payload: tsBlob.payload,
		Sig:     tsBlob.sig,
	}
}

func TestEvaluateBundle_MultiHopLineageExtensions(t *testing.T) {
	t.Parallel()

	tsa := newTestSigner(t, "tsa-1")
	k2024 := newTestSigner(t, "k-2024")
	k2025 := newTestSigner(t, "k-2025")
	k2026 := newTestSigner(t, "k-2026")
	k2027 := newTestSigner(t, "k-2027")

	until2025 := "2025-04-01T00:00:00Z"
	policy := kesverify.PolicyDoc{
		Identifier:      "urn:example:multi-hop",
		LineageComplete: true,
		OnUnknown:       "hold",
		StalenessBound:  "PT24H",
		Anchor: kesverify.AnchorKey{
			Kid:        k2024.kid,
			PublicKey:  k2024.pub,
			ValidFrom:  "2024-01-01T00:00:00Z",
			ValidUntil: &until2025,
		},
		TimestampAuthority: kesverify.TSAKey{
			Kid:       tsa.kid,
			PublicKey: tsa.pub,
		},
	}

	type linkSpec struct {
		pred  testSigner
		succ  testSigner
		from  string
		until *string
		ts    string
	}
	makeLink := func(spec linkSpec) kesverify.LineageEntry {
		signed := signTestPayload(t, map[string]any{
			"identifier":          policy.Identifier,
			"predecessor":         spec.pred.kid,
			"successor":           spec.succ.kid,
			"successorPublicKey":  spec.succ.pub,
			"successorValidFrom":  spec.from,
			"successorValidUntil": spec.until,
			"type":                "lineage",
		}, spec.pred)
		return kesverify.LineageEntry{
			Payload: signed.payload,
			Sig:     signed.sig,
			Timestamp: stampTestObject(
				t,
				signed,
				tsa,
				spec.ts,
			),
		}
	}

	until2026 := "2026-04-01T00:00:00Z"
	until2027 := "2027-04-01T00:00:00Z"
	l1 := makeLink(linkSpec{
		pred:  k2024,
		succ:  k2025,
		from:  "2025-02-01T00:00:00Z",
		until: &until2026,
		ts:    "2025-02-01T00:00:00Z",
	})
	l2 := makeLink(linkSpec{
		pred:  k2025,
		succ:  k2026,
		from:  "2026-02-01T00:00:00Z",
		until: &until2027,
		ts:    "2026-02-01T00:00:00Z",
	})
	l3Valid := makeLink(linkSpec{
		pred:  k2026,
		succ:  k2027,
		from:  "2026-08-01T00:00:00Z",
		until: nil,
		ts:    "2026-08-01T00:00:00Z",
	})
	l3Late := makeLink(linkSpec{
		pred:  k2026,
		succ:  k2027,
		from:  "2026-08-01T00:00:00Z",
		until: nil,
		ts:    "2027-05-01T00:00:00Z",
	})

	stmtSigned := signTestPayload(t, map[string]string{
		"claim":      "3-hop statement",
		"identifier": policy.Identifier,
		"kid":        k2027.kid,
		"signedAt":   "2026-10-10T12:00:00Z",
		"type":       "statement",
	}, k2027)
	stmt := kesverify.StatementDoc{
		Payload: stmtSigned.payload,
		Sig:     stmtSigned.sig,
		Timestamp: stampTestObject(
			t,
			stmtSigned,
			tsa,
			"2026-10-10T12:00:00Z",
		),
	}

	upperIDSigned := signTestPayload(t, map[string]string{
		"IDENTIFIER": policy.Identifier,
		"claim":      "case-folding smuggling attempt",
		"kid":        k2027.kid,
		"type":       "statement",
	}, k2027)
	upperIDStmt := kesverify.StatementDoc{
		Payload: upperIDSigned.payload,
		Sig:     upperIDSigned.sig,
		Timestamp: stampTestObject(
			t,
			upperIDSigned,
			tsa,
			"2026-10-10T12:00:00Z",
		),
	}

	revSigned := signTestPayload(t, map[string]string{
		"effectiveFrom": "2026-07-01T00:00:00Z",
		"identifier":    policy.Identifier,
		"kid":           k2026.kid,
		"reason":        "compromised",
		"type":          "revocation",
	}, k2026)

	tamperedK2025Payload, _ := json.Marshal(map[string]string{
		"effectiveFrom": "2026-01-01T00:00:00Z",
		"identifier":    policy.Identifier,
		"kid":           k2025.kid,
		"reason":        "tampered",
		"type":          "revocation",
	})
	forgedK2027Sig, _ := json.Marshal(kesverify.SignatureBlock{
		Alg:   "Ed25519",
		Kid:   k2027.kid,
		Value: base64.RawURLEncoding.EncodeToString(make([]byte, 64)),
	})
	forgedLeafStmt := kesverify.StatementDoc{
		Payload:   stmt.Payload,
		Sig:       forgedK2027Sig,
		Timestamp: stmt.Timestamp,
	}
	lineageReplayStmt := kesverify.StatementDoc{
		Payload:   l3Valid.Payload,
		Sig:       l3Valid.Sig,
		Timestamp: l3Valid.Timestamp,
	}

	emptyRevs := []kesverify.RevocationEntry{}
	midRevs := []kesverify.RevocationEntry{{Payload: revSigned.payload, Sig: revSigned.sig}}
	brokenPredRevs := []kesverify.RevocationEntry{{Payload: tamperedK2025Payload, Sig: revSigned.sig}}

	tests := []struct {
		name       string
		history    kesverify.HistoryDoc
		customStmt *kesverify.StatementDoc
		want       kesverify.Outcome
	}{
		{
			name: "X01 three-hop valid lineage admits OK_CURRENT",
			history: kesverify.HistoryDoc{
				Identifier:  policy.Identifier,
				Keys:        []json.RawMessage{},
				Lineage:     []kesverify.LineageEntry{l1, l2, l3Valid},
				Revocations: &emptyRevs,
			},
			want: kesverify.Outcome{Result: "pass", Decision: "admit", Reason: "OK_CURRENT"},
		},
		{
			name: "X02 intermediate predecessor signs lineage outside validity interval",
			history: kesverify.HistoryDoc{
				Identifier:  policy.Identifier,
				Keys:        []json.RawMessage{},
				Lineage:     []kesverify.LineageEntry{l1, l2, l3Late},
				Revocations: &emptyRevs,
			},
			want: kesverify.Outcome{Result: "fail", Decision: "refuse", Reason: "LINEAGE_OUTSIDE_INTERVAL"},
		},
		{
			name: "X03 intermediate predecessor revoked before signing successor lineage",
			history: kesverify.HistoryDoc{
				Identifier:  policy.Identifier,
				Keys:        []json.RawMessage{},
				Lineage:     []kesverify.LineageEntry{l1, l2, l3Valid},
				Revocations: &midRevs,
			},
			want: kesverify.Outcome{Result: "fail", Decision: "refuse", Reason: "BAD_LINEAGE"},
		},
		{
			name: "predecessor REVOCATION_UNVERIFIABLE does not mask forged leaf BAD_SIGNATURE",
			history: kesverify.HistoryDoc{
				Identifier:  policy.Identifier,
				Keys:        []json.RawMessage{},
				Lineage:     []kesverify.LineageEntry{l1, l2, l3Valid},
				Revocations: &brokenPredRevs,
			},
			customStmt: &forgedLeafStmt,
			want:       kesverify.Outcome{Result: "fail", Decision: "refuse", Reason: "BAD_SIGNATURE"},
		},
		{
			name: "rejects uppercase IDENTIFIER field smuggling in Go",
			history: kesverify.HistoryDoc{
				Identifier:  policy.Identifier,
				Keys:        []json.RawMessage{},
				Lineage:     []kesverify.LineageEntry{l1, l2, l3Valid},
				Revocations: &emptyRevs,
			},
			customStmt: &upperIDStmt,
			want:       kesverify.Outcome{Result: "fail", Decision: "refuse", Reason: "BAD_SIGNATURE"},
		},
		{
			name: "rejects cross-type lineage entry replayed as statement",
			history: kesverify.HistoryDoc{
				Identifier:  policy.Identifier,
				Keys:        []json.RawMessage{},
				Lineage:     []kesverify.LineageEntry{l1, l2, l3Valid},
				Revocations: &emptyRevs,
			},
			customStmt: &lineageReplayStmt,
			want:       kesverify.Outcome{Result: "fail", Decision: "refuse", Reason: "BAD_SIGNATURE"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			rawHist, err := json.Marshal(tt.history)
			if err != nil {
				t.Fatalf("marshaling history: %v", err)
			}
			sum := sha256.Sum256(rawHist)
			useStmt := stmt
			if tt.customStmt != nil {
				useStmt = *tt.customStmt
			}
			bundle := kesverify.Bundle{
				CaseDoc: kesverify.CaseDoc{
					ID:                tt.name,
					EvaluationInstant: "2026-10-11T00:00:00Z",
					Lookup: kesverify.LookupInfo{
						Status:    "ok",
						FetchedAt: "2026-10-10T23:00:00Z",
						SHA256:    hex.EncodeToString(sum[:]),
					},
				},
				PolicyDoc:       policy,
				StatementDoc:    useStmt,
				RawHistoryBytes: rawHist,
			}
			got, err := kesverify.EvaluateBundle(bundle)
			if err != nil {
				t.Fatalf("EvaluateBundle(%q): %v", tt.name, err)
			}
			if got != tt.want {
				t.Errorf("got %+v, want %+v", got, tt.want)
			}
		})
	}
}
