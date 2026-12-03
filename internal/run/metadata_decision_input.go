package run

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

const metadataDecisionInputDomain = "runtime-metadata-decision-input-v1\x00"

var metadataInputResource = regexp.MustCompile(`^datahub-source\.[0-9a-f]{64}$`)
var metadataInputDigest = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

type metadataDecisionArguments struct {
	DatasetURN       string `json:"dataset_urn"`
	SnapshotDigest   string `json:"snapshot_digest"`
	CandidateDigest  string `json:"candidate_digest"`
	EnrollmentDigest string `json:"enrollment_digest"`
}
type metadataDecisionScope struct {
	ResourceRef string                    `json:"resource_ref"`
	Arguments   metadataDecisionArguments `json:"arguments"`
}
type metadataDecisionInput struct {
	Objective string                `json:"objective"`
	Scope     metadataDecisionScope `json:"scope"`
}

// readMetadataObject accepts each exact field once, at bounded typed depth.
func readMetadataObject(d *json.Decoder, fields map[string]func() bool) bool {
	start, err := d.Token()
	if err != nil || start != json.Delim('{') {
		return false
	}
	seen := make(map[string]bool, len(fields))
	for d.More() {
		tok, err := d.Token()
		key, ok := tok.(string)
		read, known := fields[key]
		if err != nil || !ok || !known || seen[key] || !read() {
			return false
		}
		seen[key] = true
	}
	end, err := d.Token()
	return err == nil && end == json.Delim('}') && len(seen) == len(fields)
}

// DigestMetadataDecisionInput is the candidate typed input digest for the
// existing immutable Run input, not ACP's raw commitment or Guard ActionHash.
// Do not route this input through the SRE-only AcceptedDecisionV1 workflow.
// Duplicate keys must also be rejected BEFORE any JSONB normalization at
// admission; a persisted object cannot reveal discarded duplicate fields.
func DigestMetadataDecisionInput(raw []byte) (string, error) {
	if len(raw) == 0 || len(raw) > 16384 || !utf8.Valid(raw) {
		return "", ErrDecisionPreparationDenied
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	var input metadataDecisionInput
	readString := func(target *string) func() bool {
		return func() bool {
			tok, err := d.Token()
			value, ok := tok.(string)
			if err != nil || !ok || strings.ContainsRune(value, unicode.ReplacementChar) {
				return false
			}
			*target = value
			return true
		}
	}
	a := &input.Scope.Arguments
	if !readMetadataObject(d, map[string]func() bool{
		"objective": readString(&input.Objective),
		"scope": func() bool {
			return readMetadataObject(d, map[string]func() bool{
				"resource_ref": readString(&input.Scope.ResourceRef),
				"arguments": func() bool {
					return readMetadataObject(d, map[string]func() bool{
						"dataset_urn": readString(&a.DatasetURN), "snapshot_digest": readString(&a.SnapshotDigest), "candidate_digest": readString(&a.CandidateDigest), "enrollment_digest": readString(&a.EnrollmentDigest),
					})
				},
			})
		},
	}) {
		return "", ErrDecisionPreparationDenied
	}
	if _, err := d.Token(); err != io.EOF {
		return "", ErrDecisionPreparationDenied
	}
	if input.Objective != "datahub_lineage_capture" || !metadataInputResource.MatchString(input.Scope.ResourceRef) || !metadataInputDigest.MatchString(a.SnapshotDigest) || !metadataInputDigest.MatchString(a.CandidateDigest) || !metadataInputDigest.MatchString(a.EnrollmentDigest) || len(a.DatasetURN) > 2048 || !strings.HasPrefix(a.DatasetURN, "urn:li:dataset:(") || !strings.HasSuffix(a.DatasetURN, ")") || strings.IndexFunc(a.DatasetURN, func(r rune) bool { return !unicode.IsPrint(r) }) >= 0 {
		return "", ErrDecisionPreparationDenied
	}
	canonical, err := json.Marshal(input)
	if err != nil {
		return "", ErrDecisionPreparationDenied
	}
	sum := sha256.Sum256(append([]byte(metadataDecisionInputDomain), canonical...))
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}
