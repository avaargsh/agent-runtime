package run

import (
	"strings"
	"testing"
)

const metadataFixture = `{"objective":"datahub_lineage_capture","scope":{"resource_ref":"datahub-source.` + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" + `","arguments":{"dataset_urn":"urn:li:dataset:(finance.销售)","snapshot_digest":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","candidate_digest":"sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","enrollment_digest":"sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"}}}`

func TestMetadataInputDigestStableAcrossStorageOrdering(t *testing.T) {
	first, err := DigestMetadataDecisionInput([]byte(metadataFixture))
	if err != nil {
		t.Fatal(err)
	}
	reordered := strings.Replace(metadataFixture, `"objective":"datahub_lineage_capture","scope":`, `"scope":`, 1)
	reordered = strings.TrimSuffix(reordered, "}") + `, "objective": "datahub_lineage_capture"}`
	second, err := DigestMetadataDecisionInput([]byte(reordered))
	if err != nil || first != second || !strings.HasPrefix(first, "sha256:") {
		t.Fatalf("storage ordering: %s %s %v", first, second, err)
	}
	for _, pair := range [][2]string{{"finance.销售", "finance.costs"}, {strings.Repeat("b", 64), strings.Repeat("e", 64)}, {strings.Repeat("c", 64), strings.Repeat("e", 64)}, {strings.Repeat("d", 64), strings.Repeat("e", 64)}, {strings.Repeat("a", 64), strings.Repeat("e", 64)}} {
		changed, err := DigestMetadataDecisionInput([]byte(strings.Replace(metadataFixture, pair[0], pair[1], 1)))
		if err != nil || changed == first {
			t.Fatalf("drift not bound: %v", err)
		}
	}
}

func TestMetadataInputRejectsAmbiguousOrUnsupportedData(t *testing.T) {
	for name, raw := range map[string]string{
		"duplicate objective": strings.Replace(metadataFixture, `"objective":`, `"objective":"datahub_lineage_capture","objective":`, 1),
		"duplicate nested":    strings.Replace(metadataFixture, `"dataset_urn":`, `"dataset_urn":"urn:li:dataset:(finance.销售)","dataset_urn":`, 1),
		"escaped duplicate":   strings.Replace(metadataFixture, `"dataset_urn":`, `"dataset_urn":"urn:li:dataset:(finance.销售)","dataset_\u0075rn":`, 1),
		"unknown":             strings.Replace(metadataFixture, `"arguments":{`, `"arguments":{"token":"x",`, 1),
		"wrong objective":     strings.Replace(metadataFixture, "datahub_lineage_capture", "sre_incident_triage", 1),
		"null":                strings.Replace(metadataFixture, `"urn:li:dataset:(finance.销售)"`, "null", 1),
		"number":              strings.Replace(metadataFixture, `"urn:li:dataset:(finance.销售)"`, "1", 1),
		"invalid utf8":        strings.Replace(metadataFixture, "销售", string([]byte{0xff}), 1),
		"invalid surrogate":   strings.Replace(metadataFixture, "销售", `\ud800`, 1),
		"control":             strings.Replace(metadataFixture, "销售", `\n`, 1),
		"long urn":            strings.Replace(metadataFixture, "销售", strings.Repeat("界", 683), 1),
		"wrong digest":        strings.Replace(metadataFixture, strings.Repeat("b", 64), strings.Repeat("B", 64), 1),
		"trailing":            metadataFixture + "{}",
		"oversized":           strings.Repeat(" ", 16385) + metadataFixture,
		"missing":             `{"objective":"datahub_lineage_capture"}`,
	} {
		t.Run(name, func(t *testing.T) {
			if got, err := DigestMetadataDecisionInput([]byte(raw)); err == nil || got != "" {
				t.Fatalf("accepted invalid input: %s", got)
			}
		})
	}
}

// TestMetadataInputMatchesACPCandidateDigest pins the same Unicode/HTML fixture
// as ACP PR #183, source 7dc0bc107e03e3d38daeb5ad6d1a780b17af57eb,
// TestCurrentDataHubCandidateSources. It is a digest contract, not an
// authorization grant or live cross-service acceptance.
func TestMetadataInputMatchesACPCandidateDigest(t *testing.T) {
	const want = "sha256:689a81e9a0f76710b326fa933da1705425a662810301eab0c48692c46c195952"
	plain := strings.Replace(metadataFixture, "finance.销售", "销售<&>", 1)
	escaped := strings.Replace(plain, "<&>", `\u003c\u0026\u003e`, 1)
	reordered := strings.Replace(plain, `"objective":"datahub_lineage_capture","scope":`, `"scope":`, 1)
	reordered = strings.TrimSuffix(reordered, "}") + `, "objective": "datahub_lineage_capture"}`
	for name, raw := range map[string]string{"literal Unicode and HTML": plain, "Go JSON escaped": escaped, "storage ordering": reordered} {
		t.Run(name, func(t *testing.T) {
			got, err := DigestMetadataDecisionInput([]byte(raw))
			if err != nil || got != want {
				t.Fatalf("ACP candidate digest mismatch: %s %v", got, err)
			}
		})
	}
	changed := strings.Replace(plain, "销售", "成本", 1)
	if got, err := DigestMetadataDecisionInput([]byte(changed)); err != nil || got == want {
		t.Fatalf("changed dataset not bound: %s %v", got, err)
	}
}
