package cvss

import "testing"

func TestParseAndScoreFIRSTReferenceVectors(t *testing.T) {
	cases := []struct {
		vector string
		score  float64
		rating string
	}{
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "critical"},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0, "critical"},
		{"CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N", 5.4, "medium"},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5, "high"},
		{"CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", 1.8, "low"},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0, "none"},
		{"CVSS:3.1/A:H/I:H/C:H/S:U/UI:N/PR:N/AC:L/AV:N", 9.8, "critical"},
	}
	for _, tc := range cases {
		v, err := Parse(tc.vector)
		if err != nil {
			t.Fatalf("Parse(%q) failed: %v", tc.vector, err)
		}
		if got := v.Score(); got != tc.score {
			t.Errorf("Score(%q) = %.1f, want %.1f", tc.vector, got, tc.score)
		}
		if got := v.Rating(); got != tc.rating {
			t.Errorf("Rating(%q) = %q, want %q", tc.vector, got, tc.rating)
		}
	}

	for _, bad := range []string{
		"",
		"CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H",
		"CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:P",
	} {
		if _, err := Parse(bad); err == nil {
			t.Errorf("expected error for malformed vector %q", bad)
		}
	}
}

func TestNormalizeCWE(t *testing.T) {
	if got, err := NormalizeCWE("cwe-89"); err != nil || got != "CWE-89" {
		t.Fatalf("NormalizeCWE(cwe-89) = %q, %v", got, err)
	}
	if got, err := NormalizeCWE("79"); err != nil || got != "CWE-79" {
		t.Fatalf("NormalizeCWE(79) = %q, %v", got, err)
	}
	if _, err := NormalizeCWE("CWE-0"); err == nil {
		t.Fatal("expected error for CWE-0")
	}
	if _, err := NormalizeCWE("not-a-cwe"); err == nil {
		t.Fatal("expected error for non-CWE string")
	}
}
