// jade:ring local

// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package cli

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// TestDenialReportFoldsIdenticalReasons is #24940 item 5: two envelopes signed
// by one untrusted key printed the same three-line block twice before the
// step's next reason. The text writes each reason once with its count, in
// first-seen order; the JSON keeps every text.
func TestDenialReportFoldsIdenticalReasons(t *testing.T) {
	const sig = "failed to verify envelope: no valid signatures\n  186c: verification failed"
	const none = "failed to verify artifacts for step build: no passed collections present"
	for _, tc := range []struct {
		name  string
		items []string
		want  string
	}{
		{"one reason", []string{sig}, "    - failed to verify envelope: no valid signatures\n      |   186c: verification failed\n"},
		{"repeated reason folds", []string{sig, sig, none}, "    - failed to verify envelope: no valid signatures\n      |   186c: verification failed\n      | (reported 2 times)\n    - " + none + "\n"},
		{"order is first seen", []string{none, sig, none}, "    - " + none + "\n      | (reported 2 times)\n    - failed to verify envelope: no valid signatures\n      |   186c: verification failed\n"},
		{"none recorded", []string{}, "    - (none recorded)\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			report := &denialReport{steps: []DenialStep{{Step: "build", Rejections: tc.items}}}
			got := denialReportText(report, false)
			assert.Equal(t, "denied: 1 step\n  step build:\n"+tc.want, got)
			assert.Len(t, report.steps[0].Rejections, len(tc.items), "the JSON list is not folded")
		})
	}
}
