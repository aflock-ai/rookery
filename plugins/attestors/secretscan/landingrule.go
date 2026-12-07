// Copyright 2026 The Rookery Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package secretscan

import (
	"regexp"
	"strings"

	"github.com/zricethezav/gitleaks/v8/config"
	"github.com/zricethezav/gitleaks/v8/detect"
)

// The token shapes cilock scans for on top of gitleaks' built-in set, when
// no custom config names its own rules.
//
// A Pushgate landing id (pgl_) is a capability: holding it is read access to
// one ref of one repository, and the strict-mode secret (pgls_) is the same
// shape (docs/design/planned/pushgate-landing-urls.md §3.2-3.3, D-3, in the
// Judge monorepo). Both are prefix + 22 base62 characters + 6 base62 of
// CRC32. The regex matches the shape; the checksum is the Worker's to check.
// GitHub's secret-scanning partner program will carry the same regex once
// the application is in, and the Judge repository's .gitleaks.toml carries
// it for the nightly scan; this is the copy a push minted with cilock's
// default config is held to.
const landingIDRuleID = "pushgate-landing-id"

var landingIDRule = config.Rule{
	RuleID:      landingIDRuleID,
	Description: "Pushgate landing URL id or secret (pgl_, pgls_): read access to one ref of a repository",
	Regex:       regexp.MustCompile(`\b(pgls?_[0-9A-Za-z]{28})\b`),
	Keywords:    []string{"pgl_", "pgls_"},
}

// withBuiltinRules adds cilock's own rules to a config that holds gitleaks'
// defaults and returns a detector built over the result, so the keyword
// prefilter (built once, in NewDetector, from cfg.Keywords) knows them. A
// rule the config already names under the same id is the operator's and is
// kept.
// DefaultDetector is the rule set the attestor scans with when it has no custom
// config: gitleaks' default rules plus cilock's own token shapes, with
// gitleaks:allow comments not trusted. It is for readers outside the attestor
// that mask what the attestor would have found (the platform's change evidence
// read). A detector keeps every finding it reports, so build one per use.
func DefaultDetector() (*detect.Detector, error) {
	builtin, err := detect.NewDetectorDefaultConfig()
	if err != nil {
		return nil, err
	}
	d := withBuiltinRules(builtin.Config)
	d.IgnoreGitleaksAllow = true
	return d, nil
}

func withBuiltinRules(cfg config.Config) *detect.Detector {
	for _, rule := range []config.Rule{landingIDRule} {
		if _, ok := cfg.Rules[rule.RuleID]; ok {
			continue
		}
		if cfg.Rules == nil {
			cfg.Rules = map[string]config.Rule{}
		}
		if cfg.Keywords == nil {
			cfg.Keywords = map[string]struct{}{}
		}
		cfg.Rules[rule.RuleID] = rule
		cfg.OrderedRules = append(cfg.OrderedRules, rule.RuleID)
		for _, k := range rule.Keywords {
			// gitleaks lowercases every keyword at translate time and
			// matches the prefilter against the lowercased fragment.
			cfg.Keywords[strings.ToLower(k)] = struct{}{}
		}
	}
	return detect.NewDetector(cfg)
}
