package main

import (
	"testing"

	"github.com/pheerlessliter/clusterfuck-clm/internal/api"
	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations"
	"github.com/pheerlessliter/clusterfuck-clm/internal/scan"
)

// The page shows the kinds by category, so one without would be missing there.
func TestKinds(t *testing.T) {
	seen := map[string]bool{}
	for _, k := range allKinds(&scan.Scanner{}) {
		if seen[k.ID] {
			t.Errorf("%s is there twice", k.ID)
		}
		seen[k.ID] = true
		if !api.IntegrationKindCategory(k.Category).Valid() || k.Alerts != (k.Category == integrations.CategoryAlerts) {
			t.Errorf("%s has the category %q", k.ID, k.Category)
		}
		// These have no version to show. Another one should say which it uses.
		if unversioned := k.Alerts || k.ID == "paloalto"; unversioned != (len(k.APIs) == 0) {
			t.Errorf("%s has the APIs %v", k.ID, k.APIs)
		}
		for _, a := range k.APIs {
			if a.Name == "" || a.Version == "" {
				t.Errorf("%s has an API without a name or version: %v", k.ID, a)
			}
		}
	}
}
