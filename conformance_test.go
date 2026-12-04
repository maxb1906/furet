package main

import (
	"testing"

	"github.com/maxb1906/socle/v2/suite/conformance"
)

func TestSuiteConformance(t *testing.T) {
	exe := conformance.Build(t, ".", "")
	conformance.Test(t, conformance.Options{Command: []string{exe}, Tool: "furet", Profiles: []string{"recherche"}})
}
