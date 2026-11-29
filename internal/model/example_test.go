package model

import (
	"os"
	"testing"
)

// The example in docs/examples is a valid list, so the docs show what the daemon takes.
func TestExampleListParses(t *testing.T) {
	b, err := os.ReadFile("../../docs/examples/models/example-list.json")
	if err != nil {
		t.Fatal(err)
	}
	l, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if l.find("example-model", "8b-example") == nil {
		t.Fatal("example entry missing")
	}
}
