package main

import (
	"context"
	"encoding/base64"
	"fmt"
	"os"
	"testing"
)

func TestCosignOutput(t *testing.T) {
	// Exercise the same subprocess boundary on Linux and Windows.
	if os.Getenv("TEST_COSIGN_STDOUT") == "1" {
		fmt.Fprintln(os.Stderr, "Verification for image passed")
		payload := base64.StdEncoding.EncodeToString([]byte(`{"predicateType":"https://femled.ai/attestations/auth-broker-compliance/v1","predicate":{"overall_status":"passed"}}`))
		fmt.Printf(`{"payload":%q}`, payload)
		os.Exit(0)
	}
	t.Setenv("TEST_COSIGN_STDOUT", "1")
	output, err := runCosign(context.Background(), os.Args[0], []string{"-test.run=^TestCosignOutput$"})
	if err != nil {
		t.Fatal(err)
	}
	predicate, err := parseAttestationPayload(output)
	if err != nil || predicate.Predicate["overall_status"] != "passed" {
		t.Fatalf("invalid DSSE output: %v", err)
	}
}
