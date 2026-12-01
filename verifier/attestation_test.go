package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func makeTestJWKSServer(t *testing.T, kid string, pub *rsa.PublicKey) *httptest.Server {
	t.Helper()
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]string{
				"jwks_uri": srv.URL + "/certs",
			})
		case "/certs":
			n := base64.RawURLEncoding.EncodeToString(pub.N.Bytes())
			e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes())
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keys": []map[string]any{
					{"kty": "RSA", "kid": kid, "use": "sig", "alg": "RS256", "n": n, "e": e},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestResolveAttestationDiscoveryURLRoutesByAllowlistedIssuer(t *testing.T) {
	makeToken := func(iss string) string {
		p := base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"` + iss + `"}`))
		return "e30." + p + ".sig"
	}

	url, iss, err := resolveAttestationDiscoveryURL(defaultJwksDiscoveryURL, makeToken(gcaIssuer))
	if err != nil || url != defaultJwksDiscoveryURL || iss != gcaIssuer {
		t.Fatalf("GCA routing failed: url=%q iss=%q err=%v", url, iss, err)
	}

	url, iss, err = resolveAttestationDiscoveryURL(defaultJwksDiscoveryURL, makeToken(itaIssuer))
	if err != nil || url != itaJwksDiscoveryURL || iss != itaIssuer {
		t.Fatalf("ITA routing failed: url=%q iss=%q err=%v", url, iss, err)
	}

	if _, _, err := resolveAttestationDiscoveryURL(defaultJwksDiscoveryURL, makeToken("https://rogue.example")); err == nil {
		t.Fatal("expected untrusted issuer to be rejected")
	}
}

func TestVerifyAttestationJWTAcceptsITAAndEnforcesTDXCompliance(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	srv := makeTestJWKSServer(t, "ita-kid-1", &key.PublicKey)

	sign := func(claims csClaims) string {
		tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
		tok.Header["kid"] = "ita-kid-1"
		signed, err := tok.SignedString(key)
		if err != nil {
			t.Fatal(err)
		}
		return signed
	}

	base := csClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    itaIssuer,
			Audience:  jwt.ClaimStrings{expectedAudience},
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(5 * time.Minute)),
		},
		SWName:   expectedSWName,
		DbgStat:  expectedDbgStat,
		EatNonce: []any{"test-nonce-1234"},
		HwModel:  "INTEL_TDX",
		TDX: map[string]any{
			"cvm_compliance_status": "gcp_compliant_cvm",
			"attester_tcb_status":   "UpToDate",
		},
		Submods: map[string]any{
			"gce": map[string]any{"project_id": "prod-femled-couple-router"},
		},
	}

	got, err := verifyAttestationJWT(context.Background(), srv.URL+"/.well-known/openid-configuration", sign(base), "test-nonce-1234", "prod-femled-couple-router")
	if err != nil {
		t.Fatalf("expected valid ITA JWT to pass: %v", err)
	}
	if got.HwModel != "INTEL_TDX" {
		t.Fatalf("expected INTEL_TDX hwmodel, got %q", got.HwModel)
	}

	badTcb := base
	badTcb.TDX = map[string]any{"cvm_compliance_status": "gcp_compliant_cvm", "attester_tcb_status": "OutOfDate"}
	if _, err := verifyAttestationJWT(context.Background(), srv.URL+"/.well-known/openid-configuration", sign(badTcb), "test-nonce-1234", "prod-femled-couple-router"); err == nil {
		t.Fatal("expected OutOfDate ITA TCB status to be rejected")
	}

	badHw := base
	badHw.HwModel = "GCP_AMD_SEV"
	if _, err := verifyAttestationJWT(context.Background(), srv.URL+"/.well-known/openid-configuration", sign(badHw), "test-nonce-1234", "prod-femled-couple-router"); err == nil {
		t.Fatal("expected non-INTEL_TDX ITA hwmodel to be rejected")
	}
}
