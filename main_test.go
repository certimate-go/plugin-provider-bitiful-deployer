package main

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/certimate-go/certimate/pkg/plugin"
)

type transport func(*http.Request) (*http.Response, error)

func (f transport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestReplaceCertificate(t *testing.T) {
	previous := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = previous })
	calls := 0
	http.DefaultTransport = transport(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.Method != "POST" || r.URL.String() != "https://api.bitiful.com/cert/update" || r.Header.Get("Authorization") != "token" {
			t.Error("unexpected request")
		}
		var body map[string]string
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body["cert_name"] != "example" || body["cert_content"] != "certificate" || body["cert_private_key"] != "private" {
			t.Error("unexpected certificate payload")
		}
		status, reply := 200, `{"changed":true}`
		if calls == 1 {
			status, reply = 403, "private token"
		}
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(reply))}, nil
	})
	d := &deployer{}
	r := &plugin.Request{AccessConfigJSON: `{"apiToken":"token"}`, Deploy: &plugin.DeployPayload{CertificatePEM: "certificate", PrivateKeyPEM: "private"}}
	for _, raw := range []string{`{}`, `{"deployTarget":"invalid","certificateName":"example"}`, `{"certificateName":" "}`} {
		r.ExtendedConfigJSON = raw
		if _, err := d.Process(t.Context(), r, nil); err == nil || calls != 0 {
			t.Error("non-actionable deployment submitted")
		}
	}
	r.ExtendedConfigJSON = `{"deployTarget":"certificate","certificateName":" example "}`
	if _, err := d.Process(t.Context(), r, nil); err == nil || strings.Contains(err.Error(), "private") || strings.Contains(err.Error(), "token") {
		t.Fatal("expected redacted HTTP failure")
	}
	if result, err := d.Process(t.Context(), r, nil); err != nil || result.Deploy == nil || calls != 2 {
		t.Fatalf("update: %v", err)
	}
}
