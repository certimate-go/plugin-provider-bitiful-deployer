package main

import (
	"bytes"
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/certimate-go/certimate/pkg/plugin"
	githubplugin "github.com/hashicorp/go-plugin"
)

type deployer struct{ plugin.NoopFinalizer }

//go:embed schema
var schemas embed.FS

func main() {
	githubplugin.Serve(plugin.ServeConfig(&deployer{}))
}

func (*deployer) GetMetadata(context.Context) (*plugin.Metadata, error) {
	return &plugin.Metadata{
		ProviderType: "bitiful", AccessProviderType: "bitiful",
		ProtocolVersion: plugin.ProtocolVersion, Capability: plugin.CapabilityDeploy,
		Category: "cdn", DisplayNameKey: "plugin.bitiful.name", AccessDisplayNameKey: "plugin.bitiful.name",
	}, nil
}

func (*deployer) GetConfigSchema(context.Context) (*plugin.ConfigSchema, error) {
	access, err := plugin.LoadAccessSchema(schemas)
	if err != nil {
		return nil, err
	}
	config, err := plugin.LoadProviderSchema(schemas)
	if err != nil {
		return nil, err
	}
	i18n, err := plugin.LoadI18n(schemas)
	if err != nil {
		return nil, err
	}
	return &plugin.ConfigSchema{AccessSchemaJSON: access, ProviderSchemaJSON: config, I18n: i18n}, nil
}

type updateRequest struct {
	Name        string `json:"cert_name"`
	Certificate string `json:"cert_content"`
	PrivateKey  string `json:"cert_private_key"`
}

func (*deployer) Process(ctx context.Context, req *plugin.Request, _ *slog.Logger) (*plugin.Result, error) {
	if req == nil || req.Deploy == nil || strings.TrimSpace(req.Deploy.CertificatePEM) == "" || strings.TrimSpace(req.Deploy.PrivateKeyPEM) == "" {
		return nil, errors.New("certificate and private key are required")
	}
	var access struct {
		Token string `json:"apiToken"`
	}
	if json.Unmarshal([]byte(req.AccessConfigJSON), &access) != nil || strings.TrimSpace(access.Token) == "" {
		return nil, errors.New("Bitiful requires an API token")
	}
	var config struct {
		Target string `json:"deployTarget"`
		Name   string `json:"certificateName"`
	}
	config.Target = "certificate"
	if json.Unmarshal([]byte(req.ExtendedConfigJSON), &config) != nil || config.Target != "certificate" {
		return nil, errors.New("invalid Bitiful certificate deployment configuration")
	}
	name := strings.TrimSpace(config.Name)
	if name == "" {
		return nil, errors.New("Bitiful requires a certificate name")
	}
	body, err := json.Marshal(updateRequest{Name: name, Certificate: req.Deploy.CertificatePEM, PrivateKey: req.Deploy.PrivateKeyPEM})
	if err != nil {
		return nil, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://api.bitiful.com/cert/update", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Authorization", access.Token)
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(request)
	if err != nil {
		return nil, fmt.Errorf("Bitiful certificate update: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return nil, fmt.Errorf("Bitiful certificate update: HTTP %d", resp.StatusCode)
	}
	var result struct {
		Changed bool `json:"changed"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil && err != io.EOF {
		return nil, errors.New("invalid Bitiful certificate update response")
	}
	return &plugin.Result{Deploy: &plugin.DeployResult{}}, nil
}
