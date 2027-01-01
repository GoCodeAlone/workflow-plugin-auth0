package internal

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/GoCodeAlone/workflow-plugin-auth0/internal/contracts"
	sdk "github.com/GoCodeAlone/workflow/plugin/external/sdk"
	mgmt "github.com/auth0/go-auth0/management"
	"google.golang.org/protobuf/types/known/structpb"
)

const credentialCanary = "synthetic-output-secret-canary"

func runCredentialOutputStep(t *testing.T, typed bool, stepType, module string, input map[string]any) map[string]any {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if typed {
		values, err := structpb.NewStruct(input)
		if err != nil {
			t.Fatal(err)
		}
		result, err := typedStepHandler(stepType)(ctx, sdk.TypedStepRequest[*contracts.Auth0StepConfig, *contracts.Auth0StepInput]{
			Config: &contracts.Auth0StepConfig{Module: module},
			Input:  &contracts.Auth0StepInput{Values: values},
		})
		if err != nil || result == nil || result.Output == nil {
			t.Fatalf("typed step failed: %v", err)
		}
		return result.Output.GetValues().AsMap()
	}
	config := map[string]any{"module": module}
	step, err := createStep(stepType, "credential-output-test", config)
	if err != nil {
		t.Fatal(err)
	}
	result, err := step.Execute(ctx, nil, nil, input, nil, config)
	if err != nil || result == nil {
		t.Fatalf("legacy step failed: %v", err)
	}
	return result.Output
}

func TestUserClientOutputCredentialCustody(t *testing.T) {
	const userReply = `{"user_id":"auth0|observed","email":"observed@example.invalid","name":"Observed","email_verified":true,"password":"synthetic-output-secret-canary","app_metadata":{"private":"synthetic-output-secret-canary"},"user_metadata":{"private":"synthetic-output-secret-canary"},"identities":[{"provider":"auth0","user_id":"linked","connection":"fixture","isSocial":false,"access_token":"synthetic-output-secret-canary"}]}`
	const clientReply = `{"client_id":"observed-client","name":"Observed application","app_type":"regular_web","is_token_endpoint_ip_header_trusted":true,"custom_login_page_on":false,"skip_non_verifiable_callback_uri_confirmation_prompt":false,"organization_discovery_methods":["email_domain"],"async_approval_notification_channels":["email"],"third_party_security_mode":"strict","redirection_policy":"strict","callbacks":["https://app.example.invalid/callback"],"client_secret":"synthetic-output-secret-canary","signing_keys":[{"private_key":"synthetic-output-secret-canary"}],"encryption_key":{"secret":"synthetic-output-secret-canary"},"client_metadata":{"private":"synthetic-output-secret-canary"},"client_authentication_methods":{"private_key_jwt":{"credentials":[]}},"addons":{"firebase":{"secret":"synthetic-output-secret-canary","private_key":"synthetic-output-secret-canary"}}}`
	userInput := map[string]any{"connection": "fixture", "email": "caller@example.invalid", "user_id": "caller-supplied-id", "password": credentialCanary}
	clientInput := map[string]any{"name": "Caller application", "client_id": "caller-supplied-id", "client_secret": credentialCanary}
	tests := []struct {
		name        string
		step        string
		method      string
		path        string
		input       map[string]any
		reply       string
		requireKeys []string
		forbidKeys  []string
		pageKey     string
		wantID      string
		wantEmpty   bool
		wantUnknown bool
	}{
		{name: "user_create_omitted_password", step: "step.auth0_user_create", method: "POST", path: "/api/v2/users", input: userInput, reply: `{"user_id":"auth0|observed","email":"observed@example.invalid","email_verified":true}`, requireKeys: []string{"email", "email_verified"}, forbidKeys: []string{"password", "user_metadata", "app_metadata", "identities"}, wantID: "auth0|observed"},
		{name: "user_create_returned_password", step: "step.auth0_user_create", method: "POST", path: "/api/v2/users", input: userInput, reply: userReply, requireKeys: []string{"email", "name", "email_verified"}, forbidKeys: []string{"password", "user_metadata", "app_metadata", "identities"}, wantID: "auth0|observed"},
		{name: "user_get", step: "step.auth0_user_get", method: "GET", path: "/api/v2/users/auth0|observed", input: map[string]any{"user_id": "auth0|observed"}, reply: userReply, requireKeys: []string{"email", "name", "email_verified"}, forbidKeys: []string{"password", "user_metadata", "app_metadata", "identities"}, wantID: "auth0|observed"},
		{name: "user_list", step: "step.auth0_user_list", method: "GET", path: "/api/v2/users", input: map[string]any{"page": float64(1), "per_page": float64(10)}, reply: `{"start":10,"limit":10,"length":1,"total":11,"next":"","users":[` + userReply + `]}`, requireKeys: []string{"email", "name", "email_verified"}, forbidKeys: []string{"password", "user_metadata", "app_metadata", "identities"}, pageKey: "users", wantID: "auth0|observed"},
		{name: "user_empty_list", step: "step.auth0_user_list", method: "GET", path: "/api/v2/users", input: map[string]any{"page": float64(1), "per_page": float64(10)}, reply: `{"start":10,"limit":10,"length":0,"total":10,"next":"","users":[]}`, pageKey: "users", wantEmpty: true},
		{name: "user_create_empty_body", step: "step.auth0_user_create", method: "POST", path: "/api/v2/users", input: userInput, wantUnknown: true},
		{name: "user_create_empty_object", step: "step.auth0_user_create", method: "POST", path: "/api/v2/users", input: userInput, reply: `{}`, wantUnknown: true},
		{name: "user_create_missing_identity", step: "step.auth0_user_create", method: "POST", path: "/api/v2/users", input: userInput, reply: `{"email":"observed@example.invalid"}`, wantUnknown: true},
		{name: "client_create_omitted_secret", step: "step.auth0_client_create", method: "POST", path: "/api/v2/clients", input: clientInput, reply: `{"client_id":"observed-client","name":"Observed application","app_type":"regular_web"}`, requireKeys: []string{"name", "app_type"}, forbidKeys: []string{"client_secret", "signing_keys", "encryption_key", "client_metadata", "client_authentication_methods", "addons"}, wantID: "observed-client"},
		{name: "client_create_returned_secrets", step: "step.auth0_client_create", method: "POST", path: "/api/v2/clients", input: clientInput, reply: clientReply, requireKeys: []string{"name", "app_type", "callbacks"}, forbidKeys: []string{"client_secret", "signing_keys", "encryption_key", "client_metadata", "client_authentication_methods", "addons"}, wantID: "observed-client"},
		{name: "client_get", step: "step.auth0_client_get", method: "GET", path: "/api/v2/clients/observed-client", input: map[string]any{"client_id": "observed-client"}, reply: clientReply, requireKeys: []string{"name", "app_type", "callbacks"}, forbidKeys: []string{"client_secret", "signing_keys", "encryption_key", "client_metadata", "client_authentication_methods", "addons"}, wantID: "observed-client"},
		{name: "client_list", step: "step.auth0_client_list", method: "GET", path: "/api/v2/clients", input: map[string]any{"page": float64(1), "per_page": float64(10)}, reply: `{"start":10,"limit":10,"length":1,"total":11,"next":"","clients":[` + clientReply + `]}`, requireKeys: []string{"name", "app_type", "callbacks"}, forbidKeys: []string{"client_secret", "signing_keys", "encryption_key", "client_metadata", "client_authentication_methods", "addons"}, pageKey: "clients", wantID: "observed-client"},
		{name: "client_empty_list", step: "step.auth0_client_list", method: "GET", path: "/api/v2/clients", input: map[string]any{"page": float64(1), "per_page": float64(10)}, reply: `{"start":10,"limit":10,"length":0,"total":10,"next":"","clients":[]}`, pageKey: "clients", wantEmpty: true},
		{name: "client_create_empty_body", step: "step.auth0_client_create", method: "POST", path: "/api/v2/clients", input: clientInput, wantUnknown: true},
		{name: "client_create_empty_object", step: "step.auth0_client_create", method: "POST", path: "/api/v2/clients", input: clientInput, reply: `{}`, wantUnknown: true},
		{name: "client_create_null_response", step: "step.auth0_client_create", method: "POST", path: "/api/v2/clients", input: clientInput, reply: `null`, wantUnknown: true},
		{name: "client_create_missing_identity", step: "step.auth0_client_create", method: "POST", path: "/api/v2/clients", input: clientInput, reply: `{"name":"Observed application"}`, wantUnknown: true},
	}
	for _, tc := range tests {
		for _, typed := range []bool{false, true} {
			mode := "legacy"
			if typed {
				mode = "typed"
			}
			t.Run(tc.name+"/"+mode, func(t *testing.T) {
				var calls atomic.Int32
				server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					calls.Add(1)
					if r.Method != tc.method || r.URL.Path != tc.path || r.Header.Get("Authorization") != "Bearer fixture-management-token" {
						t.Error("unexpected actual SDK request")
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					if tc.method == "POST" {
						var request map[string]any
						if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
							t.Error("invalid actual SDK request JSON")
							w.WriteHeader(http.StatusBadRequest)
							return
						}
						key := "password"
						if tc.path == "/api/v2/clients" {
							key = "client_secret"
						}
						if request[key] != credentialCanary {
							t.Error("actual SDK request lost original credential")
							w.WriteHeader(http.StatusBadRequest)
							return
						}
					}
					if tc.pageKey != "" {
						q := r.URL.Query()
						if q.Get("page") != "1" || q.Get("per_page") != "10" || q.Get("include_totals") != "true" {
							t.Error("actual SDK pagination query mismatch")
							w.WriteHeader(http.StatusBadRequest)
							return
						}
					}
					w.Header().Set("Content-Type", "application/json")
					if tc.method == "POST" {
						w.WriteHeader(http.StatusCreated)
					}
					_, _ = w.Write([]byte(tc.reply))
				}))
				defer server.Close()
				client, err := mgmt.New(server.URL, mgmt.WithStaticToken("fixture-management-token"), mgmt.WithClient(server.Client()), mgmt.WithNoRetries())
				if err != nil {
					t.Fatal(err)
				}
				module := "credential-output:" + t.Name()
				RegisterClient(module, &Auth0Client{Management: client, Domain: server.URL})
				defer UnregisterClient(module)
				output := runCredentialOutputStep(t, typed, tc.step, module, tc.input)
				if calls.Load() != 1 {
					t.Fatalf("actual SDK request count = %d, want 1", calls.Load())
				}
				raw, err := json.Marshal(output)
				if err != nil {
					t.Fatal(err)
				}
				if strings.Contains(string(raw), credentialCanary) || strings.Contains(string(raw), "caller-supplied-id") || strings.Contains(string(raw), "caller@example.invalid") || strings.Contains(string(raw), "Caller application") {
					t.Error("caller credential or unobserved request identity escaped ordinary output")
				}
				if tc.wantUnknown {
					reason, ok := output["error"].(string)
					if !ok || !strings.Contains(reason, "outcome unknown") || len(output) != 1 {
						t.Error("missing closed unknown outcome for unobserved create reply")
					}
					return
				}
				if _, ok := output["error"]; ok {
					t.Fatal("unexpected output error")
				}
				item := output
				if tc.pageKey != "" {
					page, ok := output[tc.pageKey].(map[string]any)
					if !ok {
						t.Fatal("missing list page envelope")
					}
					total := float64(11)
					if tc.wantEmpty {
						total = 10
					}
					if page["start"] != float64(10) || page["limit"] != float64(10) || page["total"] != total {
						t.Fatal("pagination metadata lost")
					}
					values, ok := page[tc.pageKey].([]any)
					if !ok {
						t.Fatal("missing list array")
					}
					if tc.wantEmpty {
						if len(values) != 0 || page["length"] != float64(0) {
							t.Fatal("empty list changed")
						}
						return
					}
					if len(values) != 1 || page["length"] != float64(1) {
						t.Fatal("list count changed")
					}
					item, ok = values[0].(map[string]any)
					if !ok {
						t.Fatal("invalid list item")
					}
				}
				idKey := "user_id"
				if strings.Contains(tc.step, "_client_") {
					idKey = "client_id"
				}
				if item[idKey] != tc.wantID {
					t.Error("authoritative identity lost")
				}
				if idKey == "user_id" && (item["email"] != "observed@example.invalid" || item["email_verified"] != true) {
					t.Error("observed user values changed")
				}
				if idKey == "client_id" && (item["name"] != "Observed application" || item["app_type"] != "regular_web") {
					t.Error("observed client values changed")
				}
				if rawCallbacks, ok := item["callbacks"]; ok {
					callbacks, ok := rawCallbacks.([]any)
					if !ok || len(callbacks) != 1 || callbacks[0] != "https://app.example.invalid/callback" {
						t.Error("legitimate callback value changed")
					}
					for key, want := range map[string]any{"is_token_endpoint_ip_header_trusted": true, "custom_login_page_on": false, "skip_non_verifiable_callback_uri_confirmation_prompt": false, "third_party_security_mode": "strict", "redirection_policy": "strict"} {
						if item[key] != want {
							t.Errorf("known safe policy field %s changed or absent", key)
						}
					}
					for key, want := range map[string]string{"organization_discovery_methods": "email_domain", "async_approval_notification_channels": "email"} {
						values, ok := item[key].([]any)
						if !ok || len(values) != 1 || values[0] != want {
							t.Errorf("known safe policy list %s changed or absent", key)
						}
					}
				}
				for _, key := range tc.requireKeys {
					if _, ok := item[key]; !ok {
						t.Errorf("legitimate field %s lost", key)
					}
				}
				for _, key := range tc.forbidKeys {
					if _, ok := item[key]; ok {
						t.Errorf("credential-bearing field %s escaped", key)
					}
				}
			})
		}
	}
}
