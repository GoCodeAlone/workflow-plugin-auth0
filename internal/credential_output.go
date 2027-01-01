package internal

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	mgmt "github.com/auth0/go-auth0/management"
)

// createReply separates the SDK request object from the observed response.
// The pinned SDK's typed Create methods delegate to Management.Request with
// the same request/response pointer. Absent response fields can otherwise
// retain caller credentials and caller-selected IDs.
type createReply[T any] struct {
	request *T
	reply   *T
}

func (p *createReply[T]) MarshalJSON() ([]byte, error) {
	return json.Marshal(p.request)
}

func (p *createReply[T]) UnmarshalJSON(data []byte) error {
	var reply *T
	if err := json.Unmarshal(data, &reply); err != nil {
		return err
	}
	p.reply = reply
	return nil
}

func createObserved[T any](ctx context.Context, client *mgmt.Management, resource string, request *T) (*T, error) {
	payload := &createReply[T]{request: request}
	// Use the owning Auth0 SDK's normal authenticated request path, just as
	// its UserManager.Create and ClientManager.Create methods do.
	if err := client.Request(ctx, http.MethodPost, client.URI(resource), payload); err != nil {
		return nil, err
	}
	if payload.reply == nil {
		return nil, fmt.Errorf("auth0 create outcome unknown: no authoritative response")
	}
	return payload.reply, nil
}

// User and application output are intentionally distinct from SDK input
// shapes. Never serialize SDK credential fields, arbitrary metadata or
// nested provider configuration into ordinary pipeline output.
type userOutput struct {
	ID                *string    `json:"user_id,omitempty"`
	Connection        *string    `json:"connection,omitempty"`
	Email             *string    `json:"email,omitempty"`
	Name              *string    `json:"name,omitempty"`
	GivenName         *string    `json:"given_name,omitempty"`
	FamilyName        *string    `json:"family_name,omitempty"`
	Username          *string    `json:"username,omitempty"`
	Nickname          *string    `json:"nickname,omitempty"`
	ScreenName        *string    `json:"screen_name,omitempty"`
	Description       *string    `json:"description,omitempty"`
	Location          *string    `json:"location,omitempty"`
	PhoneNumber       *string    `json:"phone_number,omitempty"`
	CreatedAt         *time.Time `json:"created_at,omitempty"`
	UpdatedAt         *time.Time `json:"updated_at,omitempty"`
	LastLogin         *time.Time `json:"last_login,omitempty"`
	LastPasswordReset *time.Time `json:"last_password_reset,omitempty"`
	EmailVerified     *bool      `json:"email_verified,omitempty"`
	PhoneVerified     *bool      `json:"phone_verified,omitempty"`
	Picture           *string    `json:"picture,omitempty"`
	Blocked           *bool      `json:"blocked,omitempty"`
	LoginsCount       *int64     `json:"logins_count,omitempty"`
	Multifactor       *[]string  `json:"multifactor,omitempty"`
	ClientID          *string    `json:"client_id,omitempty"`
}

func observedUser(u *mgmt.User) (userOutput, error) {
	if u == nil || u.ID == nil || *u.ID == "" {
		return userOutput{}, fmt.Errorf("auth0 user response missing authoritative identity")
	}
	return userOutput{
		ID: u.ID, Connection: u.Connection, Email: u.Email, Name: u.Name,
		GivenName: u.GivenName, FamilyName: u.FamilyName, Username: u.Username,
		Nickname: u.Nickname, ScreenName: u.ScreenName, Description: u.Description,
		Location: u.Location, PhoneNumber: u.PhoneNumber, CreatedAt: u.CreatedAt,
		UpdatedAt: u.UpdatedAt, LastLogin: u.LastLogin, LastPasswordReset: u.LastPasswordReset,
		EmailVerified: u.EmailVerified, PhoneVerified: u.PhoneVerified, Picture: u.Picture,
		Blocked: u.Blocked, LoginsCount: u.LoginsCount, Multifactor: u.Multifactor, ClientID: u.ClientID,
	}, nil
}

type clientOutput struct {
	ID                                             *string   `json:"client_id,omitempty"`
	Name                                           *string   `json:"name,omitempty"`
	Description                                    *string   `json:"description,omitempty"`
	AppType                                        *string   `json:"app_type,omitempty"`
	LogoURI                                        *string   `json:"logo_uri,omitempty"`
	IsFirstParty                                   *bool     `json:"is_first_party,omitempty"`
	OIDCConformant                                 *bool     `json:"oidc_conformant,omitempty"`
	Callbacks                                      *[]string `json:"callbacks,omitempty"`
	AllowedOrigins                                 *[]string `json:"allowed_origins,omitempty"`
	WebOrigins                                     *[]string `json:"web_origins,omitempty"`
	ClientAliases                                  *[]string `json:"client_aliases,omitempty"`
	AllowedClients                                 *[]string `json:"allowed_clients,omitempty"`
	AllowedLogoutURLs                              *[]string `json:"allowed_logout_urls,omitempty"`
	SSO                                            *bool     `json:"sso,omitempty"`
	SSODisabled                                    *bool     `json:"sso_disabled,omitempty"`
	CrossOriginAuth                                *bool     `json:"cross_origin_authentication,omitempty"`
	GrantTypes                                     *[]string `json:"grant_types,omitempty"`
	TokenEndpointAuthMethod                        *string   `json:"token_endpoint_auth_method,omitempty"`
	OrganizationUsage                              *string   `json:"organization_usage,omitempty"`
	OrganizationRequireBehavior                    *string   `json:"organization_require_behavior,omitempty"`
	RequirePushedAuthorizationRequests             *bool     `json:"require_pushed_authorization_requests,omitempty"`
	ComplianceLevel                                *string   `json:"compliance_level,omitempty"`
	RequireProofOfPossession                       *bool     `json:"require_proof_of_possession,omitempty"`
	IsTokenEndpointIPHeaderTrusted                 *bool     `json:"is_token_endpoint_ip_header_trusted,omitempty"`
	CustomLoginPageOn                              *bool     `json:"custom_login_page_on,omitempty"`
	SkipNonVerifiableCallbackURIConfirmationPrompt *bool     `json:"skip_non_verifiable_callback_uri_confirmation_prompt,omitempty"`
	OrganizationDiscoveryMethods                   *[]string `json:"organization_discovery_methods,omitempty"`
	AsyncApprovalNotificationChannels              *[]string `json:"async_approval_notification_channels,omitempty"`
	ThirdPartySecurityMode                         *string   `json:"third_party_security_mode,omitempty"`
	RedirectionPolicy                              *string   `json:"redirection_policy,omitempty"`
}

func observedClient(c *mgmt.Client) (clientOutput, error) {
	if c == nil || c.ClientID == nil || *c.ClientID == "" {
		return clientOutput{}, fmt.Errorf("auth0 client response missing authoritative identity")
	}
	return clientOutput{
		ID: c.ClientID, Name: c.Name, Description: c.Description, AppType: c.AppType,
		LogoURI: c.LogoURI, IsFirstParty: c.IsFirstParty, OIDCConformant: c.OIDCConformant,
		Callbacks: c.Callbacks, AllowedOrigins: c.AllowedOrigins, WebOrigins: c.WebOrigins,
		ClientAliases: c.ClientAliases, AllowedClients: c.AllowedClients, AllowedLogoutURLs: c.AllowedLogoutURLs,
		SSO: c.SSO, SSODisabled: c.SSODisabled, CrossOriginAuth: c.CrossOriginAuth, GrantTypes: c.GrantTypes,
		TokenEndpointAuthMethod: c.TokenEndpointAuthMethod, OrganizationUsage: c.OrganizationUsage,
		OrganizationRequireBehavior:        c.OrganizationRequireBehavior,
		RequirePushedAuthorizationRequests: c.RequirePushedAuthorizationRequests,
		ComplianceLevel:                    c.ComplianceLevel, RequireProofOfPossession: c.RequireProofOfPossession,
		IsTokenEndpointIPHeaderTrusted:                 c.IsTokenEndpointIPHeaderTrusted,
		CustomLoginPageOn:                              c.CustomLoginPageOn,
		SkipNonVerifiableCallbackURIConfirmationPrompt: c.SkipNonVerifiableCallbackURIConfirmationPrompt,
		OrganizationDiscoveryMethods:                   c.OrganizationDiscoveryMethods,
		AsyncApprovalNotificationChannels:              c.AsyncApprovalNotificationChannels,
		ThirdPartySecurityMode:                         c.ThirdPartySecurityMode,
		RedirectionPolicy:                              c.RedirectionPolicy,
	}, nil
}

type pageOutput struct {
	Start  int    `json:"start"`
	Limit  int    `json:"limit"`
	Length int    `json:"length"`
	Total  int    `json:"total"`
	Next   string `json:"next"`
}

func observedPage(page mgmt.List) pageOutput {
	return pageOutput{Start: page.Start, Limit: page.Limit, Length: page.Length, Total: page.Total, Next: page.Next}
}

type userPageOutput struct {
	pageOutput
	Users []userOutput `json:"users"`
}

func observedUsers(page *mgmt.UserList) (userPageOutput, error) {
	if page == nil || page.Users == nil {
		return userPageOutput{}, fmt.Errorf("auth0 user list response missing collection")
	}
	out := userPageOutput{pageOutput: observedPage(page.List), Users: make([]userOutput, 0, len(page.Users))}
	for _, user := range page.Users {
		value, err := observedUser(user)
		if err != nil {
			return userPageOutput{}, err
		}
		out.Users = append(out.Users, value)
	}
	return out, nil
}

type clientPageOutput struct {
	pageOutput
	Clients []clientOutput `json:"clients"`
}

func observedClients(page *mgmt.ClientList) (clientPageOutput, error) {
	if page == nil || page.Clients == nil {
		return clientPageOutput{}, fmt.Errorf("auth0 client list response missing collection")
	}
	out := clientPageOutput{pageOutput: observedPage(page.List), Clients: make([]clientOutput, 0, len(page.Clients))}
	for _, client := range page.Clients {
		value, err := observedClient(client)
		if err != nil {
			return clientPageOutput{}, err
		}
		out.Clients = append(out.Clients, value)
	}
	return out, nil
}
