package lego

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-acme/lego/v5/acme"
	"github.com/go-acme/lego/v5/challenge"
	"github.com/go-acme/lego/v5/internal/tester"
	"github.com/go-acme/lego/v5/internal/tester/servermock"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewClient(t *testing.T) {
	server := tester.MockACMEServer().BuildHTTPS(t)

	key, err := rsa.GenerateKey(rand.Reader, 1024)
	require.NoError(t, err, "Could not generate test key")

	user := mockUser{
		email:      "test@test.com",
		regres:     new(acme.ExtendedAccount),
		privatekey: key,
	}

	config := NewConfig(user)
	config.CADirURL = server.URL + "/dir"
	config.HTTPClient = server.Client()

	client, err := NewClient(config)
	require.NoError(t, err, "Could not create client")

	assert.NotNil(t, client)
}

type mockUser struct {
	email      string
	regres     *acme.ExtendedAccount
	privatekey *rsa.PrivateKey
}

func (u mockUser) GetEmail() string                       { return u.email }
func (u mockUser) GetRegistration() *acme.ExtendedAccount { return u.regres }
func (u mockUser) GetPrivateKey() crypto.Signer           { return u.privatekey }

func newTestClient(t *testing.T, server *httptest.Server) *Client {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 1024)
	require.NoError(t, err, "Could not generate test key")

	user := mockUser{email: "test@test.com", regres: new(acme.ExtendedAccount), privatekey: key}

	config := NewConfig(user)
	config.CADirURL = server.URL + "/dir"
	config.HTTPClient = server.Client()

	client, err := NewClient(config)
	require.NoError(t, err, "Could not create client")

	return client
}

func TestClient_NewOrderForDomains(t *testing.T) {
	server := tester.MockACMEServer().
		Route("POST /newOrder", http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
			rw.Header().Set("Location", "https://"+req.Host+"/order/1")
			servermock.JSONEncode(acme.Order{
				Status:         acme.StatusPending,
				Identifiers:    []acme.Identifier{{Type: "dns", Value: "example.com"}},
				Authorizations: []string{"https://" + req.Host + "/authz/1"},
				Finalize:       "https://" + req.Host + "/finalize/1",
			}).ServeHTTP(rw, req)
		})).
		BuildHTTPS(t)

	client := newTestClient(t, server)

	order, err := client.NewOrderForDomains(t.Context(), []string{"example.com"})
	require.NoError(t, err)
	require.NotNil(t, order)

	assert.Equal(t, acme.StatusPending, order.Status)
	assert.Equal(t, server.URL+"/order/1", order.Location)
	assert.Equal(t, []string{server.URL + "/authz/1"}, order.Authorizations)
}

func TestClient_FetchAuthorization(t *testing.T) {
	server := tester.MockACMEServer().
		Route("POST /authz/1", http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
			servermock.JSONEncode(acme.Authorization{
				Status:     acme.StatusPending,
				Identifier: acme.Identifier{Type: "dns", Value: "example.com"},
				Challenges: []acme.Challenge{
					{
						Type:              string(challenge.DNSPersist01),
						URL:               "https://" + req.Host + "/chlg/1",
						Status:            acme.StatusPending,
						AccountURI:        "https://" + req.Host + "/account/1",
						IssuerDomainNames: []string{"authority.example"},
					},
				},
			}).ServeHTTP(rw, req)
		})).
		BuildHTTPS(t)

	client := newTestClient(t, server)

	authz, err := client.FetchAuthorization(t.Context(), server.URL+"/authz/1")
	require.NoError(t, err)
	require.NotNil(t, authz)

	require.Len(t, authz.Challenges, 1)
	assert.Equal(t, string(challenge.DNSPersist01), authz.Challenges[0].Type)
}
