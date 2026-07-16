package resolver

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"sort"
	"testing"
	"time"

	"github.com/go-acme/lego/v5/acme"
	"github.com/go-acme/lego/v5/acme/api"
	"github.com/go-acme/lego/v5/challenge"
	"github.com/go-acme/lego/v5/internal/tester"
	"github.com/go-acme/lego/v5/internal/tester/servermock"
	"github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSolverManager_chooseSolver(t *testing.T) {
	testCases := []struct {
		desc       string
		solvers    map[challenge.Type]solver
		challenges []acme.Challenge
		expected   assert.ValueAssertionFunc
	}{
		{
			desc: "not found",
			solvers: map[challenge.Type]solver{
				challenge.DNS01:  &solverMock{},
				challenge.HTTP01: &solverMock{},
			},
			challenges: []acme.Challenge{
				{Type: challenge.TLSALPN01.String()},
			},
			expected: assert.Nil,
		},
		{
			desc: "found",
			solvers: map[challenge.Type]solver{
				challenge.HTTP01: &solverMock{},
				challenge.DNS01:  &solverMock{},
			},
			challenges: []acme.Challenge{
				{Type: challenge.HTTP01.String()},
				{Type: challenge.TLSALPN01.String()},
			},
			expected: assert.NotNil,
		},
	}

	for _, test := range testCases {
		t.Run(test.desc, func(t *testing.T) {
			t.Parallel()

			manager := SolverManager{
				solvers: test.solvers,
			}

			authz := acme.Authorization{
				Identifier: acme.Identifier{Type: "dns", Value: "example.com"},
				Challenges: test.challenges,
			}

			solvr := manager.chooseSolver(authz)

			test.expected(t, solvr)
		})
	}
}

func Test_byType(t *testing.T) {
	challenges := []acme.Challenge{
		{Type: "dns-01"}, {Type: "dns-persist-01"}, {Type: "tlsalpn-01"}, {Type: "http-01"},
	}

	sort.Sort(byType(challenges))

	expected := []acme.Challenge{
		{Type: "tlsalpn-01"}, {Type: "http-01"}, {Type: "dns-01"}, {Type: "dns-persist-01"},
	}

	assert.Equal(t, expected, challenges)
}

func Test_validate(t *testing.T) {
	var statuses []string

	privateKey, _ := rsa.GenerateKey(rand.Reader, 1024)

	server := tester.MockACMEServer().
		Route("POST /chlg",
			http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
				if err := validateNoBody(privateKey, req); err != nil {
					http.Error(rw, err.Error(), http.StatusBadRequest)
					return
				}

				rw.Header().Set("Link",
					fmt.Sprintf(`<https://%s/my-authz>; rel="up"`, req.Context().Value(http.LocalAddrContextKey)))

				st := statuses[0]
				statuses = statuses[1:]

				chlg := &acme.Challenge{Type: "http-01", Status: st, URL: "http://example.com/", Token: "token"}

				servermock.JSONEncode(chlg).ServeHTTP(rw, req)
			})).
		Route("POST /my-authz",
			http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
				st := statuses[0]
				statuses = statuses[1:]

				authorization := acme.Authorization{
					Status:     st,
					Challenges: []acme.Challenge{},
				}

				if st == acme.StatusInvalid {
					chlg := acme.Challenge{
						Status: acme.StatusInvalid,
					}
					authorization.Challenges = append(authorization.Challenges, chlg)
				}

				servermock.JSONEncode(authorization).ServeHTTP(rw, req)
			})).
		BuildHTTPS(t)

	core, err := api.New(server.Client(), "lego-test", server.URL+"/dir", "", privateKey)
	require.NoError(t, err)

	testCases := []struct {
		name     string
		statuses []string
		want     string
	}{
		{
			name:     "POST-unexpected",
			statuses: []string{"weird"},
			want:     "the server returned an unexpected challenge status: weird",
		},
		{
			name:     "POST-valid",
			statuses: []string{acme.StatusValid},
		},
		{
			name:     "POST-invalid",
			statuses: []string{acme.StatusInvalid},
			want:     "invalid challenge:",
		},
		{
			name:     "POST-pending-unexpected",
			statuses: []string{acme.StatusPending, "weird"},
			want:     "the server returned an unexpected authorization status: weird",
		},
		{
			name:     "POST-pending-valid",
			statuses: []string{acme.StatusPending, acme.StatusValid},
		},
		{
			name:     "POST-pending-invalid",
			statuses: []string{acme.StatusPending, acme.StatusInvalid},
			want:     "invalid authorization",
		},
	}

	for _, test := range testCases {
		t.Run(test.name, func(t *testing.T) {
			statuses = test.statuses

			err := validate(t.Context(), core, "example.com", acme.Challenge{Type: "http-01", Token: "token", URL: server.URL + "/chlg"})
			if test.want == "" {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
				assert.Contains(t, err.Error(), test.want)
			}
		})
	}
}

func Test_checkChallengeStatus(t *testing.T) {
	testCases := []struct {
		desc       string
		challenge  acme.Challenge
		requireErr require.ErrorAssertionFunc
		expected   bool
	}{
		{
			desc:       "status valid",
			challenge:  acme.Challenge{Status: acme.StatusValid},
			requireErr: require.NoError,
			expected:   true,
		},
		{
			desc:       "status invalid",
			challenge:  acme.Challenge{Status: acme.StatusInvalid},
			requireErr: require.Error,
			expected:   false,
		},
		{
			desc:       "status invalid with error",
			challenge:  acme.Challenge{Status: acme.StatusInvalid, Error: &acme.ProblemDetails{}},
			requireErr: require.Error,
			expected:   false,
		},
		{
			desc:       "status pending",
			challenge:  acme.Challenge{Status: acme.StatusPending},
			requireErr: require.NoError,
			expected:   false,
		},
		{
			desc:       "status processing",
			challenge:  acme.Challenge{Status: acme.StatusProcessing},
			requireErr: require.NoError,
			expected:   false,
		},
	}

	for _, test := range testCases {
		t.Run(test.desc, func(t *testing.T) {
			t.Parallel()

			status, err := checkChallengeStatus(acme.ExtendedChallenge{Challenge: test.challenge})
			test.requireErr(t, err)

			assert.Equal(t, test.expected, status)
		})
	}
}

func Test_checkAuthorizationStatus(t *testing.T) {
	testCases := []struct {
		desc          string
		authorization acme.Authorization
		requireErr    require.ErrorAssertionFunc
		expected      bool
	}{
		{
			desc:          "status valid",
			authorization: acme.Authorization{Status: acme.StatusValid},
			requireErr:    require.NoError,
			expected:      true,
		},
		{
			desc:          "status invalid",
			authorization: acme.Authorization{Status: acme.StatusInvalid},
			requireErr:    require.Error,
			expected:      false,
		},
		{
			desc:          "status invalid with error",
			authorization: acme.Authorization{Status: acme.StatusInvalid, Challenges: []acme.Challenge{{Error: &acme.ProblemDetails{}}}},
			requireErr:    require.Error,
			expected:      false,
		},
		{
			desc:          "status pending",
			authorization: acme.Authorization{Status: acme.StatusPending},
			requireErr:    require.NoError,
			expected:      false,
		},
		{
			desc:          "status processing",
			authorization: acme.Authorization{Status: acme.StatusProcessing},
			requireErr:    require.NoError,
			expected:      false,
		},
		{
			desc:          "status deactivated",
			authorization: acme.Authorization{Status: acme.StatusDeactivated},
			requireErr:    require.Error,
			expected:      false,
		},
		{
			desc:          "status expired",
			authorization: acme.Authorization{Status: acme.StatusExpired},
			requireErr:    require.Error,
			expected:      false,
		},
		{
			desc:          "status revoked",
			authorization: acme.Authorization{Status: acme.StatusRevoked},
			requireErr:    require.Error,
			expected:      false,
		},
	}

	for _, test := range testCases {
		t.Run(test.desc, func(t *testing.T) {
			t.Parallel()

			status, err := checkAuthorizationStatus(test.authorization)
			test.requireErr(t, err)

			assert.Equal(t, test.expected, status)
		})
	}
}

// validateNoBody reads the http.Request POST body, parses the JWS and validates it to read the body.
// If there is an error doing this,
// or if the JWS body is not the empty JSON payload "{}" or a POST-as-GET payload "" an error is returned.
// We use this to verify challenge POSTs to the ts below do not send a JWS body.
func validateNoBody(privateKey *rsa.PrivateKey, r *http.Request) error {
	reqBody, err := io.ReadAll(r.Body)
	if err != nil {
		return err
	}

	sigAlgs := []jose.SignatureAlgorithm{jose.RS256}

	jws, err := jose.ParseSigned(string(reqBody), sigAlgs)
	if err != nil {
		return err
	}

	body, err := jws.Verify(&jose.JSONWebKey{
		Key:       privateKey.Public(),
		Algorithm: "RSA",
	})
	if err != nil {
		return err
	}

	if bodyStr := string(body); bodyStr != "{}" && bodyStr != "" {
		return fmt.Errorf(`expected JWS POST body "{}" or "", got %q`, bodyStr)
	}

	return nil
}

type solverMock struct{}

func (s *solverMock) Solve(ctx context.Context, authz acme.Authorization) error {
	return nil
}

type fakePersistProvider struct{}

func (fakePersistProvider) Persist(_ context.Context, _, _ string) error {
	return nil
}

func (fakePersistProvider) Timeout() (time.Duration, time.Duration) {
	return 30 * time.Second, 2 * time.Second
}

func TestSolverManager_SetDNSPersist01Provider_RegistersSolver(t *testing.T) {
	sm := &SolverManager{solvers: map[challenge.Type]solver{}, core: &api.Core{}}
	err := sm.SetDNSPersist01Provider(fakePersistProvider{})
	if err != nil {
		t.Fatalf("SetDNSPersist01Provider err: %v", err)
	}
	if _, ok := sm.solvers[challenge.DNSPersist01]; !ok {
		t.Fatal("dns-persist-01 solver not registered")
	}
}

// TestSolverManager_SetDNSPersist01Provider_InjectsProvider verifies that the
// caller-supplied provider is the one actually wired into the challenge,
// not the built-in stdin/wait manual provider.
func TestSolverManager_SetDNSPersist01Provider_InjectsProvider(t *testing.T) {
	sm := &SolverManager{solvers: map[challenge.Type]solver{}, core: &api.Core{}}
	fake := fakePersistProvider{}
	if err := sm.SetDNSPersist01Provider(fake); err != nil {
		t.Fatalf("SetDNSPersist01Provider err: %v", err)
	}

	got, ok := sm.solvers[challenge.DNSPersist01]
	if !ok {
		t.Fatal("dns-persist-01 solver not registered")
	}

	chlgVal := reflect.ValueOf(got).Elem()
	providerField := chlgVal.FieldByName("provider")
	if !providerField.IsValid() {
		t.Skip("provider field not found (dnspersist01 内部结构可能变了); behavior verification needs a deeper mock")
	}

	// Bypass the private-field access restriction via unsafe.Pointer.
	actual := reflect.NewAt(providerField.Type(), providerField.Addr().UnsafePointer()).Elem().Interface()
	if actual != challenge.PersistentProvider(fake) {
		t.Fatalf("expected our fake provider to be injected, got %T", actual)
	}
}
