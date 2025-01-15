package main

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"time"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/clientcredentials"
)

func main() {
	base := os.Getenv("OAUTH2_BASE")
	if base == "" {
		base = "http://127.0.0.1:8080"
	}

	config := oauth2.Config{
		ClientID:     env("OAUTH2_CLIENT_ID", "web"),
		ClientSecret: env("OAUTH2_CLIENT_SECRET", "s3cret"),
		RedirectURL:  env("OAUTH2_REDIRECT_URI", "https://client.example/cb"),
		Scopes:       []string{"read"},
		Endpoint: oauth2.Endpoint{
			AuthURL:       base + "/authorize",
			DeviceAuthURL: base + "/device_authorization",
			TokenURL:      base + "/token",
			AuthStyle:     oauth2.AuthStyleInHeader,
		},
	}

	verifier := oauth2.GenerateVerifier()
	target := config.AuthCodeURL("xyz", oauth2.S256ChallengeOption(verifier))

	code, state, err := follow(target)
	if err != nil {
		fail("authorization", err)
	}
	if state != "xyz" {
		fail("state", fmt.Errorf("got %q", state))
	}
	report("authorization code received")

	token, err := config.Exchange(context.Background(), code, oauth2.VerifierOption(verifier))
	if err != nil {
		fail("exchange", err)
	}
	if token.AccessToken == "" {
		fail("exchange", fmt.Errorf("no access token"))
	}
	if token.TokenType != "Bearer" {
		fail("exchange", fmt.Errorf("token type %q", token.TokenType))
	}
	if token.Expiry.IsZero() {
		fail("exchange", fmt.Errorf("no expiry"))
	}
	report("token issued")

	if err := verifyToken(base, token.AccessToken); err != nil {
		fail("profile", err)
	}
	report("token verified under the published keys")

	if token.RefreshToken == "" {
		fail("renewal", fmt.Errorf("no refresh token"))
	}
	stale := *token
	stale.Expiry = time.Now().Add(-time.Hour)
	renewed, err := config.TokenSource(context.Background(), &stale).Token()
	if err != nil {
		fail("renewal", err)
	}
	if renewed.AccessToken == token.AccessToken {
		fail("renewal", fmt.Errorf("the token was not rotated"))
	}
	report("grant renewed and rotated")

	spent := *token
	spent.Expiry = time.Now().Add(-time.Hour)
	if _, err := config.TokenSource(context.Background(), &spent).Token(); err == nil {
		fail("renewal", fmt.Errorf("a spent renewal was accepted"))
	}
	report("spent renewal refused")

	if _, err := config.Exchange(context.Background(), code, oauth2.VerifierOption(verifier)); err == nil {
		fail("replay", fmt.Errorf("a spent code was accepted"))
	}
	report("replayed code refused")

	if _, err := config.Exchange(context.Background(), code, oauth2.VerifierOption(oauth2.GenerateVerifier())); err == nil {
		fail("verifier", fmt.Errorf("a wrong verifier was accepted"))
	}
	report("wrong verifier refused")

	direct := clientcredentials.Config{
		ClientID:     config.ClientID,
		ClientSecret: config.ClientSecret,
		TokenURL:     config.Endpoint.TokenURL,
		Scopes:       []string{"read"},
		AuthStyle:    oauth2.AuthStyleInHeader,
	}
	own, err := direct.Token(context.Background())
	if err != nil {
		fail("client credentials", err)
	}
	if own.AccessToken == "" {
		fail("client credentials", fmt.Errorf("no access token"))
	}
	if own.RefreshToken != "" {
		fail("client credentials", fmt.Errorf("a renewal was offered"))
	}
	report("client credentials granted")

	public := oauth2.Config{
		ClientID: env("OAUTH2_DEVICE_CLIENT_ID", "device"),
		Scopes:   []string{"read"},
		Endpoint: oauth2.Endpoint{
			TokenURL:      base + "/token",
			DeviceAuthURL: base + "/device_authorization",
			AuthStyle:     oauth2.AuthStyleInParams,
		},
	}

	device, err := public.DeviceAuth(context.Background())
	if err != nil {
		fail("device", err)
	}
	if device.UserCode == "" || device.DeviceCode == "" {
		fail("device", fmt.Errorf("nothing to show or to poll with"))
	}
	if _, err := public.DeviceAccessToken(pending(), device); err == nil {
		fail("device", fmt.Errorf("an undecided grant was answered"))
	}
	report("undecided device grant withheld")

	if err := approve(base, device.UserCode); err != nil {
		fail("device", err)
	}
	deviceToken, err := public.DeviceAccessToken(context.Background(), device)
	if err != nil {
		fail("device", err)
	}
	if deviceToken.AccessToken == "" {
		fail("device", fmt.Errorf("no access token"))
	}
	report("device grant approved and issued")

	fmt.Println("oracle: every flow agreed")
}

func pending() context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	_ = cancel
	return ctx
}

func approve(base, userCode string) error {
	response, err := http.PostForm(base+"/device", url.Values{"user_code": {userCode}})
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("approval answered %d", response.StatusCode)
	}
	return nil
}

func follow(target string) (string, string, error) {
	client := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	request, err := http.NewRequest(http.MethodGet, target, nil)
	if err != nil {
		return "", "", err
	}
	if cookie := os.Getenv("OAUTH2_SESSION_COOKIE"); cookie != "" {
		request.Header.Set("Cookie", cookie)
	}
	response, err := client.Do(request)
	if err != nil {
		return "", "", err
	}
	defer response.Body.Close()

	if response.StatusCode != http.StatusFound {
		return "", "", fmt.Errorf("status %d", response.StatusCode)
	}
	location, err := url.Parse(response.Header.Get("Location"))
	if err != nil {
		return "", "", err
	}
	query := location.Query()
	if query.Get("error") != "" {
		return "", "", fmt.Errorf("refused: %s", query.Get("error"))
	}
	if query.Get("code") == "" {
		return "", "", fmt.Errorf("no code in %q", location.String())
	}
	return query.Get("code"), query.Get("state"), nil
}

func env(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}

func report(step string) {
	fmt.Println("oracle:", step)
}

func fail(step string, err error) {
	fmt.Fprintf(os.Stderr, "oracle: %s failed: %v\n", step, err)
	os.Exit(1)
}
