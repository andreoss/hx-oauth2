package main

import (
	"log"
	"net/http"
	"os"

	"github.com/go-oauth2/oauth2/v4"
	"github.com/go-oauth2/oauth2/v4/manage"
	"github.com/go-oauth2/oauth2/v4/models"
	"github.com/go-oauth2/oauth2/v4/server"
	"github.com/go-oauth2/oauth2/v4/store"
)

func main() {
	address := os.Getenv("REFERENCE_ADDRESS")
	if address == "" {
		address = "127.0.0.1:19096"
	}

	manager := manage.NewDefaultManager()
	manager.SetAuthorizeCodeTokenCfg(manage.DefaultAuthorizeCodeTokenCfg)
	manager.MustTokenStorage(store.NewMemoryTokenStore())

	clients := store.NewClientStore()
	_ = clients.Set("web", &models.Client{
		ID:     "web",
		Secret: "s3cret",
		Domain: "https://client.example",
	})
	manager.MapClientStorage(clients)

	srv := server.NewServer(&server.Config{
		TokenType:             "Bearer",
		AllowGetAccessRequest: false,
		AllowedResponseTypes:  []oauth2.ResponseType{oauth2.Code},
		AllowedGrantTypes: []oauth2.GrantType{
			oauth2.AuthorizationCode,
			oauth2.Refreshing,
			oauth2.ClientCredentials,
		},
		AllowedCodeChallengeMethods: []oauth2.CodeChallengeMethod{
			oauth2.CodeChallengeS256,
		},
	}, manager)

	srv.SetUserAuthorizationHandler(
		func(http.ResponseWriter, *http.Request) (string, error) {
			return "alice", nil
		},
	)
	srv.SetClientInfoHandler(server.ClientFormHandler)

	http.HandleFunc("/authorize", func(w http.ResponseWriter, r *http.Request) {
		if err := srv.HandleAuthorizeRequest(w, r); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
		}
	})
	http.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if err := srv.HandleTokenRequest(w, r); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
		}
	})

	log.Printf("reference server on %s", address)
	log.Fatal(http.ListenAndServe(address, nil))
}
