package main

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"strings"
)

type metadata struct {
	Issuer  string `json:"issuer"`
	KeysURI string `json:"jwks_uri"`
}

type keySet struct {
	Keys []struct {
		Kid string `json:"kid"`
		Kty string `json:"kty"`
		Alg string `json:"alg"`
		Use string `json:"use"`
		N   string `json:"n"`
		E   string `json:"e"`
		D   string `json:"d"`
	} `json:"keys"`
}

type header struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
	Kid string `json:"kid"`
}

type claims struct {
	Issuer   string   `json:"iss"`
	Subject  string   `json:"sub"`
	Audience audience `json:"aud"`
	ClientID string   `json:"client_id"`
	Expiry   int64    `json:"exp"`
	IssuedAt int64    `json:"iat"`
	Identity string   `json:"jti"`
	Scope    string   `json:"scope"`
}

type audience []string

func (a *audience) UnmarshalJSON(raw []byte) error {
	var one string
	if err := json.Unmarshal(raw, &one); err == nil {
		*a = audience{one}
		return nil
	}
	var many []string
	if err := json.Unmarshal(raw, &many); err != nil {
		return err
	}
	*a = audience(many)
	return nil
}

func verifyToken(base, token string) error {
	described, err := readJSON[metadata](base + "/.well-known/oauth-authorization-server")
	if err != nil {
		return err
	}
	published, err := readJSON[keySet](described.KeysURI)
	if err != nil {
		return err
	}
	if len(published.Keys) == 0 {
		return fmt.Errorf("no keys are published")
	}
	for _, key := range published.Keys {
		if key.D != "" {
			return fmt.Errorf("a private member is published")
		}
	}

	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return fmt.Errorf("the token is not a compact signature")
	}

	var head header
	if err := decodePart(parts[0], &head); err != nil {
		return err
	}
	if head.Alg != "RS256" {
		return fmt.Errorf("unexpected algorithm %q", head.Alg)
	}
	if head.Typ != "at+jwt" {
		return fmt.Errorf("unexpected type %q", head.Typ)
	}

	var chosen *rsa.PublicKey
	for _, key := range published.Keys {
		if key.Kid != head.Kid || key.Kty != "RSA" {
			continue
		}
		modulus, err := base64.RawURLEncoding.DecodeString(key.N)
		if err != nil {
			return err
		}
		exponent, err := base64.RawURLEncoding.DecodeString(key.E)
		if err != nil {
			return err
		}
		chosen = &rsa.PublicKey{
			N: new(big.Int).SetBytes(modulus),
			E: int(new(big.Int).SetBytes(exponent).Int64()),
		}
	}
	if chosen == nil {
		return fmt.Errorf("no published key named %q", head.Kid)
	}

	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return err
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(chosen, crypto.SHA256, digest[:], signature); err != nil {
		return fmt.Errorf("the signature does not hold: %w", err)
	}

	var body claims
	if err := decodePart(parts[1], &body); err != nil {
		return err
	}
	if body.Issuer != described.Issuer {
		return fmt.Errorf("issuer %q is not %q", body.Issuer, described.Issuer)
	}
	if len(body.Audience) == 0 {
		return fmt.Errorf("no audience")
	}
	if body.ClientID == "" || body.Identity == "" || body.Expiry == 0 {
		return fmt.Errorf("a required claim is missing")
	}
	if body.Expiry <= body.IssuedAt {
		return fmt.Errorf("the token expires before it was issued")
	}
	return nil
}

func decodePart(part string, into any) error {
	raw, err := base64.RawURLEncoding.DecodeString(part)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, into)
}

func readJSON[T any](target string) (T, error) {
	var value T
	response, err := http.Get(target)
	if err != nil {
		return value, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return value, fmt.Errorf("%s answered %d", target, response.StatusCode)
	}
	return value, json.NewDecoder(response.Body).Decode(&value)
}
