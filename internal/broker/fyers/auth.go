package fyers

import (
	"fmt"
	"net/url"

	fyersgosdk "github.com/FyersDev/fyers-go-sdk"
)

type AuthClient struct {
	client *fyersgosdk.Client
}

func NewAuthClient(
	appId string,
	appSecret string,
	redirectUrl string,
) *AuthClient {
	client := fyersgosdk.SetClientData(
		appId,
		appSecret,
		redirectUrl,
	)

	return &AuthClient{
		client: client,
	}
}

func (a *AuthClient) GenerateLoginURL(state string) (string, error) {

	loginURL := a.client.GetLoginURL()

	parsedURL, err := url.Parse(loginURL)
	if err != nil {
		return "", err
	}

	query := parsedURL.Query()
	query.Set("state", state)

	parsedURL.RawQuery = query.Encode()

	return parsedURL.String(), nil
}

func (a *AuthClient) ExchangeAuthCode(
	authCode string,
) (string, error) {
	response, err := a.client.GenerateAccessToken(
		authCode,
		a.client,
	)

	if err != nil {
		return "", fmt.Errorf("FYERS token exchange failed: %w", err)
	}

	return response, nil
}
