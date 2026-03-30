package socialauth

import "errors"

var (
	ErrInvalidCode         = errors.New("socialauth: invalid authorization code")
	ErrInvalidToken        = errors.New("socialauth: invalid access token")
	ErrTokenExpired        = errors.New("socialauth: token expired")
	ErrRefreshNotSupported = errors.New("socialauth: refresh not supported")
	ErrProviderError       = errors.New("socialauth: provider returned error")
	ErrNetworkError        = errors.New("socialauth: network error")
)

// ProviderError wraps a provider-specific error response.
type ProviderError struct {
	Provider    string `json:"provider"`
	Code        string `json:"code,omitempty"`
	Description string `json:"description"`
	StatusCode  int    `json:"status_code,omitempty"`
}

func (e *ProviderError) Error() string {
	if e.Code != "" {
		return "socialauth: " + e.Provider + ": [" + e.Code + "] " + e.Description
	}
	return "socialauth: " + e.Provider + ": " + e.Description
}

func (e *ProviderError) Unwrap() error { return ErrProviderError }
