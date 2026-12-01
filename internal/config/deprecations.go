package config

// Deprecations returns a warning for each deprecated option that is set in the
// configuration, whatever its value.
//
//goland:noinspection GoMixedReceiverTypes
func (c Config) Deprecations() []string {
	var warnings []string

	if c.OAuth2.RefreshNonce != OAuth2RefreshNonceUnset {
		warnings = append(warnings, "oauth2.refresh-nonce is deprecated and has no effect. "+
			"A refresh always expects the nonce of the initial login and accepts a refreshed ID token without a nonce. "+
			"Remove the option from the configuration.")
	}

	return warnings
}
