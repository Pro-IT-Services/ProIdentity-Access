//go:build !softkey && !windows && !darwin

package remote

import "proidentity/remote/securitykey"

func openKey(*Service) securitykey.Token { return nil }
