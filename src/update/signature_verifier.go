// Package update provides functionality for checking and applying updates
package update

// SignatureAlgorithm represents a cryptographic signature algorithm
type SignatureAlgorithm string

const (
	Ed25519Algorithm SignatureAlgorithm = "ed25519"
	RSAAlgorithm     SignatureAlgorithm = "rsa"
	ECDSAAlgorithm   SignatureAlgorithm = "ecdsa"
)
