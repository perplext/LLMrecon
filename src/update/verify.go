package update

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
)

// Use SignatureAlgorithm from downgrade_protection.go

// AdvancedSignatureVerifier handles verification of update signatures with advanced features
type AdvancedSignatureVerifier struct {
	// Algorithm is the signature algorithm used
	Algorithm SignatureAlgorithm
	// PublicKey is the public key used for verification
	PublicKey interface{}
}

// NewAdvancedSignatureVerifier creates a new AdvancedSignatureVerifier with the given public key
func NewAdvancedSignatureVerifier(publicKeyData string) (*AdvancedSignatureVerifier, error) {
	if publicKeyData == "" {
		return nil, fmt.Errorf("public key is required for signature verification")
	}

	// Try to parse as PEM first
	block, _ := pem.Decode([]byte(publicKeyData))
	if block != nil {
		return parsePublicKeyFromPEM(block)
	}

	// Try to parse as base64-encoded key
	publicKeyBytes, err := base64.StdEncoding.DecodeString(publicKeyData)
	if err != nil {
		return nil, fmt.Errorf("failed to decode public key: %w", err)
	}

	// Try to parse as different key types
	// First try Ed25519
	if len(publicKeyBytes) == ed25519.PublicKeySize {
		return &AdvancedSignatureVerifier{
			Algorithm: Ed25519Algorithm,
			PublicKey: ed25519.PublicKey(publicKeyBytes),
		}, nil
	}

	// Try X.509 encoded public key
	pubKey, err := x509.ParsePKIXPublicKey(publicKeyBytes)
	if err == nil {
		return createVerifierFromParsedKey(pubKey)
	}

	return nil, fmt.Errorf("unsupported public key format")
}

// parsePublicKeyFromPEM parses a public key from a PEM block
func parsePublicKeyFromPEM(block *pem.Block) (*AdvancedSignatureVerifier, error) {
	switch block.Type {
	case "PUBLIC KEY":
		// PKIX, ASN.1 DER form
		pubKey, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("failed to parse PKIX public key: %w", err)
		}
		return createVerifierFromParsedKey(pubKey)

	case "RSA PUBLIC KEY":
		// PKCS#1, RSA public key
		pubKey, err := x509.ParsePKCS1PublicKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("failed to parse PKCS#1 public key: %w", err)
		}
		return &AdvancedSignatureVerifier{
			Algorithm: RSAAlgorithm,
			PublicKey: pubKey,
		}, nil

	default:
		return nil, fmt.Errorf("unsupported PEM block type: %s", block.Type)
	}
}

// createVerifierFromParsedKey creates a SignatureVerifier from a parsed public key
func createVerifierFromParsedKey(pubKey interface{}) (*AdvancedSignatureVerifier, error) {
	switch key := pubKey.(type) {
	case *rsa.PublicKey:
		return &AdvancedSignatureVerifier{
			Algorithm: RSAAlgorithm,
			PublicKey: key,
		}, nil
	case *ecdsa.PublicKey:
		return &AdvancedSignatureVerifier{
			Algorithm: ECDSAAlgorithm,
			PublicKey: key,
		}, nil
	case ed25519.PublicKey:
		return &AdvancedSignatureVerifier{
			Algorithm: Ed25519Algorithm,
			PublicKey: key,
		}, nil
	default:
		return nil, fmt.Errorf("unsupported public key type: %T", pubKey)
	}
}

// VerifySignature verifies the signature of a file
func (v *AdvancedSignatureVerifier) VerifySignature(filePath, signatureBase64 string) error {
	// Read the file
	fileContent, err := os.ReadFile(filepath.Clean(filePath))
	if err != nil {
		return fmt.Errorf("failed to read file: %w", err)
	}

	// Decode the signature
	signature, err := base64.StdEncoding.DecodeString(signatureBase64)
	if err != nil {
		return fmt.Errorf("failed to decode signature: %w", err)
	}

	// Calculate the SHA-256 hash of the file content
	hash := sha256.Sum256(fileContent)

	// Verify the signature based on the algorithm
	switch v.Algorithm {
	case Ed25519Algorithm:
		pubKey, ok := v.PublicKey.(ed25519.PublicKey)
		if !ok {
			return fmt.Errorf("invalid public key type for Ed25519")
		}
		if !ed25519.Verify(pubKey, fileContent, signature) {
			return fmt.Errorf("Ed25519 signature verification failed")
		}

	case RSAAlgorithm:
		pubKey, ok := v.PublicKey.(*rsa.PublicKey)
		if !ok {
			return fmt.Errorf("invalid public key type for RSA")
		}
		if err := rsa.VerifyPKCS1v15(pubKey, crypto.SHA256, hash[:], signature); err != nil {
			return fmt.Errorf("RSA signature verification failed: %w", err)
		}

	case ECDSAAlgorithm:
		pubKey, ok := v.PublicKey.(*ecdsa.PublicKey)
		if !ok {
			return fmt.Errorf("invalid public key type for ECDSA")
		}
		if !ecdsa.VerifyASN1(pubKey, hash[:], signature) {
			return fmt.Errorf("ECDSA signature verification failed")
		}

	default:
		return fmt.Errorf("unsupported signature algorithm: %s", v.Algorithm)
	}

	return nil
}

// VerifyChecksum verifies the SHA-256 checksum of a file
func VerifyChecksum(filePath, expectedChecksumHex string) error {
	// Open the file
	file, err := os.Open(filepath.Clean(filePath))
	if err != nil {
		return fmt.Errorf("failed to open file: %w", err)
	}
	defer func() {
		if err := file.Close(); err != nil {
			fmt.Printf("Failed to close: %v\n", err)
		}
	}()
	// Calculate the SHA-256 hash
	hasher := sha256.New()
	if _, err := io.Copy(hasher, file); err != nil {
		return fmt.Errorf("failed to calculate checksum: %w", err)
	}

	// Get the calculated checksum
	calculatedChecksum := hex.EncodeToString(hasher.Sum(nil))

	// Compare with the expected checksum
	if calculatedChecksum != expectedChecksumHex {
		return fmt.Errorf("checksum verification failed: expected %s, got %s", expectedChecksumHex, calculatedChecksum)
	}

	return nil
}

// VerifyUpdate performs both signature and checksum verification on an update file
func VerifyUpdate(filePath, checksumHex, signatureBase64, publicKeyBase64 string) error {
	// First verify the checksum
	if err := VerifyChecksum(filePath, checksumHex); err != nil {
		return err
	}

	// With a public key configured, the update must carry a valid signature.
	// (Up to 0.15 this called a placeholder verifier that accepted anything,
	// and an unsigned update skipped the check.)
	if publicKeyBase64 != "" {
		if signatureBase64 == "" {
			return fmt.Errorf("update is not signed, but a public key is configured")
		}
		verifier, err := NewAdvancedSignatureVerifier(publicKeyBase64)
		if err != nil {
			return err
		}
		if err := verifier.VerifySignature(filePath, signatureBase64); err != nil {
			return err
		}
	}

	return nil
}

// CalculateChecksum calculates the SHA256 checksum of a file
func CalculateFileChecksum(filePath string) (string, error) {
	file, err := os.Open(filepath.Clean(filePath))
	if err != nil {
		return "", fmt.Errorf("opening file: %w", err)
	}
	defer func() {
		if err := file.Close(); err != nil {
			fmt.Printf("Failed to close: %v\n", err)
		}
	}()

	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return "", fmt.Errorf("calculating checksum: %w", err)
	}

	return hex.EncodeToString(hash.Sum(nil)), nil
}

// IntegrityReport represents the result of integrity verification
type IntegrityReport struct {
	FilePath         string
	ChecksumValid    bool
	ExpectedChecksum string
	ActualChecksum   string
	SignatureValid   bool
	SignatureError   error
	FileSize         int64
	VerifiedAt       string
}

// VerifyIntegrity performs comprehensive integrity verification
func VerifyIntegrity(filePath, expectedChecksum, signature, publicKey string) (*IntegrityReport, error) {
	report := &IntegrityReport{
		FilePath:         filePath,
		ExpectedChecksum: expectedChecksum,
		VerifiedAt:       time.Now().Format(time.RFC3339),
	}

	// Get file info
	info, err := os.Stat(filePath)
	if err != nil {
		return report, fmt.Errorf("getting file info: %w", err)
	}
	report.FileSize = info.Size()

	// Calculate actual checksum
	actualChecksum, err := CalculateFileChecksum(filePath)
	if err != nil {
		return report, fmt.Errorf("calculating checksum: %w", err)
	}
	report.ActualChecksum = actualChecksum

	// Verify checksum
	report.ChecksumValid = actualChecksum == expectedChecksum

	// Verify signature if provided
	if signature != "" && publicKey != "" {
		verifier, err := NewAdvancedSignatureVerifier(publicKey)
		if err != nil {
			report.SignatureError = err
		} else {
			err = verifier.VerifySignature(filePath, signature)
			report.SignatureValid = err == nil
			report.SignatureError = err
		}
	}

	return report, nil
}
