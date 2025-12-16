package protocolesinternet

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"math/big"
)

/* *** *** *** *** *** *** *** *** Cryptographie *** *** *** *** *** *** *** *** */

func GeneratePrivateKey() *ecdsa.PrivateKey {
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		fmt.Println("Error while generating the private key : ", err)
		return nil
	}

	return privateKey
}

func GetPublicKey(privateKey *ecdsa.PrivateKey) *ecdsa.PublicKey {
	publicKey, ok := privateKey.Public().(*ecdsa.PublicKey)
	if !ok {
		fmt.Println("Error while extracting the public key : ", ok)
		return nil
	}

	return publicKey
}

func FormatPublicKey(publicKey *ecdsa.PublicKey) []byte {
	formatted := make([]byte, 64)
	publicKey.X.FillBytes(formatted[:32])
	publicKey.Y.FillBytes(formatted[32:])

	return formatted
}

func ParsePublicKey(data []byte) *ecdsa.PublicKey {
	var x, y big.Int
	x.SetBytes(data[:32])
	y.SetBytes(data[32:])
	publicKey := ecdsa.PublicKey{
		Curve: elliptic.P256(),
		X:     &x,
		Y:     &y,
	}

	return &publicKey
}

func MessageSignature(privateKey *ecdsa.PrivateKey, data []byte) []byte {
	hashed := sha256.Sum256(data)
	r, s, err := ecdsa.Sign(rand.Reader, privateKey, hashed[:])
	if err != nil {
		fmt.Println("Error while signing the message : ", err)
		return nil
	}

	signature := make([]byte, 64)
	r.FillBytes(signature[:32])
	s.FillBytes(signature[32:])

	return signature
}

func VerifySignature(signature []byte, publicKey *ecdsa.PublicKey, data []byte) (ok bool) {
	var r, s big.Int
	r.SetBytes(signature[:32])
	s.SetBytes(signature[32:])
	hashed := sha256.Sum256(data)
	ok = ecdsa.Verify(publicKey, hashed[:], &r, &s)

	return ok
}
