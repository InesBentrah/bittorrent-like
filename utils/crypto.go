package utils

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"io"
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

/*
func GetSecretKeyDeprecated(publicKey *ecdsa.PublicKey, privateKey *ecdsa.PrivateKey, peerPublicKey *ecdsa.PublicKey) []byte{
	res, _ := privateKey.Curve.ScalarMult(peerPublicKey.X, peerPublicKey.Y, privateKey.D.Bytes())
	return res.Bytes()
}
*/

func SetUpCrypto() ConfidentialityKeys {
	privateKeyCrypto, _ := ecdh.P256().GenerateKey(rand.Reader)
	publicKeyCrypto := privateKeyCrypto.PublicKey()

	return ConfidentialityKeys{privateKeyCrypto, publicKeyCrypto}
}

func GetSecretKey(peerPublicKey *ecdh.PublicKey) []byte {
	if peerPublicKey == nil {
		fmt.Print("euhh... bah non en fait")
	}
	secret, _ := CryptoKeys.PrivateKeyCrypto.ECDH(peerPublicKey)
	return secret
}

func Encryption(data []byte, key *ecdh.PublicKey) []byte {
	block, err := aes.NewCipher(GetSecretKey(key))
	if err != nil {
		fmt.Println("Error while creating the cipher block : ", err)
		return nil
	}

	aescgm, err := cipher.NewGCM(block)
	if err != nil {
		fmt.Println("Error while creating the cipher : ", err)
		return nil
	}

	nonce := make([]byte, aescgm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		fmt.Println("Error while generating the nonce : ", err)
		return nil
	}

	return append(nonce, aescgm.Seal(nil, nonce, data, nil)...)
}

func Decryption(encrypted []byte, key *ecdh.PublicKey) []byte {
	block, err := aes.NewCipher(GetSecretKey(key))
	if err != nil {
		fmt.Println("Error while creating the cipher block : ", err)
		return nil
	}

	aescgm, err := cipher.NewGCM(block)
	if err != nil {
		fmt.Println("Error while creating the cipher : ", err)
		return nil
	}

	lenNonce := aescgm.NonceSize()
	if len(encrypted) < lenNonce {
		fmt.Println("Error while decrypting the message : the message is too short")
		return nil
	}

	nonce := encrypted[:lenNonce]
	data := encrypted[lenNonce:]

	dataDecrypted, err := aescgm.Open(nil, nonce, data, nil)
	if err != nil {
		fmt.Println("Error while decrypting the message : the message is too short")
		return nil
	}

	return dataDecrypted
}
