package test

import (
	"bytes"
	"crypto/ecdh"
	"encoding/binary"
	"fmt"
	"protocoles-internet/utils"
	"testing"
)

func getSecretKey_test(privateKey *ecdh.PrivateKey, peerPublicKey *ecdh.PublicKey) []byte {
	secret, _ := privateKey.ECDH(peerPublicKey)
	return secret
}

/*
func Test1PublicKey(t *testing.T) {

	fmt.Println("--- Test 1 --- Clé publique")
	// Génération de la clé privée
	privateKey := utils.GeneratePrivateKey()
	// Extraction de la clé publique
	publicKey := utils.GetPublicKey(privateKey)

	// Formatage de la clé publique
	formattedPublicKey := utils.FormatPublicKey(publicKey)
	// Parsing de la clé publique
	parsedPublicKey := utils.ParsePublicKey(formattedPublicKey)
	// Vérification de la clé publique
	if parsedPublicKey.X.Cmp(publicKey.X) != 0 || parsedPublicKey.Y.Cmp(publicKey.Y) != 0 {
		t.Errorf("Error while parsing the public key")
	}
}

func Test2SharedSecret(t *testing.T) {
	// Bob et Alice
	fmt.Println("Lancement du test 2")
	// privateKeyAlice := utils.GeneratePrivateKey()
	// publicKeyAlice := utils.GetPublicKey(privateKeyAlice)

	// privateKeyBob := utils.GeneratePrivateKey()
	// publicKeyBob := utils.GetPublicKey(privateKeyBob)

	// Calcul du secret partagé
	// sharedSecretAlice := utils.GetSecretKeyDeprecated(publicKeyAlice, privateKeyAlice, publicKeyBob)
	// sharedSecretBob := utils.GetSecretKeyDeprecated(publicKeyBob, privateKeyBob, publicKeyAlice)

	AliceKeys := utils.SetUpCrypto()
	BobKeys := utils.SetUpCrypto()

	sharedSecretAlice := getSecretKey_test(AliceKeys.PrivateKeyCrypto, BobKeys.PublicKeyCrypto)
	sharedSecretBob := getSecretKey_test(BobKeys.PrivateKeyCrypto, AliceKeys.PublicKeyCrypto)

	if sharedSecretAlice == nil || sharedSecretBob == nil {
		t.Errorf("Error while creating the shared secret : value nil returned")
	}
	// Vérification que les secrets partagés sont égaux
	if len(sharedSecretAlice) != len(sharedSecretBob) {
		t.Errorf("Error while computing the shared secret : different length")
	}
	for i := 0; i < len(sharedSecretAlice); i++ {
		if sharedSecretAlice[i] != sharedSecretBob[i] {
			t.Errorf("i : %v -> Error while computing the shared secret : different value", i)
		}
	}
}

func Test3EncryptionDecryption(t *testing.T) {
	// Génération d'un message
	message := []byte("Hello, World!")

	// Génération d'une clé secrète
	AliceKeys := utils.SetUpCrypto()
	BobKeys := utils.SetUpCrypto()

	sharedSecretBob := getSecretKey_test(BobKeys.PrivateKeyCrypto, AliceKeys.PublicKeyCrypto)

	if utils.DebugGlobal {
		fmt.Println("Message avant chiffrement : ", message)
	}

	// Chiffrement du message
	encrypted := utils.Encryption(message, sharedSecretBob)

	if utils.DebugGlobal {
		fmt.Println("Message après chiffrement : ", encrypted)
	}

	// Déchiffrement du message
	decrypted := utils.Decryption(encrypted, sharedSecretBob)

	if utils.DebugGlobal {
		fmt.Println("Message après déchiffrement : ", decrypted)
	}

	// Vérification que le message déchiffré est égal au message original
	if string(decrypted) != string(message) {
		t.Errorf("Error while decrypting the message")
	}
}
*/

func Test1(t *testing.T) {
	// Génération d'une clé secrète
	AliceKeys := utils.SetUpCrypto()
	privateKey := utils.GeneratePrivateKey()

	id := utils.GenereNewID()
	data := utils.GetSecret(binary.BigEndian.Uint32(id), true, AliceKeys.PublicKeyCrypto, privateKey)

	lenKey := binary.BigEndian.Uint16(data[5:7])
	keyBytes := data[7 : 7+lenKey]
	fmt.Println("keyBytes : ", keyBytes)
	keyReconstructed, err := ecdh.P256().NewPublicKey(keyBytes)
	if err != nil {
		fmt.Println("erreur lors de la recuperation de la cle dans le request !!!")
		return
	}

	if !bytes.Equal(keyReconstructed.Bytes(), AliceKeys.PublicKeyCrypto.Bytes()) {
		t.Errorf("Error while decrypting the message")
	}
}
