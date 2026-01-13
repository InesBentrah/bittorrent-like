package test

import (
	"crypto/ecdh"
	"fmt"
	"protocoles-internet/utils"
	"testing"
)

func getSecretKey_test(privateKey *ecdh.PrivateKey, peerPublicKey *ecdh.PublicKey) []byte {
	secret, _ := privateKey.ECDH(peerPublicKey)
	return secret
}

func Test1SharedSecret(t *testing.T) {
	// Bob et Alice
	fmt.Println("Lancement du test 2")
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

func Test2EncryptionDecryption(t *testing.T) {
	// Génération d'un message
	message := []byte("Hello, World!")

	// Génération d'une clé secrète
	BobKeys := utils.SetUpCrypto()

	if utils.DebugGlobal {
		fmt.Println("Message avant chiffrement : ", message)
	}

	// Chiffrement du message
	encrypted := utils.Encryption(message, BobKeys.PublicKeyCrypto)

	if utils.DebugGlobal {
		fmt.Println("Message après chiffrement : ", encrypted)
	}

	// Déchiffrement du message
	decrypted := utils.Decryption(encrypted, BobKeys.PublicKeyCrypto)

	if utils.DebugGlobal {
		fmt.Println("Message après déchiffrement : ", decrypted)
	}

	// Vérification que le message déchiffré est égal au message original
	if string(decrypted) != string(message) {
		t.Errorf("Error while decrypting the message")
	}
}
