package main

import (
	"bytes"
	"crypto/ecdsa"
	"fmt"
	"io"
	"net/http"
	"protocoles-internet/utils"
	"strings"
)

const serveurAddress = "https://jch.irif.fr:8443/"

var privateKey *ecdsa.PrivateKey = utils.GeneratePrivateKey()
var publicKey *ecdsa.PublicKey = utils.GetPublicKey(privateKey)

func GetPeersList() []string {
	resp, err := http.Get(serveurAddress + "peers")
	if err != nil {
		fmt.Println("Error while getting the peers list : ", err)
		return nil
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		fmt.Println("Error while reading the peers list : ", err)
		return nil
	}

	return strings.Split(string(body), "\n")
}

func subscribe(name string) bool {
	client := &http.Client{}
	request, err := http.NewRequest("PUT", serveurAddress+"peers/"+name+"/key", bytes.NewReader(utils.FormatPublicKey(publicKey)))
	if err != nil {
		fmt.Println("Error while subscribing to the server : ", err)
		return false
	}

	resp, err := client.Do(request)
	if err != nil {
		fmt.Println("Error while trying to subscribe : ", err)
		return false
	} else if resp.StatusCode != 200 {
		body, _ := io.ReadAll(resp.Body)
		fmt.Println("Server response :", string(body))
	}

	return true
}

func main() {
	GetPeersList()
	subscribe("FinnLHumain")
}
