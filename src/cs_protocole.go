package src

import (
	"bytes"
	"crypto/ecdsa"
	"fmt"
	"io"
	"net/http"
	"protocoles-internet/utils"
	"strings"
)

func GetRequest(url string) []byte {
	resp, err := http.Get(url)
	if err != nil {
		fmt.Println("Error while getting the peers list : ", err)
		return nil
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode == http.StatusNotFound {
		fmt.Println("Error while reading the peers list : ", err)
		return nil
	}
	if utils.DebugAll {
		fmt.Println(resp.StatusCode)
		fmt.Println("GetRequestFini")
	}

	return body
}

func GetPeersList() []string {
	body := GetRequest(utils.ServeurAddress + "/peers/")
	if body == nil {
		return nil
	}
	return strings.Split(string(body), "\n")

}

func GetPeerAdresses(peername string) []string {
	body := GetRequest(utils.ServeurAddress + "/peers/" + peername + "/addresses")
	if body == nil {
		return nil
	}
	return strings.Split(
		string(body), "\n")

}

func GetCryptographickeys(peername string) []byte {
	return GetRequest(utils.ServeurAddress + "/peers/" + peername + "/key")
}

func Subscribe(name string, publicKey *ecdsa.PublicKey) bool {
	if utils.DebugAll {
		fmt.Println("*** Subscribe ***")
	}
	client := &http.Client{}

	request, err := http.NewRequest("PUT", utils.ServeurAddress+"/peers/"+name+"/key", bytes.NewReader(utils.FormatPublicKey(publicKey)))
	if err != nil {
		fmt.Println("Error while subscribing to the server : ", err)
		return false
	}

	resp, err := client.Do(request)
	if err != nil || (resp.StatusCode != 200 && resp.StatusCode != 204) {
		fmt.Println("code erreur reçu: ", resp.StatusCode)
		fmt.Println("Error while trying to subscribe : ", err)
		return false
	}
	if utils.DebugAll {
		fmt.Println("public key envoyé ", utils.FormatPublicKey(publicKey))
		fmt.Println("code de reponse", resp.StatusCode)
	}

	defer resp.Body.Close()

	return true
}
