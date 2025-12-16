package protocolesinternet

import (
	"crypto/ecdsa"
	"fmt"
	"io"
	"net/http"
	"strings"
)

const serveurAddress = "https://jch.irif.fr:8443/"

var privateKey *ecdsa.PrivateKey = GeneratePrivateKey()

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
	// request, err := http.NewRequest("PUT", serveurAddress+"/peers/"+name+"key" /* cle public */)
	/*if err != nil {
		fmt.Println("Error while subscribing to the server : ", err)
		return false
	}

	resp, err := client.Do(request)
	if err != nil || resp.StatusCode != 200 {
		fmt.Println("Error while trying to subscribe : ", err)
		return false
	}
	*/
	return true
}

func main() {
	GetPeersList()
}
