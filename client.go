package main

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"protocoles-internet/utils"
	"strings"
	"time"
)

const serveurAddress = "https://jch.irif.fr:8443"

var privateKey *ecdsa.PrivateKey = utils.GeneratePrivateKey()
var publicKey *ecdsa.PublicKey = utils.GetPublicKey(privateKey)
var expirationtimeRegisterS time.Time
var RTTi int = 2
var RTTseuil int = 30
var cpt uint32 = 0

func getRequest(url string) []string {
	resp, err := http.Get(url)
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

func GetPeersList() []string {
	return getRequest(serveurAddress + "/peers/")

}

func GetPeerAdresses(peername string) []string {
	return getRequest(serveurAddress + "/peers/" + "/" + peername + "/" + "addresses")

}

func subscribe(name string) bool {
	client := &http.Client{}
	request, err := http.NewRequest("PUT", serveurAddress+"peers/"+name+"/key", bytes.NewReader(utils.FormatPublicKey(publicKey)))
	if err != nil {
		fmt.Println("Error while subscribing to the server : ", err)
		return false
	}

	resp, err := client.Do(request)
	fmt.Println("code de reponse", resp.StatusCode)
	if err != nil {
		fmt.Println("Error while trying to subscribe : ", err)
		return false
	} else if resp.StatusCode != 200 {
		body, _ := io.ReadAll(resp.Body)
		fmt.Println("Server response :", string(body))
	}
	defer resp.Body.Close()
	expirationtimeRegisterS = time.Now().Add(30 * time.Minute)

	return true
}

// Voir
func HandShake(con net.Conn, peername string) {

}

func main() {
	peerNames := GetPeersList()
	serveurName := peerNames[0]
	serveurAddress := GetPeerAdresses(serveurName)
	for i, item := range serveurAddress {
		fmt.Println(i, ":", item)
	}
	// boucle for register
	scan := bufio.NewScanner(os.Stdin)
	var username string
	for {
		fmt.Print("Enter a peername to subscribe please :")
		scan.Scan()
		username = scan.Text()
		fmt.Println("You enter name \"" + username + "\"")
		if subscribe(username) {
			break
		} else {
			fmt.Println("The name has already used , try an another")
		}

	}
	// HelloRequest and HelloReply for register
	// C -> HelloRequest -> S
	// S -> HelloRequest -> C
	// C -> HelloReply ->S
	ipv4ServeurAdress := serveurAddress[0]
	con, err := net.Dial("udp", ipv4ServeurAdress)
	if err != nil {
		log.Fatal("con to server", err)
	}
	RTT := RTTi
	for {
		helloRq := utils.SendHello(cpt, false, 0, username)
		cpt += 1
		n, err := con.Write(helloRq)
		if err != nil {
			log.Fatal("connexion ", err)
		}
		log.Println("n envoyé :", n, "& n to send :", len(helloRq))
		con.SetReadDeadline(time.Now().Add(time.Duration(RTT) * time.Second))
		if RTT == RTTseuil {
			fmt.Println("Reach to max waiting time of Reply")
			log.Fatal("Hanshake failed")
		} else {
			RTT = RTT * 2
			continue
		}
		HelloRequestS := make([]byte, 1024)
		n, err = con.Read(buffer)
		if err != nil {
			log.Fatal("read HelloRequest Serveur :", err)
		}
		log.Println(" length read :", n)

		HelloReply = make([]byte, 7+len(username)+64)
		HelloReply = utils.SendHello(HelloRequestS[0:4], true, nil, username)

	}

}
