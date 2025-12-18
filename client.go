package main

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"encoding/binary"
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

var serverName = "jch.irif.fr"

func getRequest(url string) []byte {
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
	fmt.Println(resp.StatusCode)

	fmt.Println("GetRequestFini")

	return body
}

func GetPeersList() []string {
	body := getRequest(serveurAddress + "/peers/")
	if body == nil {
		return nil
	}
	return strings.Split(string(body), "\n")

}

func GetPeerAdresses(peername string) []string {
	body := getRequest(serveurAddress + "/peers/" + peername + "/addresses")
	if body == nil {
		return nil
	}
	return strings.Split(
		string(body), "\n")

}

func GetCryptographickeys(peername string) []byte {
	return getRequest(serveurAddress + "/peers/" + peername + "/key")
}

func subscribe(name string) bool {
	client := &http.Client{}
	request, err := http.NewRequest("PUT", serveurAddress+"/peers/"+name+"/key", bytes.NewReader(utils.FormatPublicKey(publicKey)))
	if err != nil {
		fmt.Println("Error while subscribing to the server : ", err)
		return false
	}

	resp, err := client.Do(request)
	fmt.Println("code de reponse", resp.StatusCode)
	if err != nil {
		fmt.Println("Error while trying to subscribe : ", err)
		return false
	}
	defer resp.Body.Close()
	expirationtimeRegisterS = time.Now().Add(30 * time.Minute)

	return true
}

// Voir
func HandShake(con net.Conn, peername string) {

}

func main() {

	serveurAddress := GetPeerAdresses(serverName)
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
	fmt.Println("HTTP POST finish")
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
	fmt.Println(RTT)

	fmt.Println("Avnt key")
	key := GetCryptographickeys(serverName)
	if key == nil {
		fmt.Println("key nil", key)
	} else {
		fmt.Println(key)
		serveurKeyP := utils.ParsePublicKey(key)
		fmt.Println("afetr ParsePublicKey ")
		fmt.Println(serveurKeyP)
		for {
			helloRq := utils.GetHello(cpt, false, username)
			n, err := con.Write(helloRq)
			if err != nil {
				log.Fatal("connexion ", err)
			}
			log.Println("n envoyé :", n, "& n to send :", len(helloRq))

			con.SetReadDeadline(time.Now().Add(time.Duration(RTT) * time.Second))
			HelloRequestS := make([]byte, 1024)
			n, err = con.Read(HelloRequestS)
			log.Println(" length read :", n)

			if err != nil && RTT == RTTseuil {
				fmt.Println("Reach to max waiting time of Reply")
				log.Fatal("Hanshake failed")
			} else if err != nil {
				RTT = RTT * 2
				continue
			}

			okSign := utils.VerifySignature(HelloRequestS[7+4+len(serverName):], serveurKeyP, HelloRequestS[:7+4+len(serverName)])
			if !okSign {
				log.Println("Signature Not Match ")
				log.Fatal()
			}

			// On envoie une HelloReply
			HelloReply := utils.GetHello(binary.BigEndian.Uint32(HelloRequestS[0:4]), true, username)
			n, err = con.Write(HelloReply)
			log.Println("len(msgsend)", n)
			if err != nil {
				log.Fatal("Write udp HelloReply", err)
			}

			// to verify if the key has published

			addresses := GetPeerAdresses(username)
			if addresses != nil {
				fmt.Println(addresses[0])
				break

			}
			fmt.Println("adresses no enregistrer")

		}
	}

	cpt += 1

}
