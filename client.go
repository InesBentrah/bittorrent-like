package main

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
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
	fmt.Println("public key envoyé ", utils.FormatPublicKey(publicKey))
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

func sendPing(con net.Conn, id []byte) {
	rand.Read(id)
	pingRq := utils.GetPing(binary.BigEndian.Uint32(id), false)
	n, err := con.Write(pingRq)
	log.Println("len(msg) send ", n)
	if err != nil {
		log.Fatal("Write udp HelloReply", err)
	}
}

func ReplyThread(con net.Conn) {
	buffer := make([]byte, 1024)
	for {
		n, err := con.Read(buffer)
		log.Println("READThread : read size :", n)
		if err != nil {
			log.Fatal("READ Thread", err)
		}

		Type := uint8(buffer[4])
		//Ping Request
		if Type == 0 {
			pingreply := utils.GetPing(
				binary.BigEndian.Uint32(buffer[0:4]), true)
			n, err = con.Write(pingreply)
			log.Println(" Read send len ", n)
			if err != nil {
				log.Fatal("Probleme de connexion")
			}

		}
	}

}

func WriteThread(con net.Conn) {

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

	// HelloRequest and HelloReply for register
	// C -> HelloRequest -> S
	// S -> HelloReply -> C

	ipv4ServeurAdress := serveurAddress[0]
	con, err := net.Dial("udp", ipv4ServeurAdress)
	if err != nil {
		log.Fatal("con to server", err)
	}
	RTT := RTTi
	id := make([]byte, 4)
	rand.Read(id)

	key := GetCryptographickeys(serverName)
	if key == nil {
		fmt.Println("key nil", key)
		log.Fatal("Can't have key of Server")
	}
	fmt.Println("Sereveur Key recu", key)
	serveurKeyP := utils.ParsePublicKey(key)
	fmt.Println("afetr ParsePublicKey ")
	fmt.Println(serveurKeyP)
	for {
		helloRq := utils.GetHello(binary.BigEndian.Uint32(id), false, username, privateKey)
		n, err := con.Write(helloRq)
		if err != nil {
			log.Fatal("connexion ", err)
		}
		log.Println("n envoyé :", n, "& n to send :", len(helloRq))

		con.SetReadDeadline(time.Now().Add(time.Duration(RTT) * time.Second))
		buffer := make([]byte, 1024)
		n, err = con.Read(buffer)
		log.Println("length read :", n)

		if err != nil && RTT == RTTseuil {
			fmt.Println("Reach to max waiting time of Reply")
			log.Fatal("Hanshake failed")
		} else if err != nil {
			RTT = RTT * 2
			continue
		}

		log.Println(" first Receive MSGType ", buffer[4])

		// Il se peut que je recoit des pings des reply
		Type := uint8(buffer[4])
		log.Println("Type ", Type)
		if Type == 129 {
			log.Fatal("Error Reply ", string(buffer[7:]))
		} else {
			// Si c'est ping alors pingReply

			if Type == 0 {
				pingreply := utils.GetPing(
					binary.BigEndian.Uint32(buffer[0:4]), true)
				n, err = con.Write(pingreply)
				log.Println(" Read send len ", n)
				if err != nil {
					log.Fatal("Probleme de connexion")
				}
				continue
			} else if Type == 130 { //HelloReply
				fmt.Println("id recu", binary.BigEndian.Uint32(buffer[0:4]))
				fmt.Println("id envoyé", binary.BigEndian.Uint32(id[0:4]))
				same := true
				for i, item := range buffer[0:4] {
					if id[i] != item {
						log.Println("NOT THE SAME ID REQUEST IGNORE ")
						same = false
						break
					}
				}
				if same {
					log.Printf("SAME IDRequest")
				}

			}

		}
		fmt.Println("BUffer HELLO REPLY")
		utils.PrintHelloMsg(buffer, n)

		length := binary.BigEndian.Uint16(buffer[5:7])
		signature := buffer[7+length : n]
		fmt.Println("same signature ok ?", utils.VerifySignature(signature, serveurKeyP, buffer[:7+length]))

		// HelloReply
		buffer = make([]byte, 1024)
		for {
			con.SetReadDeadline(time.Now().Add(time.Duration(RTT) * time.Second))
			n, err = con.Read(buffer)
			log.Println("length read :", n)
			if err != nil && RTT == RTTseuil {
				fmt.Println("Reach to max waiting time of Reply")
				log.Fatal("Hanshake failed")
				break
			} else if err != nil {
				RTT = RTT * 2
				continue
			}
			if err == nil {
				break
			}

		}

		// HelloRequest de Serveur
		Type = uint8(buffer[4])
		fmt.Println("type ", Type)
		signature = buffer[7+length : n]
		fmt.Println("same signature ok ?", utils.VerifySignature(signature, serveurKeyP, buffer[:7+length]))
		HelloReply := utils.GetHello(binary.BigEndian.Uint32(buffer[0:4]), true, username, privateKey)
		n, err = con.Write(HelloReply)
		log.Println("n send ", n)
		if err != nil {
			log.Fatal(err)
		}

		RTT = RTTi

		for {
			con.SetReadDeadline(time.Now().Add(time.Duration(RTT) * time.Second))
			n, err = con.Read(buffer)
			log.Println("length read :", n)
			if err != nil && RTT >= RTTseuil {
				fmt.Println("Reach to max waiting time of Reply")
				break
			} else if err != nil {
				RTT = RTT * 2
				continue
			}
			if err == nil {
				break
			}

		}

		addresses := GetPeerAdresses(username)
		if addresses != nil {
			fmt.Println(len(addresses), addresses[0])
			break

		}
		fmt.Println("adresses no enregistrer")

	}

}
