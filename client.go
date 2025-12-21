package main

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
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

var privateKey *ecdsa.PrivateKey = utils.GeneratePrivateKey()
var publicKey *ecdsa.PublicKey = utils.GetPublicKey(privateKey)
var expirationtimeRegisterS time.Time
var RTTi int = 2
var RTTseuil int = 30
var username string

var serverName = "jch.irif.fr"
var addrLocal *net.Addr = nil
var addrRemote *net.Addr = nil
var addrServeur *net.Addr = nil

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
	body := getRequest(utils.ServeurAddress + "/peers/")
	if body == nil {
		return nil
	}
	return strings.Split(string(body), "\n")

}

func GetPeerAdresses(peername string) []string {
	body := getRequest(utils.ServeurAddress + "/peers/" + peername + "/addresses")
	if body == nil {
		return nil
	}
	return strings.Split(
		string(body), "\n")

}

func GetCryptographickeys(peername string) []byte {
	return getRequest(utils.ServeurAddress + "/peers/" + peername + "/key")
}

func subscribe(name string) bool {
	client := &http.Client{}
	fmt.Println("public key envoyé ", utils.FormatPublicKey(publicKey))
	request, err := http.NewRequest("PUT", utils.ServeurAddress+"/peers/"+name+"/key", bytes.NewReader(utils.FormatPublicKey(publicKey)))
	if err != nil {
		fmt.Println("Error while subscribing to the server : ", err)
		return false
	}

	resp, err := client.Do(request)
	fmt.Println("code de reponse", resp.StatusCode)
	if err != nil || (resp.StatusCode != 200 && resp.StatusCode != 204) {
		fmt.Println("Error while trying to subscribe : ", err)
		return false
	}

	defer resp.Body.Close()
	expirationtimeRegisterS = time.Now().Add(30 * time.Minute)

	return true
}

func generenewID() []byte {
	id := make([]byte, 4)
	rand.Read(id)
	return id
}
func readAMsg(con net.Conn) []byte {
	RTT := RTTi
	buffer := make([]byte, 1024)
	for {
		n, err := con.Read(buffer)
		log.Println("length read :", n)
		if err != nil && RTT == RTTseuil {
			fmt.Println("Reach to max waiting time of Reply")
			log.Fatal("Hanshake failed")
			return nil
		} else if err != nil {
			RTT = RTT * 2
			continue
		}
		if err == nil {
			break
		}

	}
	return buffer

}

func SendHelloRequest(con net.Conn, destPublicKey *ecdsa.PublicKey) bool {
	var buffer []byte
	RTT := RTTi
	id := generenewID()
	for {
		helloRq := utils.GetHello(binary.BigEndian.Uint32(id), false, username, privateKey)
		n, err := con.Write(helloRq)
		if err != nil {
			log.Println("connexion ", err)
			return false
		}
		log.Println("SendHelloRequest : n envoyé :", n, "& n to send :", len(helloRq))

		// Wait for HelloReply
		for {
			con.SetReadDeadline(time.Now().Add(time.Duration(RTT) * time.Second))
			buffer = make([]byte, 1024)
			n, err = con.Read(buffer)
			log.Println("SendHelloRequest : length read :", n)
			if err != nil {
				if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
					if RTT == RTTseuil {
						fmt.Println(" SendHelloRequest : Reach to max waiting time of Reply")
						return false
					} else {
						RTT = RTT * 2
						break
					}
				}

			}

			typemsg := uint8(buffer[4])
			if typemsg < 128 {

				if HandleRequest(typemsg, con, buffer) == -1 {
					log.Println("SendHelloRequest HandleRequest ")
					return false
				}

			} else if typemsg == 130 { //HelloReply
				fmt.Println(" SendHelloRequest : id recu", binary.BigEndian.Uint32(buffer[0:4]))
				fmt.Println(" SendHelloRequest : id envoyé", binary.BigEndian.Uint32(id[0:4]))

				if SameID(buffer[0:4], id) {
					log.Printf("SendHelloRequest : SAME IDRequest")
					length := binary.BigEndian.Uint16(buffer[5:7])
					signature := buffer[7+length : n]
					// Si la signature différent ignorée le message
					if !(utils.VerifySignature(signature, destPublicKey, buffer[:7+length])) {
						continue
					}
					return true
					// si ce n'est pas le meme id
				} else {
					continue
				}
			}

		}

	}

}

func SendPingRequest(con net.Conn) bool {

	var buffer []byte
	RTT := RTTi
	id := generenewID()
	for {
		pingRq := utils.GetPing(binary.BigEndian.Uint32(id), false)
		n, err := con.Write(pingRq)
		if err != nil {
			log.Fatal("connexion ", err)
			return false
		}
		log.Println("SendPingRequest : n envoyé :", n, "& n to send :", len(pingRq))

		// Wait for Reply
		for {
			con.SetReadDeadline(time.Now().Add(time.Duration(RTT) * time.Second))
			buffer = make([]byte, 1024)
			n, err = con.Read(buffer)
			if err != nil {
				if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
					if RTT == RTTseuil {
						fmt.Println(" SendHelloRequest : Reach to max waiting time of Reply")
						return false
					} else {
						RTT = RTT * 2
						break
					}
				}

			}

			typemsg := uint8(buffer[4])
			if typemsg < 128 {

				if HandleRequest(typemsg, con, buffer) == -1 {
					log.Fatal("SendHelloRequest HandleRequest ")
				}

			}

			if typemsg == 128 && SameID(buffer[0:4], id) {
				log.Printf("SendHelloRequest : SAME IDRequest")
				return true
				// si ce n'est pas le meme id
			}

		}

	}

}

// Function returns -1 if error else the code of typeRequest
func HandleRequest(typemsg uint8, con net.Conn, data []byte) int {

	if typemsg == 0 {
		log.Println("HANDLE PING REQUEST")
		pingreply := utils.GetPing(
			binary.BigEndian.Uint32(data[0:4]), true)
		n, err := con.Write(pingreply)
		log.Println(" Read send len ", n)
		if err != nil {
			return -1
		}

		//HelloRquest
	} else if typemsg == 1 {

		// faut enregistrer le client dans une map
		log.Println("HANDLE HELLO REQUEST")

		HelloReply := utils.GetHello(binary.BigEndian.Uint32(data[0:4]), true, username, privateKey)
		n, err := con.Write(HelloReply)
		log.Println("HandleRequest HELLOREPLY len(msg) send", n)
		if err != nil {
			log.Println(err)
			return -1
		}
		return n

		//RootRequest
	} else if typemsg == 2 {

		//DatumRequest
	} else if typemsg == 3 {

		// Unknow Request
	} else {

		ErrorReply := utils.GetErrorReply(binary.BigEndian.Uint32(data[0:4]), "Message type unknown")
		n, err := con.Write(ErrorReply)
		log.Println("HandleRequest :ErrorReply n send ", n)
		if err != nil {
			log.Println(err)
			return -1
		}

	}
	return int(typemsg)

}

func SameID(id1 []byte, id2 []byte) bool {
	for i, item := range id1 {
		if id2[i] != item {
			return false
		}
	}
	return true
}

// Every 4 minute we send a pingRequest
func KeepAlive(con net.Conn) {
	if !SendPingRequest(con) {
		log.Fatal("err SendPing")

	}
	time.Sleep(4 * time.Minute)
}

func HandShake(peerName string) (bool, net.Conn, *ecdsa.PublicKey) {

	//GET Server adresses
	peerAddress := GetPeerAdresses(peerName)
	for i, item := range peerAddress {
		fmt.Println(i, ":", item)
	}
	if len(peerAddress) <= 1 {
		log.Println(peerName + ": " + "hasn't register adresses")
		return false, &net.UDPConn{}, nil
	}

	// TO CREATE A CONNECTED SOCKET
	var con net.Conn
	var err error

	// TO GET PUBLIC KEY
	key := GetCryptographickeys(peerName)
	if key == nil {
		fmt.Println("key nil", key)
		log.Fatal("Can't have key of Server")
	}
	peerPublicKey := utils.ParsePublicKey(key)

	// Envoi HelloRequest. Comme on est en UDP ,
	// une mécanisme de retransmission  est implémenté en backoff exponentielle
	// Mais qu'il faut aussi mettre des mecanisme si on recoit d'autre requete lorsqu'on attends de recevoir le reply

	for _, item := range peerAddress {
		if item == "" {
			log.Println(peerName + " adresses : NO ONE IS reacheable ")
			return false, &net.UDPConn{}, peerPublicKey
		}
		con, err = net.Dial("udp", item)
		if err != nil {
			log.Fatal("Dial ")
		} else {
			if SendHelloRequest(con, peerPublicKey) {
				break
			}
		}

	}

	// HelloRequest de Serveur
	//si buffer est ->
	//  on recommence le helloRequest
	// ( au bout de 3 fois si on n'a tjours pas recu HelloRequest
	// alors on arrete le programme)

	for {
		cpt := 3
		var buffer []byte
		for {

			buffer = readAMsg(con)
			if buffer == nil && cpt >= 0 {
				if !(SendHelloRequest(con, peerPublicKey)) {
					log.Println("failed SendHelloRequest serv")
				}
				cpt = cpt - 1
			} else if buffer == nil {
				return false, &net.UDPConn{}, peerPublicKey
			} else {
				break
			}

		}

		typemsg := uint8(buffer[4])

		HandleRequest(typemsg, con, buffer)
		if typemsg == 1 {
			log.Println("HelloRquest handled")
		} else {
			continue
		}
		time.Sleep(1 * time.Second)
		addresses := GetPeerAdresses(username)
		if addresses != nil {
			if len(addresses) > 1 {
				fmt.Println(len(addresses), addresses[0])
				if err != nil {
					return false, &net.UDPConn{}, peerPublicKey
				}
				return true, con, peerPublicKey
			} else {
				continue
			}

		}

	}
}

func SendRootRequest(con net.Conn, destPublicKey *ecdsa.PublicKey) string {
	var buffer []byte
	RTT := RTTi
	id := generenewID()
	for {
		RootRq := utils.GetRoot(binary.BigEndian.Uint32(id), false)
		n, err := con.Write(RootRq)
		if err != nil {
			log.Println("connexion ", err)
			return ""
		}
		log.Println("SendPingRequest : n envoyé :", n, "& n to send :", len(RootRq))

		// Wait for Reply
		for {
			con.SetReadDeadline(time.Now().Add(time.Duration(RTT) * time.Second))
			buffer = make([]byte, 1024)
			n, err = con.Read(buffer)

			if err != nil {
				if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
					if RTT == RTTseuil {
						fmt.Println(" SendHelloRequest : Reach to max waiting time of Reply")
						return ""
					} else {
						RTT = RTT * 2
						break
					}
				}

			}
			log.Println("n size receive :", n)

			typemsg := uint8(buffer[4])
			if typemsg < 128 {

				if HandleRequest(typemsg, con, buffer) == -1 {
					log.Fatal("SENDROOT HandleRequest ")
				}
				continue

			}
			if typemsg == 129 {
				log.Fatal(string(buffer[7:]))
			}

			if typemsg == 131 && SameID(buffer[0:4], id) {

				log.Printf("SENDROOT : SAME IDRequest")
				length := binary.BigEndian.Uint16(buffer[5:7])
				if !utils.VerifySignature(buffer[7+length:n], destPublicKey, buffer[:7+length]) {
					log.Println("NOT SAME SIGNATURE")
					return ""
				}
				log.Println("Same signature")
				hashroot := string(buffer[7 : 7+length])
				log.Println("hashRoot receive ", hashroot)
				return hashroot
			}

		}

	}
}

// PAS DE SIGNATURE DATUM
func SendDatumRequest(con net.Conn, hash string, destPublicKey *ecdsa.PublicKey) []byte {

	// Doit vérifier si le hashRq=hashReply mais aussi
	// si le h(data)=hashReply

	var buffer []byte
	RTT := RTTi
	id := generenewID()
	for {
		RootRq := utils.GetDatum(binary.BigEndian.Uint32(id), false, false, hash, nil)
		n, err := con.Write(RootRq)
		if err != nil {
			log.Println("connexion ", err)
			return nil
		}
		log.Println("SendDatumRequest : n envoyé :", n, "& n to send :", len(RootRq))

		// Wait for Reply
		for {
			con.SetReadDeadline(time.Now().Add(time.Duration(RTT) * time.Second))
			buffer = make([]byte, 1024)
			n, err = con.Read(buffer)

			if err != nil {
				if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
					if RTT == RTTseuil {
						fmt.Println(" SendHelloRequest : Reach to max waiting time of Reply")
						return nil
					} else {
						RTT = RTT * 2
						break
					}
				}

			}
			log.Println("n size receive :", n)

			typemsg := uint8(buffer[4])
			if typemsg < 128 {

				if HandleRequest(typemsg, con, buffer) == -1 {
					log.Fatal("SENDROOT HandleRequest ")
				}
				continue

			}
			if typemsg == 129 {
				log.Fatal(string(buffer[7:]))
			}

			if (typemsg == 132 || typemsg == 133) && SameID(buffer[0:4], id) {
				log.Printf("SENDROOT : SAME IDRequest")
				hashReply := buffer[7 : 7+32]
				if string(hashReply) == hash {
					log.Println("SAME HASH in REQ AND REPLY")
				} else {
					log.Println("NOT SAME HASH ")
					return nil
				}
				length := binary.BigEndian.Uint16(buffer[5:7])

				if typemsg == 132 {
					fmt.Println("len body", length)
					data := buffer[7+32 : 7+length]
					fmt.Println("data : ", data)
					fmt.Println("data len :", len(data))
					hashdata := sha256.Sum256(data)
					fmt.Println("HashReplY ", hashReply)
					fmt.Println("Hash(data) ", hashdata)
					if !bytes.Equal(hashdata[:], hashReply) {
						log.Println("hash(DATA) != hashReply")
						return nil
					}

					log.Println("h(data)==hashReply")
					return data

				} else {
					log.Println("NODATUM")
					if !utils.VerifySignature(buffer[7+length:n], destPublicKey, buffer[:7+length]) {
						log.Println("NOT SAME SIGNATURE ")
						return nil
					}
					log.Println("SAME SIGNATURE")
					return []byte{0}
				}

			}

		}

	}

}
func main() {

	// boucle to enter a peername
	scan := bufio.NewScanner(os.Stdin)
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

	//Hanshake avec le serveur
	ok, con, serverPublicKey := HandShake(serverName)
	//addrLocal = con.LocalAddr()
	if !ok {
		log.Fatal("Can't reach server")
	}

	hashroot := SendRootRequest(con, serverPublicKey)
	if hashroot == "" {
		log.Fatal("Can't have the root")
	}
	fmt.Println("len of rootHash", len(hashroot))

	data := SendDatumRequest(con, hashroot, serverPublicKey)
	if data == nil {
		log.Fatal("Error dans SEND DATUMREQUEST l588")
	}

	var tabfiles [][]byte
	if len(data) > 1 {

		fmt.Println("Type of node ", data[0])
		typeNode := data[0]
		data = data[1:]

		if typeNode == 1 {
			count := 0
			for {
				tabfiles = append(tabfiles, data[count:count+64])
				count += 64
				if count == len(data) {
					break
				}

			}
			for i, item := range tabfiles {
				fmt.Println(i, "filename : ", string(item[:32]), "hash", string(item[32:]))
			}

		}

	}

	data = SendDatumRequest(con, string(tabfiles[0][32:]), serverPublicKey)
	if data[0] == 0 {
		fmt.Println(string(data[1:]))
	}

	/// IL FAUT IMPLEMENTER LE SERVEUR UDP

	/*peers := GetPeersList()
	fmt.Println("Follow is all the peer you can connect ")
	for i, item := range peers {
		fmt.Println(i, ":", item)
	}
	fmt.Println("Give the number of the peer you want to connect")
	scan.Scan()*/

}
