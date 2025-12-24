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

var server *utils.Peer = nil
var PeersConnected map[string]utils.Peer = make(map[string]utils.Peer)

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
	if err != nil || (resp.StatusCode != 200 && resp.StatusCode != 204) {
		fmt.Println("Error while trying to subscribe : ", err)
		return false
	}
	fmt.Println("code de reponse", resp.StatusCode)

	defer resp.Body.Close()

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
	var n int
	var err error
	for {
		con.SetReadDeadline(time.Now().Add(time.Duration(RTT) * time.Second))
		n, err = con.Read(buffer)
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
	return buffer[:n]

}

func SendRequest(con net.Conn, destPublicKey *ecdsa.PublicKey, okreply func(uint8) bool, request []byte) []byte {

	var buffer []byte
	RTT := RTTi

	for {
		n, err := con.Write(request)
		if err != nil {
			log.Println("connexion ", err)
			return nil
		}
		log.Println("SendRequest : n envoyé :", n, "& n to send :", len(request))

		// Wait for HelloReply
		for {
			con.SetReadDeadline(time.Now().Add(time.Duration(RTT) * time.Second))
			buffer = make([]byte, 1024)
			n, err = con.Read(buffer)
			log.Println("SendRequest : length read :", n)
			if err != nil {
				if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
					if RTT == RTTseuil {
						fmt.Println(" SendRequest : Reach to max waiting time of Reply")
						return nil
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
					return nil
				}

			} else if okreply(typemsg) {
				// if it is the reply we want
				// else ignore it

				length := binary.BigEndian.Uint16(buffer[5:7])

				switch typemsg {

				// if HelloReply
				case utils.HelloReply, utils.RootReply, utils.NatTraversalReply,
					utils.NoDataReply:
					fmt.Println(" SendRequest : id recu", binary.BigEndian.Uint32(buffer[0:4]))
					fmt.Println(" SendRequest : id envoyé", binary.BigEndian.Uint32(request[0:4]))

					if SameID(buffer[0:4], request[0:4]) {
						log.Printf("SendHelloRequest : SAME IDRequest")
						signature := buffer[7+length : n]
						// Si la signature différent ignorée le message
						if !(utils.VerifySignature(signature, destPublicKey, buffer[:7+length])) {
							continue
						}
						if typemsg == utils.RootReply {
							return buffer[7 : 7+length]
						} else {
							return []byte{0}
						}
					}
				//PingReply
				case utils.PingReply:
					if SameID(buffer[0:4], request[0:4]) {
						return buffer[7 : 7+length]
					}
				case utils.DataReply:
					if SameID(buffer[0:4], request[0:4]) {
						fmt.Println("len body", length)
						data := buffer[7+32 : 7+length]
						fmt.Println("data : ", data)
						fmt.Println("data len :", len(data))
						hashdata := sha256.Sum256(data)
						fmt.Println("HashReplY ", buffer[7:7+32])
						fmt.Println("Hash(data) ", hashdata)
						if !bytes.Equal(hashdata[:], buffer[7:7+32]) {
							log.Println("hash(DATA) != hashReply")
							return nil
						}

						log.Println("h(data)==hashReply")
						return data
					}

				case utils.ReplyError:
					if SameID(buffer[0:4], request[0:4]) {
						log.Println("Message Error", buffer[7+length:])
					}
					return []byte{0}

				default:
					log.Println("TypeMsg unknown")
					continue
				}

			}

		}

	}

}

func SendHelloRequest(con net.Conn, destPublicKey *ecdsa.PublicKey) []byte {
	log.Println("SEND HELLOREQUEST")

	id := generenewID()
	helloRq := utils.GetHello(binary.BigEndian.Uint32(id), false, username, privateKey)
	okreply := func(codeReply uint8) bool {
		return codeReply == utils.HelloReply
	}
	return SendRequest(con, destPublicKey, okreply, helloRq)

}

func SendPingRequest(con net.Conn) []byte {
	log.Println("SEND PINGREQUEST")
	id := generenewID()
	pingRq := utils.GetPing(binary.BigEndian.Uint32(id), false)
	okreply := func(codeReply uint8) bool {
		return codeReply == utils.PingReply
	}

	return SendRequest(con, nil, okreply, pingRq)

}

func SendRootRequest(con net.Conn, destPublicKey *ecdsa.PublicKey) string {

	id := generenewID()
	RootRq := utils.GetRoot(binary.BigEndian.Uint32(id), false)
	okreply := func(codeReply uint8) bool {
		return codeReply == utils.RootReply
	}
	return string(SendRequest(con, destPublicKey, okreply, RootRq))

}

// PAS DE SIGNATURE DATUM
func SendDatumRequest(con net.Conn, hash string, destPublicKey *ecdsa.PublicKey) []byte {

	// Doit vérifier si le hashRq=hashReply mais aussi
	// si le h(data)=hashReply

	okreply := func(codeReply uint8) bool {
		return codeReply == 132 || codeReply == 133
	}
	id := generenewID()
	DatumRq := utils.GetDatum(binary.BigEndian.Uint32(id), false, false, hash, nil)
	return SendRequest(con, destPublicKey, okreply, DatumRq)

}

// Function returns -1 if error else the code of typeRequest
func HandleRequest(typemsg uint8, con net.Conn, data []byte) int {
	log.Println("ID FOR THE REQUEST ", binary.BigEndian.Uint32(data[0:4]))
	switch typemsg {
	case 0:
		log.Println("HANDLE PING REQUEST")
		pingreply := utils.GetPing(
			binary.BigEndian.Uint32(data[0:4]), true)
		n, err := con.Write(pingreply)
		log.Println(" Read send len ", n)
		if err != nil {
			return -1
		}

	//HelloRquest

	case 1:

		log.Println("HANDLE HELLO REQUEST")
		length := binary.BigEndian.Uint16(data[5:7])
		sendername := data[7+4 : 7+length]

		// GetPublicKey
		key := GetCryptographickeys(string(sendername))
		if key == nil {
			fmt.Println("key nil", key)
			log.Println("Can't have key of Server")
			return -1
		}
		peerPublicKey := utils.ParsePublicKey(key)

		if !utils.VerifySignature(data[7+length:], peerPublicKey, data[:7+length]) {
			log.Println("HelloRequest : Signature not match")
			return -1
		}

		HelloReply := utils.GetHello(binary.BigEndian.Uint32(data[0:4]), true, username, privateKey)
		n, err := con.Write(HelloReply)
		if err != nil {
			log.Println(err)
			return -1
		}
		log.Println("HandleRequest HELLOREPLY len(msg) send", n)

		// meme id pour envoie ???
		PeersConnected[string(sendername)] = utils.Peer{
			Name:     string(sendername),
			Key:      peerPublicKey,
			Adresses: "",
			Conn:     con,
		}
		// est ce que HelloRq est la meme id que avant
		SendHelloRequest(con, peerPublicKey)

	//RootRequest
	case 2:
		log.Println("HANDLE ROOT REQUEST")

	// DatumRequest
	case 3:
		log.Println("HANDLE Datum REQUEST")

	default:
		ErrorReply := utils.GetErrorReply(binary.BigEndian.Uint32(data[0:4]), "Message type unknown")
		n, err := con.Write(ErrorReply)
		if err != nil {
			log.Println(err)
			return -1
		}

		log.Println("HandleRequest :ErrorReply n send ", n)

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

	for {
		log.Println("Send keepAlive")
		if SendPingRequest(con) == nil {
			time.Sleep(2 * time.Second)
			continue

		}
		time.Sleep(3 * time.Minute)

	}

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
	var peerAddr string
	for _, item := range peerAddress {
		if item == "" {
			log.Println(peerName + " adresses : NO ONE IS reacheable ")
			return false, &net.UDPConn{}, peerPublicKey
		}
		con, err = net.Dial("udp", item)
		if err != nil {
			log.Fatal("Dial ")
		} else {
			if SendHelloRequest(con, peerPublicKey) != nil {
				peerAddr = item
				break
			} else {
				con.Close()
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
				if SendHelloRequest(con, peerPublicKey) == nil {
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

		HandleRequest(typemsg, con, buffer[:])
		if typemsg == 1 {
			log.Println("HANDSHAKE:HelloRquest handled")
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
				//HandShake succed
				PeersConnected[peerName] = utils.Peer{
					Name:     peerName,
					Key:      peerPublicKey,
					Adresses: peerAddr,
					Conn:     con,
				}
				return true, con, peerPublicKey
			} else {
				continue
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
			go func() {
				for {
					time.Sleep(10 * time.Minute)
					if subscribe(username) {
						fmt.Println("Succeed to ")
					}
				}
			}()
			fmt.Println("EN DEHORS DE GOROUTINE")
			break
		} else {
			fmt.Println("The name has already used , try an another")
		}

	}

	//Hanshake avec le serveur
	ok, con, serverPublicKey := HandShake(serverName)
	if !ok {
		log.Fatal("Can't reach server")
	} else {
		fmt.Println("HANSHAKE SUCCEED")
		go KeepAlive(con)
		fmt.Println()
	}
	fmt.Println("src", con.LocalAddr(), "dest", con.RemoteAddr())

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

	for {
		time.Sleep(30 * time.Second)
		list := GetPeersList()
		log.Println()
		for i, item := range list {
			fmt.Println(i, item)
		}
		listadress := GetPeerAdresses(username)
		for i, item := range listadress {
			fmt.Println(i, item)
		}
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
