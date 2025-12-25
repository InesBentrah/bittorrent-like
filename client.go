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
	"strconv"
	"strings"
	"sync"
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
var NameAddrConnect map[string]string = make(map[string]string)
var muPeerC sync.Mutex

var muConn sync.Mutex

func addPeerConnected(newpeer utils.Peer) {
	muPeerC.Lock()
	defer muPeerC.Unlock()
	PeersConnected[newpeer.Adresse] = newpeer
	NameAddrConnect[newpeer.Name] = newpeer.Adresse
}

func cleanPeerConnected() {
	muPeerC.Lock()
	defer muPeerC.Unlock()
	listToclean := []utils.Peer{}
	for _, item := range PeersConnected {
		if item.ExpireTime.Before(time.Now()) {
			listToclean = append(listToclean, item)
		}
	}

	for _, item := range listToclean {
		adr := item.Adresse
		name := item.Name
		delete(PeersConnected, adr)
		delete(NameAddrConnect, name)
	}
}

func WriteToMux(conn *net.UDPConn, destaddr *net.UDPAddr, data []byte) (int, error) {
	muConn.Lock()
	defer muConn.Unlock()

	return conn.WriteTo(data, destaddr)

}

func ReadToMux(conn *net.UDPConn, data []byte) (int, net.Addr, error) {

	muConn.Lock()
	defer muConn.Unlock()
	return conn.ReadFrom(data)

}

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

func SendRequest(conn *net.UDPConn, destAddr string, destPublicKey *ecdsa.PublicKey, okreply func(uint8) bool, request []byte) []byte {

	var buffer []byte
	RTT := RTTi

	var n int
	var err error
	var senderAddr net.Addr
	var destAddrUDP *net.UDPAddr

	for {
		destAddrUDP, err = net.ResolveUDPAddr("udp", destAddr)
		if err != nil {
			log.Println("netResolveUDPAddr", err)
		}
		n, err = WriteToMux(conn, destAddrUDP, request)
		if err != nil {
			log.Println("connexion ", err)
			return nil
		}
		log.Println("SendRequest : n envoyé :", n, "& n to send :", len(request))

		//Wait for a Reply
		for {
			conn.SetReadDeadline(time.Now().Add(time.Duration(RTT) * time.Second))
			buffer = make([]byte, 1024)
			n, senderAddr, err = ReadToMux(conn, buffer)
			log.Println("receive a message from ", senderAddr)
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

			//TO IMPLEMENT

			typemsg := uint8(buffer[4])
			if typemsg < 128 {

				if HandleRequest(conn, destAddr, buffer[:n]) == -1 {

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

func SendHelloRequest(con *net.UDPConn, destname string, destAddr string, destPublicKey *ecdsa.PublicKey) []byte {
	log.Println("SEND HELLOREQUEST")

	id := generenewID()
	helloRq := utils.GetHello(binary.BigEndian.Uint32(id), false, username, privateKey)
	okreply := func(codeReply uint8) bool {
		return codeReply == utils.HelloReply
	}
	data := SendRequest(con, destAddr, destPublicKey, okreply, helloRq)

	return data

}

func SendPingRequest(conn *net.UDPConn, destAddr string) []byte {
	log.Println("SEND PINGREQUEST")
	id := generenewID()
	pingRq := utils.GetPing(binary.BigEndian.Uint32(id), false)
	okreply := func(codeReply uint8) bool {
		return codeReply == utils.PingReply
	}

	return SendRequest(conn, destAddr, nil, okreply, pingRq)

}

func SendRootRequest(conn *net.UDPConn, destAddr string, destPublicKey *ecdsa.PublicKey) string {

	id := generenewID()
	RootRq := utils.GetRoot(binary.BigEndian.Uint32(id), false)
	okreply := func(codeReply uint8) bool {
		return codeReply == utils.RootReply
	}
	return string(SendRequest(conn, destAddr, destPublicKey, okreply, RootRq))

}

// PAS DE SIGNATURE DATUM
func SendDatumRequest(conn *net.UDPConn, destAddr string, hash string, destPublicKey *ecdsa.PublicKey) []byte {

	// Doit vérifier si le hashRq=hashReply mais aussi
	// si le h(data)=hashReply

	okreply := func(codeReply uint8) bool {
		return codeReply == 132 || codeReply == 133
	}
	id := generenewID()
	DatumRq := utils.GetDatum(binary.BigEndian.Uint32(id), false, false, hash, nil)
	return SendRequest(conn, destAddr, destPublicKey, okreply, DatumRq)

}

// Function returns -1 if error else the code of typeRequest
func HandleRequest(conn *net.UDPConn, senderAddr string, data []byte) int {
	typemsg := data[4]

	senderAddrUDP, err := net.ResolveUDPAddr("udp", senderAddr)
	if err != nil {
		log.Println("HandleRequest :ResolveUDPAddr", err)
		return -1
	}
	switch typemsg {
	case 0:

		log.Println("HANDLE PING REQUEST")
		pingreply := utils.GetPing(
			binary.BigEndian.Uint32(data[0:4]), true)
		n, err := WriteToMux(conn, senderAddrUDP, pingreply)
		if err != nil {
			log.Println(err)
			return -1
		}
		log.Println(" WriteTo len ", n)

	//HelloRquest
	case 1:

		log.Println("HANDLE HELLO REQUEST")
		length := binary.BigEndian.Uint16(data[5:7])
		sendername := data[7+4 : 7+length]

		key := GetCryptographickeys(string(sendername))
		if key == nil {
			fmt.Println("key nil", key)
			log.Println("Can't have key of Server")
			return -1
		}

		peerPublicKey := utils.ParsePublicKey(key)

		// GetPublicKey of sender

		// verify signature
		if !utils.VerifySignature(data[7+length:], peerPublicKey, data[:7+length]) {
			log.Println("HelloRequest : Signature not match")
			return -1
		}

		HelloReply := utils.GetHello(binary.BigEndian.Uint32(data[0:4]), true, username, privateKey)
		n, err := WriteToMux(conn, senderAddrUDP, HelloReply)
		if err != nil {
			log.Println(err)
			return -1
		}
		log.Println("HandleRequest HELLOREPLY len(msg) send", n)

		// Reste à decider s'il faut envoyer un HelloRequest
		// Pour finaliser le handshake.

		_, ok := PeersConnected[senderAddr]

		if !ok {

			if SendHelloRequest(conn, string(sendername), senderAddr, peerPublicKey) != nil {
				newPeer :=
					utils.Peer{
						Name:       string(sendername),
						Key:        peerPublicKey,
						Adresse:    senderAddr,
						ExpireTime: time.Now().Add(5 * time.Minute),
					}
				addPeerConnected(newPeer)
			}
		}

	//RootRequest
	case 2:
		log.Println("HANDLE ROOT REQUEST")

	// DatumRequest
	case 3:
		log.Println("HANDLE Datum REQUEST")

	default:
		ErrorReply := utils.GetErrorReply(binary.BigEndian.Uint32(data[0:4]), "Message type unknown")
		n, err := WriteToMux(conn, senderAddrUDP, ErrorReply)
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

// Every 3 minute we send a pingRequest
func KeepAlive(conn *net.UDPConn, destAddr string) {

	for {
		log.Println("Send keepAlive")
		if SendPingRequest(conn, destAddr) == nil {
			log.Println("Don't connect to ")

		}
		time.Sleep(3 * time.Minute)

	}

}

func HandShake(peerName string, conn *net.UDPConn) (bool, string) {

	//GET Server adresses
	peerAddress := GetPeerAdresses(peerName)
	for i, item := range peerAddress {
		fmt.Println(i, ":", item)
	}
	if len(peerAddress) <= 1 {
		log.Println(peerName + ": " + "hasn't register adresses")
		return false, ""
	}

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
			return false, ""
		} else {
			if SendHelloRequest(conn, peerName, item, peerPublicKey) != nil {
				peerAddr = item
				break
			}

		}
	}

	//  attendre le HelloRequest de Serveur
	//  on recommence le helloRequest
	// ( au bout de 3 fois si on n'a tjours pas recu HelloRequest
	// alors on arrete le programme)

	cpt := 3
	buffer := make([]byte, 1024)
	for {
		for {
			conn.SetReadDeadline(time.Now().Add(3 * time.Second))
			n, senderAddr, err := ReadToMux(conn, buffer)
			if err != nil {
				if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
					if cpt <= 0 {
						log.Println("HandShake 469 :", err)
						return false, ""
					} else {
						cpt--
						if SendHelloRequest(conn, peerName, peerAddr, peerPublicKey) != nil {
							continue
						} else {
							log.Println("Hanshake 471 : sendHelloRquest Failled")
							return false, ""
						}
					}
				} else {
					log.Println("HandShake 469 :", err)
					return false, ""

				}

			}
			typemsg := buffer[4]
			log.Println("HandShake l472 :receive ", n, "octets")
			if senderAddr.String() == peerAddr && typemsg == 1 {
				break
			}
			peer, ok := PeersConnected[senderAddr.String()]
			if !ok {
				log.Println("Receive a message of", senderAddr.String(), ":peer didn't connected")
			} else {
				peer.ExpireTime = time.Now().Add(5 * time.Minute)
				if typemsg < 128 {
					HandleRequest(conn, peer.Adresse, buffer[:n])
				}

			}

		}

		/// HANDLE HELLOREQUEST SEND BY PEER
		length := binary.BigEndian.Uint16(buffer[5:7])

		// verify signature
		if !utils.VerifySignature(buffer[7+length:], peerPublicKey, buffer[:7+length]) {
			log.Println("HelloRequest : Signature not match")
			continue
		}

		peerUDPAddr, err := net.ResolveUDPAddr("udp", peerAddr)
		if err != nil {
			log.Println("Hanshake :", err)
			return false, ""
		}
		HelloReply := utils.GetHello(binary.BigEndian.Uint32(buffer[0:4]), true, username, privateKey)
		n, err := WriteToMux(conn, peerUDPAddr, HelloReply)
		if err != nil {
			log.Println(err)
			return false, ""
		}
		log.Println("HandShake : len(msg) send", n)
		time.Sleep(1 * time.Second)
		addresses := GetPeerAdresses(username)
		if addresses != nil {
			if len(addresses) > 1 {
				fmt.Println(len(addresses), addresses[0])
				//HandShake succed alors ajout le peer a la liste peer connecté
				newPeer := utils.Peer{
					Name:       peerName,
					Key:        peerPublicKey,
					Adresse:    peerAddr,
					ExpireTime: time.Now().Add(5 * time.Minute),
				}
				addPeerConnected(newPeer)

				return true, peerAddr
			} else {
				log.Println("Adresse hasn't add succefully")
				return false, ""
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
						fmt.Println("Succeed to publish key")
					}
				}
			}()
			break
		} else {
			fmt.Println("The name has already used , try an another")
		}

	}

	conn, err := net.ListenUDP("udp", &net.UDPAddr{Port: 0})
	if err != nil {
		log.Fatal("After ListenUDP", err)
	}
	fmt.Println("localAddr", conn.LocalAddr(), "NAT addr", conn.RemoteAddr())

	//Hanshake avec le serveur
	ok, peerAddr := HandShake(serverName, conn)
	if !ok {
		log.Fatal("Can't reach server")
	} else {
		fmt.Println("HANSHAKE SUCCEED")
		go KeepAlive(conn, peerAddr)
	}

	//* thread pour clean les peer non connecter

	go func() {
		time.Sleep(1 * time.Minute)
		cleanPeerConnected()
	}()

	buffer := make([]byte, 1024)
	for {
		conn.SetReadDeadline(time.Time{})
		n, senderAddr, err := ReadToMux(conn, buffer)
		if err != nil {
			log.Fatal(err)
		}
		log.Println(n, "octets receive from ", senderAddr)
		peer, ok := PeersConnected[senderAddr.String()]
		if ok {
			peer.ExpireTime = time.Now().Add(5 * time.Minute)
			typemsg := buffer[4]
			if typemsg < 128 {
				HandleRequest(conn, senderAddr.String(), buffer)

			}
		}
		peers := GetPeersList()
		fmt.Println("Below is all your peer : enter the number of peer if you want to connect and start to get her files")
		for i, item := range peers {
			fmt.Println("(", i, "):", item)
		}
		size := len(peers) - 1
		scan.Scan()
		number, err := strconv.Atoi(scan.Text())
		if err != nil {
			log.Println(err)
			continue
		}
		if number >= size || number < 0 {
			log.Println("number invalide")
			continue
		}
		peername := peers[number]
		peeraddr, ok := NameAddrConnect[peername]
		if !ok {
			ok, addr := HandShake(peername, conn)
			if !ok {
				log.Println("Can't connect with ", peername, addr)
				continue
			} else {
				peeraddr = addr
			}
		}
		var peerConnect utils.Peer = PeersConnected[peeraddr]
		for {
			hashroot := SendRootRequest(conn, peeraddr, peerConnect.Key)
			listDatum := SendDatumRequest(conn, peeraddr, hashroot, peerConnect.Key)
			if len(listDatum) <= 1 {
				log.Println("NO DATUM")
			} else {
				// decouper les chose en 32 octet chacun .

			}

		}

	}

	/*

			hashroot := SendRootRequest(conn, peerAddr, )
			if hashroot == "" {
				log.Fatal("Can't have the root")
			}
			fmt.Println("len of rootHash", len(hashroot))

			data := SendDatumRequest(conn, hashroot, serverPublicKey)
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

			data = SendDatumRequest(conn, string(tabfiles[0][32:]), serverPublicKey)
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

	*/

}
