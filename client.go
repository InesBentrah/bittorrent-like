package main

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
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
	"sync"
	"time"
)

var privateKey *ecdsa.PrivateKey = utils.GeneratePrivateKey()
var publicKey *ecdsa.PublicKey = utils.GetPublicKey(privateKey)

var expirationtimeRegisterS time.Time

var addrLocal *net.Addr = nil
var addrRemote *net.Addr = nil
var addrServeur *net.Addr = nil

var username string
var root utils.Node

var server *utils.Peer = nil

var PeersWaitToConnect map[string]chan bool = make(map[string]chan bool)
var muPWC sync.Mutex
var PeersMaintainConnection map[string]time.Time = make(map[string]time.Time)

var fenetreSended map[string]chan utils.Datagramme = make(map[string]chan utils.Datagramme)
var fenetreReceive chan utils.Datagramme = make(chan utils.Datagramme, utils.FenetreSize)

var chWriteToControl chan utils.PaquetWToC = make(chan utils.PaquetWToC, utils.FenetreSize)
var chListenToControl chan utils.Datagramme = make(chan utils.Datagramme, utils.FenetreSize)
var chListenToWriteHandlerRequest chan utils.Datagramme = make(chan utils.Datagramme, utils.FenetreSize)
var chDeleteRq chan string = make(chan string, 10)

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
	if utils.Debug {
		fmt.Println(resp.StatusCode)
		fmt.Println("GetRequestFini")
	}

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
	if utils.Debug {
		fmt.Println("public key envoyé ", utils.FormatPublicKey(publicKey))
	}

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
	if utils.Debug {
		fmt.Println("code de reponse", resp.StatusCode)
	}

	defer resp.Body.Close()

	return true
}

func ThreadControl() {

	for {

		select {
		case rq := <-chWriteToControl:
			idstr := fmt.Sprintf("%d", rq.Idrq)
			fenetreSended[idstr+":"+rq.DestAddr] = make(chan utils.Datagramme)
			rq.Oksend <- true
		case rp := <-chListenToControl:
			log.Println("Control receive rp")
			id := binary.BigEndian.Uint32(rp.Data[0:4])
			idstr := fmt.Sprintf("%d", id)
			key := string(idstr) + ":" + rp.SenderAddr.String()
			value, ok := fenetreSended[key]
			if ok {
				value <- rp
			}
			delete(fenetreSended, key)
		case rqTodelete := <-chDeleteRq:
			delete(fenetreSended, rqTodelete)
		}

	}

}

func ThreadListener(conn *net.UDPConn) {
	log.Println("****ThreadListener*******")

	for {
		buffer := make([]byte, 1024)
		n, srcAddr, err := conn.ReadFrom(buffer)
		if err != nil {
			log.Fatal(err)
		}
		if utils.Debug {
			log.Println("****ThreadListener*******")
			log.Println("ThreadListener", n, "octets recieve from", srcAddr.String())
			log.Println("ThreadListener", "type msg ", buffer[4])
		}

		typemsg := buffer[4]
		// si il est un resquest
		fmt.Println("Listener n to send ", n)
		dataTosend := utils.Datagramme{Data: buffer[:n], SenderAddr: srcAddr, Size: n}
		if typemsg < 128 {
			chListenToWriteHandlerRequest <- dataTosend
		} else {
			chListenToControl <- dataTosend
		}

	}

}

func ThreadHandlerRquest(conn *net.UDPConn) {
	for {
		data := <-chListenToWriteHandlerRequest
		fmt.Println("ThreadHandlerRequest", len(data.Data))
		HandleRequest(conn, data.SenderAddr, data.Data)
	}

}

func SendRequest(conn *net.UDPConn, destAddr *net.UDPAddr, destPublicKey *ecdsa.PublicKey, okreply func(uint8) bool, request []byte) []byte {
	if utils.Debug {
		fmt.Println("*** SendRequest ***")
	}
	var buffer []byte
	RTT := utils.RTTi

	id := binary.BigEndian.Uint32(request[0:4])
	pqToC := utils.PaquetWToC{
		Idrq:     id,
		DestAddr: destAddr.String(),
		Oksend:   make(chan bool),
	}

	_, ok := PeersMaintainConnection[destAddr.String()]
	if ok {
		PeersMaintainConnection[destAddr.String()] = time.Now().Add(3 * time.Minute)
	}
	value, ok := utils.GetPeer(destAddr.String())

	if ok {
		value.ExpireTime = time.Now().Add(5 * time.Minute)
	}

	chWriteToControl <- pqToC
	<-pqToC.Oksend

	idstr := fmt.Sprintf("%d", id)
	key := idstr + ":" + destAddr.String()
	ReplyCh, _ := fenetreSended[key]
	for {
		if utils.Debug {
			fmt.Println("(SendRequest) Premiere boucle for")
		}
		n, err := conn.WriteTo(request, destAddr)
		if err != nil {
			log.Println("connexion ", err)
			return nil
		}

		log.Println("SendRequest : n envoyé :", n, "& n to send :", len(request))

		//Wait for a Reply

		if utils.Debug {
			fmt.Println("(SendRequest)Deuxieme boucle for")
		}

		select {
		case data := <-ReplyCh:
			if utils.Debug {
				log.Println("receive data")
			}

			buffer = data.Data

		case <-time.After(time.Duration(RTT) * time.Second):
			if RTT == utils.RTTseuil {
				log.Println(" SendRequest : Reach to max waiting time of Reply")
				chDeleteRq <- key
				return nil
			} else {
				RTT = RTT * 2
				continue
			}

		}

		//TO IMPLEMENT

		idReply := binary.BigEndian.Uint32(buffer[0:4])
		idRq := binary.BigEndian.Uint32(request[0:4])
		typemsg := buffer[4]
		length := binary.BigEndian.Uint16(buffer[5:7])
		switch typemsg {

		// if HelloReply
		case utils.HelloReply, utils.RootReply, utils.NatTraversalReply,
			utils.NoDataReply:
			if utils.Debug {
				fmt.Println("*** HelloReply / RootReply / NatTraversalReply / NoDataReply ***")
				fmt.Println(" SendRequest : id recu", idReply)
				fmt.Println(" SendRequest : id envoyé", idRq)
			}

			signature := buffer[7+length:]
			// Si la signature différent ignorée le message
			if !(utils.VerifySignature(signature, destPublicKey, buffer[:7+length])) {
				if utils.Debug {
					log.Println("PAS LA BONNE SIGNATURE !!!!!!")
				}
				sendErrorReply(conn, destAddr, idReply, "bad Signature")
			}

			if typemsg == utils.RootReply {
				return buffer[7 : 7+length]
			} else {
				return []byte{0}
			}

		//PingReply
		case utils.PingReply:
			fmt.Println("*** PingReply ***")
			return []byte{0}

		case utils.DataReply:
			if utils.Debug {
				fmt.Println("len body", length)
			}
			data := buffer[7+32 : 7+length]
			if utils.Debug {
				fmt.Println("data : ", data)
				fmt.Println("data len :", len(data))
			}
			hashdata := sha256.Sum256(data)
			if utils.Debug {
				fmt.Println("HashReplY ", buffer[7:7+32])
				fmt.Println("Hash(data) ", hashdata)
			}
			if !bytes.Equal(hashdata[:], buffer[7:7+32]) {
				log.Println("hash(DATA) != hashReply")
				sendErrorReply(conn, destAddr, idReply, "hash(DATA) != hash")
				return nil
			}

			if utils.Debug {
				log.Println("h(data)==hashReply")
			}
			return data

		case utils.ReplyError:
			log.Println("Message Error", buffer[7+length:])

			return nil

		default:
			log.Println("TypeMsg unknown")
			sendErrorReply(conn, destAddr, idReply, "TypeMsg unknown")
			return nil
		}

	}

}

func sendErrorReply(conn *net.UDPConn, destAddr *net.UDPAddr, id uint32, message string) bool {
	ErrorReply := utils.GetErrorReply(id, "Signature incorrect")
	n, err := conn.WriteTo(ErrorReply, destAddr)
	if err != nil {
		log.Println(err)
		return false
	} else {
		log.Println(n, "octets send :Error Message")
		return true

	}
}

func SendHelloRequest(con *net.UDPConn, destname string, destAddr string, destPublicKey *ecdsa.PublicKey) []byte {
	if utils.Debug {
		log.Println("SEND HELLOREQUEST")
	}
	destAddrUDP, err := net.ResolveUDPAddr("udp", destAddr)
	if err != nil {
		log.Println("netResolveUDPAddr", err)
		return nil
	}

	id := utils.GenereNewID()
	helloRq := utils.GetHello(binary.BigEndian.Uint32(id), false, username, privateKey)
	okreply := func(codeReply uint8) bool {
		return codeReply == utils.HelloReply
	}
	data := SendRequest(con, destAddrUDP, destPublicKey, okreply, helloRq) // *** pk pas id comme avant en dernier argument ????
	// Peut importe si le sendRequest est reussi ou pas ( car la retransmission est déja fait )
	// à la fin de l'appel de sendRequest on considère que le request est terminé .

	return data

}

func SendPingRequest(conn *net.UDPConn, destAddr string) []byte {
	if utils.Debug {
		log.Println("SEND PINGREQUEST")
	}

	destAddrUDP, err := net.ResolveUDPAddr("udp", destAddr)
	if err != nil {
		log.Println("netResolveUDPAddr", err)
		return nil
	}
	id := utils.GenereNewID()
	pingRq := utils.GetPing(binary.BigEndian.Uint32(id), false)
	okreply := func(codeReply uint8) bool {
		return codeReply == utils.PingReply
	}

	return SendRequest(conn, destAddrUDP, nil, okreply, pingRq)

}

func SendRootRequest(conn *net.UDPConn, destAddr string, destPublicKey *ecdsa.PublicKey) string {
	destAddrUDP, err := net.ResolveUDPAddr("udp", destAddr)
	if err != nil {
		log.Println("netResolveUDPAddr", err)
		return ""
	}
	id := utils.GenereNewID()
	RootRq := utils.GetRoot(binary.BigEndian.Uint32(id), false, "")
	okreply := func(codeReply uint8) bool {
		return codeReply == utils.RootReply
	}
	return string(SendRequest(conn, destAddrUDP, destPublicKey, okreply, RootRq))

}

// PAS DE SIGNATURE DATUM
func SendDatumRequest(conn *net.UDPConn, destAddr string, hash string, destPublicKey *ecdsa.PublicKey) []byte {

	destAddrUDP, err := net.ResolveUDPAddr("udp", destAddr)
	if err != nil {
		log.Println("netResolveUDPAddr", err)
		return nil
	}
	okreply := func(codeReply uint8) bool {
		return codeReply == 132 || codeReply == 133
	}
	id := utils.GenereNewID()
	DatumRq := utils.GetDatum(binary.BigEndian.Uint32(id), false, false, hash, nil)
	return SendRequest(conn, destAddrUDP, destPublicKey, okreply, DatumRq)

}

// Function returns -1 if error else the code of typeRequest
func HandleRequest(conn *net.UDPConn, senderAddr net.Addr, data []byte) int {
	typemsg := data[4]
	id := binary.BigEndian.Uint32(data[0:4])

	peer, okConnect := utils.GetPeer(senderAddr.String())
	if okConnect {
		peer.ExpireTime = time.Now().Add(5 * time.Minute)
	}
	switch typemsg {
	case 0:
		if !okConnect {
			return 0
		}
		if utils.Debug {
			log.Println("HANDLE PING REQUEST")
		}
		pingreply := utils.GetPing(id, true)
		n, err := conn.WriteTo(pingreply, senderAddr)
		if err != nil {
			log.Println(err)
			return -1
		}
		if utils.Debug {
			log.Println(" WriteTo len ", n)
		}

	//HelloRquest
	case 1:
		if utils.Debug {
			log.Println("HANDLE HELLO REQUEST")
		}
		length := binary.BigEndian.Uint16(data[5:7])
		log.Println("HandleRequest : helloRequest len(msg)", len(data))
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
			log.Println("(HandleRequest)HelloRequest : Signature not match")
			return -1
		}

		HelloReply := utils.GetHello(id, true, username, privateKey)
		n, err := conn.WriteTo(HelloReply, senderAddr)
		if err != nil {
			log.Println(err)
			return -1
		}

		if utils.Debug {
			log.Println("HandleRequest HELLOREPLY len(msg) send", n)
		}
		// Reste à decider s'il faut envoyer un HelloRequest
		// Pour finaliser le handshake.

		muPWC.Lock()
		okHanShake, ok := PeersWaitToConnect[string(sendername)]
		muPWC.Unlock()
		if ok {
			okHanShake <- true
			return int(typemsg)
		}

		if SendHelloRequest(conn, string(sendername), senderAddr.String(), peerPublicKey) != nil {
			newPeer :=
				utils.Peer{
					Name:       string(sendername),
					Key:        peerPublicKey,
					Adresse:    senderAddr.String(),
					ExpireTime: time.Now().Add(5 * time.Minute),
				}
			utils.AddPeerConnected(newPeer)
		}

	//RootRequest
	case 2:
		if !okConnect {
			return 2
		}
		log.Println("HANDLE ROOT REQUEST")
		rootReply := utils.GetRoot(binary.BigEndian.Uint32(data[0:4]), true, string(root.Content))
		n, err := conn.Write(rootReply)

		if utils.Debug {
			log.Println("HandleRequest ROOTREPLY len(msg) send", n)
		}
		if err != nil {
			log.Println(err)
			return -1
		}
		return n

	// DatumRequest
	case 3:
		if !okConnect {
			return 3
		}
		if utils.Debug {
			log.Println("HANDLE DATUM REQUEST")
		}
		var reponse string

		var DatumReply []byte
		for reponse != "y" && reponse != "n" {
			fmt.Printf("Accept the DatumRequest from %s ? (y/n)", utils.FindNamePeer(conn, utils.PeersConnected))
			fmt.Scanln(&reponse)

			if reponse == "y" {
				filesAsked := utils.FindFic(root, data[4:])

				var contentFiles []byte
				for _, fileName := range filesAsked {
					contentFiles = append(contentFiles, utils.ContentFile(fileName)...)
				}

				DatumReply = utils.GetDatum(binary.BigEndian.Uint32(data[0:4]), true, true, string(data[4:]), contentFiles)
			} else {
				DatumReply = utils.SignMessage(utils.GetDatum(binary.BigEndian.Uint32(data[0:4]), true, false, string(data[4:]), nil), privateKey)
			}
			fmt.Println()
		}

		n, err := conn.Write(DatumReply)
		if utils.Debug {
			log.Println("HandleRequest DATUMREPLY len(msg) send", n)
		}
		if err != nil {
			log.Println(err)
			return -1
		}
		return n

	default:
		ErrorReply := utils.GetErrorReply(binary.BigEndian.Uint32(data[0:4]), "Message type unknown")
		n, err := conn.WriteTo(ErrorReply, senderAddr)
		if err != nil {
			log.Println(err)
			return -1
		}
		if utils.Debug {
			log.Println("HandleRequest :ErrorReply n send ", n)
		}

	}

	return int(typemsg)

}

func KeepAlive(conn *net.UDPConn, destAddr string) {
	if utils.Debug {
		fmt.Println("*** KEEPALIVE ***")
	}
	for {
		if utils.Debug {
			log.Println("Send keepAlive")
		}
		if SendPingRequest(conn, destAddr) != nil {
			log.Println("succed : Send KeepAlive to", destAddr)
		} else {
			log.Println("failed : Send KeepAlive to", destAddr)
		}

		min := time.Now().Add(5 * time.Minute)

		for addr, expireTime := range PeersMaintainConnection {
			if expireTime.Before(min) {
				min = expireTime
				destAddr = addr
			}

		}
		time.Sleep(min.Sub(time.Now()))
	}

}

func HandShake(peerName string, conn *net.UDPConn) (bool, string) {
	if utils.Debug {
		fmt.Println("*** HANDSHAKE ***")
	}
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

	muPWC.Lock()
	okHanShake := make(chan bool)
	PeersWaitToConnect[peerName] = okHanShake

	muPWC.Unlock()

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

	ok := <-okHanShake
	if ok {
		newPeer := utils.Peer{
			Name:       peerName,
			Key:        peerPublicKey,
			Adresse:    peerAddr,
			ExpireTime: time.Now().Add(5 * time.Minute),
		}

		utils.AddPeerConnected(newPeer)
		PeersMaintainConnection[peerAddr] = time.Now().Add(3 * time.Minute)
	}
	muPWC.Lock()
	delete(PeersWaitToConnect, peerAddr)
	muPWC.Unlock()

	return ok, peerAddr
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

	go ThreadControl()

	go ThreadListener(conn)

	go ThreadHandlerRquest(conn)

	//Hanshake avec le serveur
	ok, peerAddr := HandShake(utils.ServerName, conn)
	if !ok {
		log.Fatal("Can't reach server")
	} else {
		fmt.Println("HANSHAKE SUCCEED")
		go KeepAlive(conn, peerAddr)
		go func() {
			for {
				time.Sleep(10 * time.Minute)
				if subscribe(username) {
					fmt.Println("Published the key")
				} else {
					fmt.Println("Not published ")
				}
			}

		}()
	}

	//root = utils.ChooseRoot()

	//* thread pour clean les peer non connecter
	go func() {
		timeSleep := 2 * time.Minute
		minTime := time.Now().Add(3 * time.Minute)
		for {
			time.Sleep(timeSleep)
			utils.CleanPeerConnected()
			minTime = time.Now().Add(3 * time.Minute)
			for _, peer := range utils.PeersConnected {
				if peer.ExpireTime.Before(minTime) {
					minTime = peer.ExpireTime
				}
			}
			timeSleep = minTime.Sub(time.Now())
		}

	}()

	for {
		peerNames := GetPeersList()
		for i, item := range peerNames {
			fmt.Println(i, item)
		}
		peerAddr := GetPeerAdresses(username)
		for i, item := range peerAddr {
			fmt.Println(i, item)
		}
		time.Sleep(30 * time.Second)

	}

}
