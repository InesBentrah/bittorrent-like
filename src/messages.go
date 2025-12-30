package src

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"log"
	"net"
	"protocoles-internet/utils"
	"time"
)

var OkSend chan bool = make(chan bool, utils.FenetreSize)

func SendRequest(conn *net.UDPConn, destAddr *net.UDPAddr, destPublicKey *ecdsa.PublicKey, okreply func(uint8) bool, request []byte) []byte {
	if utils.Debug {
		fmt.Println("*** SendRequest ***")
	}
	var buffer []byte
	RTT := utils.RTTi

	_, ok := utils.PeersMaintainConnection[destAddr.String()]
	if ok {
		utils.PeersMaintainConnection[destAddr.String()] = time.Now().Add(3 * time.Minute)
	}
	value, ok := utils.GetPeer(destAddr.String())

	if ok {
		value.ExpireTime = time.Now().Add(5 * time.Minute)
	}

	id := binary.BigEndian.Uint32(request[:4])

	idstr := fmt.Sprintf("%d", id)
	key := idstr + ":" + destAddr.String()
	ReplyCh := make(chan utils.Datagramme)
	utils.FenetreSended[key] = ReplyCh
	for {
		if utils.Debug {
			fmt.Println("(SendRequest) avant WriteTo")
		}
		n, err := conn.WriteTo(request, destAddr)
		if err != nil {
			log.Println("connexion ", err)
			return nil
		}
		if utils.Debug {
			log.Println("(SendRequest) WriteTo n envoyé :", n, "& n to send :", len(request))
		}

		//Wait for a Reply

		select {
		case data := <-ReplyCh:
			if utils.Debug {
				log.Println("receive data")
			}

			buffer = data.Data

		case <-time.After(time.Duration(RTT) * time.Second):
			if RTT == utils.RTTseuil {
				log.Println(" SendRequest : Reach to max waiting time of Reply")
				utils.ChDeleteRq <- key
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
		case utils.HelloReply, utils.RootReply, utils.NatTraversalRequest2,
			utils.NoDataReply:
			if utils.Debug {
				fmt.Println("*** HelloReply / RootReply / NatTraversalRequest2 / NoDataReply ***")
				fmt.Println(" SendRequest : id recu", idReply)
				fmt.Println(" SendRequest : id envoyé", idRq)
			}

			signature := buffer[7+length:]
			// Si la signature différent ignorée le message
			if !(utils.VerifySignature(signature, destPublicKey, buffer[:7+length])) {
				if utils.Debug {
					log.Println("PAS LA BONNE SIGNATURE !!!!!!")
				}
				SendErrorReply(conn, destAddr, idReply, "bad Signature")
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
			data := buffer[7+32 : 7+length]
			hashdata := sha256.Sum256(data)

			if utils.Debug {
				fmt.Println("len body", length)
				fmt.Println("data : ", data)
				fmt.Println("data len :", len(data))
				fmt.Println("HashReplY ", buffer[7:7+32])
				fmt.Println("Hash(data) ", hashdata)
			}

			if !bytes.Equal(hashdata[:], buffer[7:7+32]) {
				log.Println("hash(DATA) != hashReply")
				SendErrorReply(conn, destAddr, idReply, "hash(DATA) != hash")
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
			SendErrorReply(conn, destAddr, idReply, "TypeMsg unknown")
			return nil
		}

	}

}
func SendHelloRequest(con *net.UDPConn, destname string, destAddr string, destPublicKey *ecdsa.PublicKey, privateKey *ecdsa.PrivateKey) []byte {
	if utils.Debug {
		log.Println("SEND HELLOREQUEST")
	}
	destAddrUDP, err := net.ResolveUDPAddr("udp", destAddr)
	if err != nil {
		log.Println("netResolveUDPAddr", err)
		return nil
	}

	id := utils.GenereNewID()
	helloRq := utils.GetHello(binary.BigEndian.Uint32(id), false, utils.Username, privateKey)
	okreply := func(codeReply uint8) bool {
		return codeReply == utils.HelloReply
	}
	// faire la queue
	OkSend <- true
	fmt.Println(len(helloRq))
	data := SendRequest(con, destAddrUDP, destPublicKey, okreply, helloRq)
	// Peut importe si le sendRequest est reussi ou pas ( car la retransmission est déja fait )
	// à la fin de l'appel de sendRequest on considère que le request est terminé .
	// liberer l'espace
	<-OkSend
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

	OkSend <- true
	data := SendRequest(conn, destAddrUDP, nil, okreply, pingRq)
	<-OkSend
	return data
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
	OkSend <- true
	data := string(SendRequest(conn, destAddrUDP, destPublicKey, okreply, RootRq))
	<-OkSend
	return data
}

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
	// il se peut qu'il n'existe pas
	peer := utils.FindPeer(destAddr, utils.PeersConnected)
	if peer == nil {
		return nil
	} else {
		DatumRq := utils.GetDatum(binary.BigEndian.Uint32(id), false, false, hash, nil, peer.Secret)
		OkSend <- true
		data := SendRequest(conn, destAddrUDP, destPublicKey, okreply, DatumRq)
		<-OkSend
		return data

	}

}

func SendNatTraversalRequest(conn *net.UDPConn, peerAddr net.Addr, privateKey *ecdsa.PrivateKey) []byte {
	fmt.Println("*** SendNatTraversalRequest ***")

	id := utils.GenereNewID()
	// idstr := fmt.Sprintf("%d",binary.BigEndian.Uint32(id))

	OkSend <- true
	okreply := func(codeReply uint8) bool {
		return codeReply == 128
	}

	serverUDPAddr, _ := net.ResolveUDPAddr("udp", utils.AddrServeur.String())

	natTraversal := utils.GetNatTraversal(binary.BigEndian.Uint32(id), false, (peerAddr.(*net.UDPAddr).IP.To4() != nil), peerAddr.(*net.UDPAddr).IP.String(), uint16(peerAddr.(*net.UDPAddr).Port))
	return SendRequest(conn, serverUDPAddr, nil, okreply, utils.SignMessage(natTraversal, privateKey))
}

func SendSecretRequest(conn *net.UDPConn, senderAddr net.Addr) int {
	fmt.Println("*** SendSecretRequest ***")

	id := utils.GenereNewID()
	secret := utils.GetSecret(binary.BigEndian.Uint32(id), false, utils.CryptoKeys.PublicKeyCrypto)
	dstAddrUDP, _ := net.ResolveUDPAddr("udp", senderAddr.String())

	okreply := func(codeReply uint8) bool {
		return codeReply == 7
	}
	OkSend <- true

	return int(SendRequest(conn, dstAddrUDP, utils.FindPeer(senderAddr.String(), utils.PeersConnected).Key, okreply, secret)[0])
}

// Function returns -1 if error else the code of typeRequest
func HandleRequest(conn *net.UDPConn, senderAddr net.Addr, data []byte, privateKey *ecdsa.PrivateKey) int {
	typemsg := data[4]
	id := binary.BigEndian.Uint32(data[0:4])

	peer, okConnect := utils.GetPeer(senderAddr.String())
	if okConnect {
		peer.ExpireTime = time.Now().Add(5 * time.Minute)
	}

	switch typemsg {
	case utils.PingRequest:
		if !okConnect {
			return 0
		} else {
			return SendPingReply(conn, senderAddr, id)
		}
	//HelloRquest
	case utils.HelloRequest:
		return SendHelloReply(conn, senderAddr, data, privateKey)

	//RootRequest
	case utils.RootRequest:
		if !okConnect {
			return 2
		} else {
			return SendRootReply(conn, senderAddr, id, privateKey)
		}
	// DatumRequest
	case utils.DataRequest:
		if !okConnect {
			return 3
		} else {
			return SendDatumReply(conn, senderAddr, id, data, privateKey)
		}
	case utils.NatTraversalRequest:
		if !okConnect {
			return 4
		} else {
			SendNatTraversalIntermediary(conn, senderAddr, data, privateKey)
			return 4
		}
	case utils.NatTraversalRequest2:
		if !okConnect {
			return 5
		} else {
			SendNatTraversalReply(conn, id, data)
			return 5
		}
	case utils.SecretRequest:
		if !okConnect {
			return 6
		} else {
			return SendSecretReply(conn, senderAddr, data, id, privateKey)
		}
	default:
		SendErrorReply(conn, senderAddr, id, "Message type unknown")
		return int(typemsg)
	}
}

func SendPingReply(conn *net.UDPConn, senderAddr net.Addr, id uint32) int {
	log.Println("*** SendPingReply ***")

	pingreply := utils.GetPing(id, true)
	n, err := conn.WriteTo(pingreply, senderAddr)
	if err != nil {
		log.Println(err)
		return -1
	}
	if utils.Debug {
		log.Println(" WriteTo len ", n)
	}
	return 0
}

func SendHelloReply(conn *net.UDPConn, senderAddr net.Addr, data []byte, privateKey *ecdsa.PrivateKey) int {
	fmt.Println("*** SendHelloReply ***")

	id := binary.BigEndian.Uint32(data[0:4])
	length := binary.BigEndian.Uint16(data[5:7])

	if utils.Debug {
		log.Println("HandleRequest : helloRequest len(msg) = ", len(data))
	}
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
		log.Println("(HandleRequest) HelloRequest : Signature not match")
		return -1
	}

	HelloReply := utils.GetHello(id, true, utils.Username, privateKey)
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

	utils.MuPWC.Lock()
	okHanShake, ok := utils.PeersWaitToConnect[string(sendername)]
	utils.MuPWC.Unlock()

	if ok {
		okHanShake <- true
		return 1
	} else {

		go func() {
			if SendHelloRequest(conn, string(sendername), senderAddr.String(), peerPublicKey, privateKey) != nil {
				newPeer :=
					utils.Peer{
						Name:       string(sendername),
						Key:        peerPublicKey,
						Adresse:    senderAddr.String(),
						ExpireTime: time.Now().Add(5 * time.Minute),
					}
				utils.AddPeerConnected(newPeer)
			}
		}()

	}

	return 1
}

func SendRootReply(conn *net.UDPConn, senderAddr net.Addr, id uint32, privateKey *ecdsa.PrivateKey) int {
	fmt.Println("*** SendRootReply ***")

	rootReply := utils.GetRoot(id, true, string(utils.Root.Content))
	n, err := conn.Write(rootReply)

	if utils.Debug {
		log.Println("HandleRequest ROOTREPLY len(msg) send ", n)
	}
	if err != nil {
		log.Println(err)
		return -1
	}
	return n
}

func SendDatumReply(conn *net.UDPConn, senderAddr net.Addr, id uint32, data []byte, privateKey *ecdsa.PrivateKey) int {
	fmt.Println("*** SendDatumReply ***")
	var reponse string

	var DatumReply []byte
	secret := utils.FindPeer(senderAddr.String(), utils.PeersConnected).Secret
	for reponse != "y" && reponse != "n" {
		fmt.Printf("Accept the DatumRequest from %s ? (y/n)", utils.FindNamePeer(conn, utils.PeersConnected))
		fmt.Scanln(&reponse)

		if reponse == "y" {
			filesAsked := FindFic(utils.Root, data[4:])

			var contentFiles []byte
			for _, fileName := range filesAsked {
				contentFiles = append(contentFiles, ContentFile(fileName)...)
			}

			DatumReply = utils.GetDatum(binary.BigEndian.Uint32(data[0:4]), true, true, string(data[4:]), contentFiles, secret)
		} else {
			DatumReply = utils.SignMessage(utils.GetDatum(binary.BigEndian.Uint32(data[0:4]), true, false, string(data[4:]), nil, secret), privateKey)
		}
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
}

func SendErrorReply(conn *net.UDPConn, senderAddr net.Addr, id uint32, msg string) int {
	fmt.Println("*** SendErrorReply ***")

	ErrorReply := utils.GetError(id, msg)
	n, err := conn.WriteTo(ErrorReply, senderAddr)
	if err != nil {
		log.Println(err)
		return -1
	} else {
		log.Println(n, "octets send :Error Message")
	}
	if utils.Debug {
		log.Println("HandleRequest :ErrorReply n send ", n)
	}
	return n
}

func SendNatTraversalIntermediary(conn *net.UDPConn, senderAddr net.Addr, data []byte, privateKey *ecdsa.PrivateKey) []byte {
	fmt.Println("*** SendNatTraversal ***")

	SendPingReply(conn, senderAddr, binary.BigEndian.Uint32(data[0:4]))

	// envoye de la requete à B
	id := utils.GenereNewID()
	len := binary.BigEndian.Uint16(data[5:7])
	peerAddrIP := data[7 : 7+(len-2)]
	peerAddrIPStr := fmt.Sprintf("%d.%d.%d.%d", peerAddrIP[0], peerAddrIP[1], peerAddrIP[2], peerAddrIP[3])
	peerAddrPort := data[7+(len-2):]
	peerAddrPortStr := fmt.Sprintf("%d", binary.BigEndian.Uint16(peerAddrPort))

	peerAddr := fmt.Sprintf("%s:%s", peerAddrIPStr, peerAddrPortStr)
	peerAddrUDP, _ := net.ResolveUDPAddr("udp", peerAddr)

	natTraversal := utils.GetNatTraversal(binary.BigEndian.Uint32(id), true, (peerAddrUDP.IP.To4() != nil), peerAddrIPStr, uint16(peerAddrUDP.Port))
	<-OkSend

	okreply := func(codeReply uint8) bool {
		return codeReply == 128
	}
	res := SendRequest(conn, peerAddrUDP, utils.FindPeer(peerAddr, utils.PeersConnected).Key, okreply, natTraversal)
	return res
}

func SendNatTraversalReply(conn *net.UDPConn, id uint32, data []byte) {
	fmt.Println("*** SendNatTraversalReply ***")
	if utils.Debug {
		fmt.Println("id : ", binary.BigEndian.Uint32(data[0:4]))
		fmt.Println("type : ", data[4])
		fmt.Println("len : ", binary.BigEndian.Uint16(data[5:7]))
	}

	// On recupere l'adresse de notre destinataire
	len := binary.BigEndian.Uint16(data[5:7])
	peerAddrIP := data[7 : 7+(len-2)]
	peerAddrIPStr := fmt.Sprintf("%d.%d.%d.%d", peerAddrIP[0], peerAddrIP[1], peerAddrIP[2], peerAddrIP[3])
	peerAddrPort := data[7+(len-2):]
	peerAddrPortStr := fmt.Sprintf("%d", binary.BigEndian.Uint16(peerAddrPort))

	if utils.Debug {
		fmt.Println("peerAddrIPStr : ", peerAddrIPStr)
		fmt.Println("peerAddrPortStr : ", peerAddrPortStr)
	}

	peerAddr := fmt.Sprintf("%s:%s", peerAddrIPStr, peerAddrPortStr)

	SendPingReply(conn, utils.AddrServeur, id)
	SendPingRequest(conn, peerAddr)
}

func SendSecretReply(conn *net.UDPConn, senderAddr net.Addr, data []byte, id uint32, privateKey *ecdsa.PrivateKey) int {
	fmt.Println("*** SendSecretReply ***")

	len := binary.BigEndian.Uint16(data[5:7])
	keyReconstructed, _ := ecdh.P256().NewPublicKey(data[7 : 7+len])
	peer := utils.PeersConnected[senderAddr.String()]
	peer.CryptoKey = keyReconstructed
	peer.Secret = utils.GetSecretKey(keyReconstructed)
	utils.PeersConnected[senderAddr.String()] = peer

	secretReply := utils.GetSecret(id, true, utils.CryptoKeys.PublicKeyCrypto)

	n, err := conn.WriteTo(secretReply, senderAddr)
	if err != nil {
		fmt.Println("Error while trying to send secret reply : ", err)
		return -1
	}

	return n
}

func KeepAlive(conn *net.UDPConn, destAddr string) {
	fmt.Println("*** KEEPALIVE ***")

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

		for addr, expireTime := range utils.PeersMaintainConnection {
			if expireTime.Before(min) {
				min = expireTime
				destAddr = addr
			}

		}
		time.Sleep(time.Until(min))
	}

}

// Sachant que l'on communique en UDP, le hole punching a l'air d'être la méthode la plus appropriée
// Fonction d'interaction avec le serveur en intermediaire

// Remodifier ça pour les threads
func NATTraversal(conn *net.UDPConn, peerAddr string, privateKey *ecdsa.PrivateKey) bool {
	// 1 : Avoir l'adresse public de peer + son port (sera deja dans l'argument de la fonction)
	// 2 : Necessiter d'écouter sur la même socket udp
	// 3 : Envoyer un packet de manière agressive
	// 4 : Attendre la réponse du peer

	dst, err := net.ResolveUDPAddr("udp", peerAddr)
	if err != nil {
		fmt.Println("Error while resolving the peer address : ", err)
		return false
	}

	SendNatTraversalRequest(conn, dst, privateKey)

	SendPingRequest(conn, peerAddr)
	return true
	// buf := make([]byte, 1024)
	// timeout := time.Now().Add(1 * time.Minute)
	//for {
	//	// Si pingRequest, pingReply + SUCCES DE LA TRAVERSEEEE
	//	if buf[4] == utils.PingRequest {
	//		//SendPingReply(conn, dst, binary.BigEndian.Uint32(buf[0:4]))
	//		if utils.Debug {
	//			fmt.Println("FÉLICITATIONS !!! SUCCÈS DE LA TRAVERSEEEE !!!!")
	//		}
	//		return true
	//	} else if time.Now().After(timeout) {
	//		// Sinon, attente pendant 1 minute, si toujours rien .....ECHOUE
	//		if utils.Debug {
	//			fmt.Println("E-CHOU-EEEEEEE...échec de la traversée !!!!")
	//		}
	//		return false
	//	} else {
	//		peerAddrUDP, _ := net.ResolveUDPAddr("udp", peerAddr)
	//		HandleRequest(conn, peerAddrUDP, buf, privateKey)
	//	}
	//}

	// *** *** *** *** *** *** *** *** *** *** *** *** *** *** ***
}
