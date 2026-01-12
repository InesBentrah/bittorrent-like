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

func SendRequest(conn *net.UDPConn, destAddr *net.UDPAddr, destPublicKey *ecdsa.PublicKey, okreply func(uint8) bool, request []byte) ([]byte, int) {
	if utils.DebugGlobal {
		fmt.Println("*** SendRequest ***")

		fmt.Println("Envoie d'un message de :", destAddr.String())
		fmt.Println("Qui est :", utils.PeersConnected[destAddr.String()].Name)
	}
	var buffer []byte
	RTT := utils.RTTi

	value, ok := utils.GetPeer(destAddr.String())

	if ok {
		value.ExpireTime = time.Now().Add(5 * time.Minute)
	}

	id := binary.BigEndian.Uint32(request[:4])

	idstr := fmt.Sprintf("%d", id)
	key := idstr + ":" + destAddr.String()
	ReplyCh := make(chan utils.Datagramme)
	utils.MuFS.Lock()
	utils.FenetreSended[key] = ReplyCh
	utils.MuFS.Unlock()
	for {
		if utils.DebugGlobal {
			fmt.Println("(SendRequest) avant WriteTo")
		}
		n, err := conn.WriteTo(request, destAddr)
		if err != nil {
			log.Println("connexion ", err)
			return nil, -1
		}
		if utils.DebugGlobal {
			log.Println("(SendRequest) WriteTo to", destAddr.String())
			log.Println("(SendRequest) WriteTo n envoyé :", n, "& n to send :", len(request))
		}

		//Wait for a Reply

		select {
		case data := <-ReplyCh:
			if utils.DebugGlobal {
				log.Println("receive data")
			}

			buffer = data.Data
			utils.MuFS.Lock()
			delete(utils.FenetreSended, key)
			utils.MuFS.Unlock()

		case <-time.After(time.Duration(RTT) * time.Second):
			if RTT >= utils.RTTseuil {
				log.Println(" SendRequest : Reach to max waiting time of Reply")
				utils.MuFS.Lock()
				delete(utils.FenetreSended, key)
				utils.MuFS.Unlock()
				return nil, -1
			} else {
				RTT = RTT * 2
				fmt.Println("retransmission ")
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
			fmt.Println("==>> Reception d'un HelloReply / RootReply / NatTraversalRequest2 / NoDataReply")
			if utils.DebugGlobal {
				fmt.Println("==>> Reception d'un HelloReply / RootReply / NatTraversalRequest2 / NoDataReply")
				fmt.Println(" SendRequest : id recu", idReply)
				fmt.Println(" SendRequest : id envoyé", idRq)
				fmt.Println(" SendRequest : len msg", length)
				fmt.Println(" SendRequest : typemsg", typemsg)
			}

			if len(buffer) != (7 + int(length) + 64) {
				SendErrorReply(conn, destAddr, idReply, "length not correct")
				return nil, -1
			}

			signature := buffer[7+length:]
			// Si la signature différent ignorée le message
			if !(utils.VerifySignature(signature, destPublicKey, buffer[:7+length])) {
				if utils.DebugGlobal {
					log.Println("PAS LA BONNE SIGNATURE !!!!!!")
				}
				SendErrorReply(conn, destAddr, idReply, "bad Signature")
			}

			return buffer, len(buffer)

		//PingReply
		case utils.PingReply:
			fmt.Println("==>> Reception d'un PingReply ")
			return buffer, len(buffer)

		case utils.DataReply:
			fmt.Println("==>> Reception d'un DataReply")
			fmt.Println("len(buffer)", len(buffer), "length donné ", length)

			data := buffer[7+32 : 7+length]

			hashdata := sha256.Sum256(data)

			if utils.DebugGlobal {
				fmt.Println("len body", length)
				fmt.Println("data : ", data)
				fmt.Println("data len :", len(data))
				fmt.Println("HashReplY ", buffer[7:7+32])
				fmt.Println("Hash(data) ", hashdata)
			}

			if !bytes.Equal(hashdata[:], buffer[7:7+32]) {
				log.Println("hash(DATA) != hashReply")
				SendErrorReply(conn, destAddr, idReply, "hash(DATA) != hash")
				return nil, -1
			}

			if utils.DebugGlobal {
				log.Println("h(data)==hashReply")
			}
			return buffer, len(buffer)

		case utils.ReplyError:
			fmt.Println("==>> Reception d'un ErrorReply")
			log.Println("Message Error", buffer[7+length:])

			return nil, -1

		case utils.ChannelCreation, utils.ChannelJoin, utils.ChannelLeave, utils.ChannelExpulsion:
			fmt.Println("==>> Reception d'un ChannelCreation / ChannelJoin / ChannelLeave / ChannelExpulsion")
			if !(utils.VerifySignature(buffer[7+length:], destPublicKey, buffer[:7+length])) {
				if utils.DebugGlobal {
					log.Println("PAS LA BONNE SIGNATURE !!!!!!")
				}
				SendErrorReply(conn, destAddr, idReply, "bad Signature")
			}

			nameChannel := string(buffer[7 : 7+length])
			peer := utils.FindPeer(destAddr.String())
			if utils.PeerIsInChannel(nameChannel, peer.Name, []string{peer.Adresse}) == -1 {
				fmt.Println("Peer isn't even in the channel ??!?")
				return nil, -1
			}

			return buffer, len(buffer)

		default:
			log.Println("==>> Reception d'un TypeMsg unknown")
			SendErrorReply(conn, destAddr, idReply, "TypeMsg unknown")
			return nil, -1
		}

	}

}
func SendHelloRequest(con *net.UDPConn, destname string, destAddr string, destPublicKey *ecdsa.PublicKey, privateKey *ecdsa.PrivateKey) []byte {
	if utils.DebugGlobal {
		log.Println("*** SEND HELLOREQUEST ***")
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
	data, _ := SendRequest(con, destAddrUDP, destPublicKey, okreply, helloRq)
	// Peut importe si le sendRequest est reussi ou pas ( car la retransmission est déja fait )
	// à la fin de l'appel de sendRequest on considère que le request est terminé .
	// liberer l'espace

	<-OkSend
	return data

}

func SendPingRequest(conn *net.UDPConn, destAddr string) []byte {
	if utils.DebugGlobal {
		log.Println("*** SEND PINGREQUEST ***")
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
	data, _ := SendRequest(conn, destAddrUDP, nil, okreply, pingRq)
	<-OkSend
	return data
}

func SendRootRequest(conn *net.UDPConn, destAddr string, destPublicKey *ecdsa.PublicKey) ([]byte, int) {
	if utils.DebugGlobal {
		fmt.Println("*** SendRootRequest ***")
	}

	destAddrUDP, err := net.ResolveUDPAddr("udp", destAddr)
	if err != nil {
		log.Println("Error netResolveUDPAddr", err)
		return []byte{0}, -1
	}
	id := utils.GenereNewID()
	RootRq := utils.GetRoot(binary.BigEndian.Uint32(id), false, nil)
	okreply := func(codeReply uint8) bool {
		return codeReply == utils.RootReply
	}
	OkSend <- true
	data, n := SendRequest(conn, destAddrUDP, destPublicKey, okreply, RootRq)
	<-OkSend
	return data, n
}

func SendDatumRequest(conn *net.UDPConn, destAddr string, hash []byte, destPublicKey *ecdsa.PublicKey) ([]byte, int) {
	if utils.DebugGlobal {
		fmt.Println("*** SendDatumRequest ***")
	}
	destAddrUDP, err := net.ResolveUDPAddr("udp", destAddr)
	if err != nil {
		log.Println("netResolveUDPAddr", err)
		return nil, -1
	}
	okreply := func(codeReply uint8) bool {
		return codeReply == 132 || codeReply == 133
	}
	id := utils.GenereNewID()
	// il se peut qu'il n'existe pas
	peer := utils.FindPeer(destAddr)
	if peer == nil {
		return nil, -1
	} else {
		DatumRq := utils.GetDatum(binary.BigEndian.Uint32(id), false, false, utils.Node{}, hash, peer.CryptoKey)
		OkSend <- true
		data, x := SendRequest(conn, destAddrUDP, destPublicKey, okreply, DatumRq)
		<-OkSend
		//fmt.Println("data : ", data)
		return data, x
	}

}

func SendNatTraversalRequest(conn *net.UDPConn, peerAddr net.Addr, privateKey *ecdsa.PrivateKey) []byte {
	if utils.DebugGlobal {
		fmt.Println("*** SendNatTraversalRequest ***")
	}

	id := utils.GenereNewID()
	// idstr := fmt.Sprintf("%d",binary.BigEndian.Uint32(id))

	okreply := func(codeReply uint8) bool {
		return codeReply == 128
	}

	serverUDPAddr, _ := net.ResolveUDPAddr("udp", utils.AddrServeur.String())

	natTraversal := utils.GetNatTraversal(binary.BigEndian.Uint32(id), false, (peerAddr.(*net.UDPAddr).IP.To4() != nil), peerAddr.(*net.UDPAddr).IP.String(), uint16(peerAddr.(*net.UDPAddr).Port))
	OkSend <- true
	data, _ := SendRequest(conn, serverUDPAddr, nil, okreply, utils.SignMessage(natTraversal, privateKey))
	<-OkSend
	return data
}

func SendSecretRequest(conn *net.UDPConn, senderAddr net.Addr) int {
	if utils.DebugGlobal {
		fmt.Println("*** SendSecretRequest ***")
	}

	id := utils.GenereNewID()
	secret := utils.GetSecret(binary.BigEndian.Uint32(id), false, utils.CryptoKeys.PublicKeyCrypto)
	dstAddrUDP, _ := net.ResolveUDPAddr("udp", senderAddr.String())

	okreply := func(codeReply uint8) bool {
		return codeReply == 7
	}
	OkSend <- true

	_, n := SendRequest(conn, dstAddrUDP, utils.FindPeer(senderAddr.String()).Key, okreply, secret)
	<-OkSend
	return n
}

// Function returns -1 if error else the code of typeRequest
func HandleRequest(conn *net.UDPConn, senderAddr net.Addr, data []byte, privateKey *ecdsa.PrivateKey) int {
	if utils.DebugGlobal {
		fmt.Println("*** HandleRequest ***")
		fmt.Println("Reception d'un message de :", senderAddr.String())
		fmt.Println("Qui est :", utils.PeersConnected[senderAddr.String()].Name)
	}
	typemsg := data[4]
	id := binary.BigEndian.Uint32(data[0:4])

	peer, okConnect := utils.GetPeer(senderAddr.String())
	if okConnect {
		peer.ExpireTime = time.Now().Add(5 * time.Minute)
	}

	switch typemsg {
	case utils.PingRequest:
		return SendPingReply(conn, senderAddr, id)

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
	case utils.ChatRequest:
		if !okConnect {
			return utils.ChatRequest
		} else {

			return SendChatMsgReply(conn, senderAddr, id, data)
		}
	case utils.ChannelCreation, utils.ChannelJoin, utils.ChannelLeave, utils.ChannelExpulsion:
		if !okConnect {
			return int(typemsg)
		} else {
			return SendChannelReply(conn, id, data, senderAddr, privateKey)
		}
	default:
		SendErrorReply(conn, senderAddr, id, "Message type unknown")
		return int(typemsg)
	}
}

func SendPingReply(conn *net.UDPConn, senderAddr net.Addr, id uint32) int {
	if utils.DebugGlobal {
		log.Println("*** SendPingReply ***")
	}
	pingreply := utils.GetPing(id, true)
	n, err := conn.WriteTo(pingreply, senderAddr)
	if err != nil {
		log.Println(err)
		return -1
	}
	if utils.DebugGlobal {
		log.Println(" WriteTo len ", n)
	}
	return 0
}

func SendHelloReply(conn *net.UDPConn, senderAddr net.Addr, data []byte, privateKey *ecdsa.PrivateKey) int {
	if utils.DebugGlobal {
		fmt.Println("*** SendHelloReply ***")
	}
	id := binary.BigEndian.Uint32(data[0:4])
	length := binary.BigEndian.Uint16(data[5:7])

	if utils.DebugGlobal {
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

	if string(sendername) == utils.ServerName {
		utils.OkHelloRequestServer <- true

	}

	if utils.DebugGlobal {
		log.Println("HandleRequest HELLOREPLY len(msg) send", n)
	}

	newPeer :=
		utils.Peer{
			Name:         string(sendername),
			Key:          peerPublicKey,
			Adresse:      senderAddr.String(),
			Intermediary: true,
			ExpireTime:   time.Now().Add(5 * time.Minute),
		}
	utils.AddPeerConnected(&newPeer)

	return 1
}

func SendRootReply(conn *net.UDPConn, senderAddr net.Addr, id uint32, privateKey *ecdsa.PrivateKey) int {
	fmt.Println("*** SendRootReply ***")

	fmt.Println("(Root Reply) SenderAddr : ", senderAddr.String())
	if senderAddr == nil {
		fmt.Println("PAS D4ADRESSE DE RETOUR!!!")
		return -1
	}

	rootReply := utils.GetRoot(id, true, utils.GetHashOfNode(*utils.Root))

	if utils.DebugGlobal {
		fmt.Println("Hash envoyé : ", utils.GetHashOfNode(*utils.Root))
	}
	n, err := conn.WriteTo(utils.SignMessage(rootReply, privateKey), senderAddr)
	if err != nil {
		fmt.Println("Erreur lors de l'envoie du write :", err)
		return -1
	}
	if utils.DebugGlobal {
		log.Println("HandleRequest ROOTREPLY len(msg) send ", n)
	}

	return n
}

func SendDatumReply(conn *net.UDPConn, senderAddr net.Addr, id uint32, data []byte, privateKey *ecdsa.PrivateKey) int {
	fmt.Println("*** SendDatumReply ***")
	//var reponse string

	var DatumReply []byte
	peer := utils.FindPeer(senderAddr.String())

	if peer == nil {
		fmt.Println("Peer non trouve...")
		return -1
	}

	fmt.Println("Hash demandé : ", data[7:39])
	node, ty := SearchFromHash(utils.Root, data[7:39], peer)

	if ty == -1 {
		DatumReply = utils.SignMessage(utils.GetDatum(binary.BigEndian.Uint32(data[0:4]), true, false, *node, nil, nil), privateKey)
		fmt.Println("Hash unknown !!!")
	} else {
		DatumReply = utils.GetDatum(binary.BigEndian.Uint32(data[0:4]), true, true, *node, nil, peer.CryptoKey)

		fmt.Println("Data id : ", binary.BigEndian.Uint32(DatumReply[0:4]))
		fmt.Println("code : ", DatumReply[4])
		fmt.Println("len : ", binary.BigEndian.Uint16(DatumReply[5:7]))
		fmt.Println("hash : ", DatumReply[7:39])
		fmt.Println("type de noeud : ", int(DatumReply[39]))
		if len(DatumReply) > 40 {
			fmt.Println("value: ", DatumReply[40:binary.BigEndian.Uint16(DatumReply[5:7])])

		}
	}

	n, err := conn.WriteTo(DatumReply, senderAddr)
	if utils.DebugGlobal {
		log.Println("HandleRequest DATUMREPLY len(msg) send", n)
	}
	if err != nil {
		log.Println(err)
		return -1
	}
	return n
}

func SendErrorReply(conn *net.UDPConn, senderAddr net.Addr, id uint32, msg string) int {
	if utils.DebugGlobal {
		fmt.Println("*** SendErrorReply ***")
	}
	ErrorReply := utils.GetError(id, msg)
	n, err := conn.WriteTo(ErrorReply, senderAddr)
	if err != nil {
		log.Println(err)
		return -1
	} else {
		log.Println(n, "octets send :Error Message")
	}
	if utils.DebugGlobal {
		log.Println("HandleRequest :ErrorReply n send ", n)
	}
	return n
}

func SendChatMsgReply(conn *net.UDPConn, senderAddr net.Addr, id uint32, data []byte) int {
	if utils.DebugGlobal {
		fmt.Println("*** SendChatMsgReply ***")
	}
	peer, _ := utils.GetPeer(senderAddr.String())
	key := peer.Key
	peerCryptoKey := peer.CryptoKey
	length := binary.BigEndian.Uint16(data[5:7])
	if !utils.VerifySignature(data[7+length:], key, data[:7+length]) {
		log.Println("(HandleRequest) HelloRequest : Signature not match")
		return -1
	}

	msgRecv := string(data[7 : 7+length])

	if peerCryptoKey != nil {
		msgRecv = string(utils.Decryption(data[7:7+length], peerCryptoKey))
	}

	if utils.DebugGlobal {
		log.Println("Chat msg recv -> ", msgRecv)
	}

	l := len(peer.Chat)
	if l == 64 {
		peer.Chat = append(peer.Chat[1:], msgRecv)
	} else {
		peer.Chat = append(peer.Chat, msgRecv)
	}

	utils.AddPeerConnected(peer)
	return SendPingReply(conn, senderAddr, id)

}

func SendNatTraversalIntermediary(conn *net.UDPConn, senderAddr net.Addr, data []byte, privateKey *ecdsa.PrivateKey) []byte {
	if utils.DebugGlobal {
		fmt.Println("*** SendNatTraversal ***")
	}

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
	res, _ := SendRequest(conn, peerAddrUDP, utils.FindPeer(peerAddr).Key, okreply, natTraversal)
	return res
}

func SendNatTraversalReply(conn *net.UDPConn, id uint32, data []byte) {
	if utils.DebugGlobal {
		fmt.Println("*** SendNatTraversalReply ***")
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

	if utils.DebugGlobal {
		fmt.Println("peerAddrIPStr : ", peerAddrIPStr)
		fmt.Println("peerAddrPortStr : ", peerAddrPortStr)
	}

	peerAddr := fmt.Sprintf("%s:%s", peerAddrIPStr, peerAddrPortStr)

	SendPingReply(conn, utils.AddrServeur, id)
	SendPingRequest(conn, peerAddr)
}

func SendSecretReply(conn *net.UDPConn, senderAddr net.Addr, data []byte, id uint32, privateKey *ecdsa.PrivateKey) int {
	if utils.DebugGlobal {
		fmt.Println("*** SendSecretReply ***")
	}

	len := binary.BigEndian.Uint16(data[5:7])
	keyReconstructed, _ := ecdh.P256().NewPublicKey(data[7 : 7+len])
	peer := utils.PeersConnected[senderAddr.String()]
	peer.CryptoKey = keyReconstructed
	utils.PeersConnected[senderAddr.String()] = peer

	secretReply := utils.GetSecret(id, true, utils.CryptoKeys.PublicKeyCrypto)

	n, err := conn.WriteTo(secretReply, senderAddr)
	if err != nil {
		fmt.Println("Error while trying to send secret reply : ", err)
		return -1
	}

	return n
}

func SendChatMsg(conn *net.UDPConn, destAddr string, message string, privateKey *ecdsa.PrivateKey) []byte {
	if utils.DebugGlobal {
		log.Println("*** SEND ChatMsg ***")
	}

	destAddrUDP, err := net.ResolveUDPAddr("udp", destAddr)
	if err != nil {
		log.Println("netResolveUDPAddr", err)
		return nil
	}

	id := utils.GenereNewID()
	peer := utils.FindPeer(destAddr)
	buf := make([]byte, len(message)+len(utils.Username)+3)
	copy(buf, append([]byte(utils.Username+" : "), message...))

	if peer.CryptoKey == nil {
		fmt.Println("CryptoKey nul...Impossible de continuer")
		return nil
	}

	rq := utils.GetChatMsg(binary.BigEndian.Uint32(id), []byte(message), peer.CryptoKey, false, privateKey, utils.CryptoKeys.PublicKeyCrypto)

	okreply := func(codeReply uint8) bool {
		return codeReply == utils.PingReply
	}
	// faire la queue
	OkSend <- true
	data, _ := SendRequest(conn, destAddrUDP, nil, okreply, rq)
	// Peut importe si le sendRequest est reussi ou pas ( car la retransmission est déja fait )
	// à la fin de l'appel de sendRequest on considère que le request est terminé .
	// liberer l'espace
	<-OkSend

	if len(peer.Chat) <= 59 {
		peer.Chat = append(peer.Chat, message)
		utils.AddPeerConnected(peer)
	} else {
		peer.Chat = append(peer.Chat[1:], message)
		utils.AddPeerConnected(peer)
	}

	return data

	/*


		id := utils.GenereNewID()
		helloRq := utils.GetHello(binary.BigEndian.Uint32(id), false, utils.Username, privateKey)
		okreply := func(codeReply uint8) bool {
			return codeReply == utils.HelloReply
		}

	*/

}

func SendCreateChannel(conn *net.UDPConn, channelName string, privateKey *ecdsa.PrivateKey) []byte {
	if utils.DebugGlobal {
		fmt.Println("*** CreateChannelRequest ***")
	}

	id := utils.GenereNewID()
	rq := utils.GetChannel(binary.BigEndian.Uint32(id), false, true, channelName, utils.Username, privateKey)
	okreply := func(codeReply uint8) bool {
		return codeReply == utils.PingReply
	}

	channel := utils.FindChannelByName(channelName)
	data := []byte{}
	for i := 0; i < len(channel.Peers); i += 1 {
		netAddr, err := net.ResolveUDPAddr("udp", channel.Peers[i].Adresse)
		if err != nil {
			fmt.Println("Problème lors de la creation de la socket")
			return nil
		}

		OkSend <- true
		data, _ = SendRequest(conn, netAddr, channel.Peers[i].Key, okreply, rq)
		<-OkSend
	}

	return data
}

func SendExpulsionChannel(conn *net.UDPConn, channelName string, peerExpulsed string, privateKey *ecdsa.PrivateKey) []byte {

	id := utils.GenereNewID()
	rq := utils.GetChannel(binary.BigEndian.Uint32(id), false, false, channelName, peerExpulsed, privateKey)
	okreply := func(codeReply uint8) bool {
		return codeReply == utils.PingReply
	}

	channel := utils.FindChannelByName(channelName)
	data := []byte{}
	for i := 0; i < len(channel.Peers); i += 1 {
		netAddr, err := net.ResolveUDPAddr("udp", channel.Peers[i].Adresse)
		if err != nil {
			fmt.Println("Problème lors de la creation de la socket")
			return nil
		}
		OkSend <- true
		data, _ = SendRequest(conn, netAddr, channel.Peers[i].Key, okreply, rq)
		<-OkSend
	}

	return data
}

func SendJoinChannel(conn *net.UDPConn, channelName string, peerAdded string, privateKey *ecdsa.PrivateKey) []byte {
	if utils.DebugGlobal {
		fmt.Println("*** JoinChannelRequest ***")
	}

	id := utils.GenereNewID()
	rq := utils.GetChannel(binary.BigEndian.Uint32(id), true, true, channelName, peerAdded, privateKey)
	okreply := func(codeReply uint8) bool {
		return codeReply == utils.PingReply
	}

	channel := utils.FindChannelByName(channelName)
	data := []byte{}
	for i := 0; i < len(channel.Peers); i += 1 {
		netAddr, err := net.ResolveUDPAddr("udp", channel.Peers[i].Adresse)
		if err != nil {
			fmt.Println("Problème lors de la creation de la socket")
			return nil
		}
		OkSend <- true
		data, _ = SendRequest(conn, netAddr, channel.Peers[i].Key, okreply, rq)
		<-OkSend
	}

	return data
}

func SendExitChannel(conn *net.UDPConn, channelName string, privateKey *ecdsa.PrivateKey) []byte {
	if utils.DebugGlobal {
		fmt.Println("*** ExitChannelRequest ***")
	}

	id := utils.GenereNewID()
	rq := utils.GetChannel(binary.BigEndian.Uint32(id), true, false, channelName, utils.Username, privateKey)
	okreply := func(codeReply uint8) bool {
		return codeReply == utils.PingReply
	}

	channel := utils.FindChannelByName(channelName)
	data := []byte{}
	for i := 0; i < len(channel.Peers); i += 1 {
		netAddr, err := net.ResolveUDPAddr("udp", channel.Peers[i].Adresse)
		if err != nil {
			fmt.Println("Problème lors de la creation de la socket")
			return nil
		}
		OkSend <- true
		data, _ = SendRequest(conn, netAddr, channel.Peers[i].Key, okreply, rq)
		<-OkSend
	}

	return data
}

func SendMessageChannel(conn *net.UDPConn, channelName string, message string, privateKey *ecdsa.PrivateKey) []byte {
	if utils.DebugGlobal {
		fmt.Println("*** ExitChannelRequest ***")
	}

	id := utils.GenereNewID()
	buf := make([]byte, len(message)+len(utils.Username)+3)
	copy(buf, append([]byte(utils.Username+" : "), message...))
	okreply := func(codeReply uint8) bool {
		return codeReply == utils.PingReply
	}

	channel := utils.FindChannelByName(channelName)
	data := []byte{}
	for i := 0; i < len(channel.Peers); i += 1 {
		netAddr, err := net.ResolveUDPAddr("udp", channel.Peers[i].Adresse)
		if err != nil {
			fmt.Println("Problème lors de la creation de la socket")
			return nil
		}

		rq := utils.GetChatMsg(binary.BigEndian.Uint32(id), []byte(message), channel.Peers[i].CryptoKey, true, privateKey, utils.CryptoKeys.PublicKeyCrypto)

		OkSend <- true
		data, _ = SendRequest(conn, netAddr, channel.Peers[i].Key, okreply, rq)
		<-OkSend
	}

	if len(channel.Chat) <= 79 {
		channel.Chat = append(channel.Chat, message)
	} else {
		channel.Chat = append(channel.Chat[1:], message)
	}

	return data
}

func SendDataChannel(conn *net.UDPConn, channelName string, data []byte, privateKey *ecdsa.PrivateKey, senderAddr *net.UDPAddr) int {
	fmt.Println("*** SendDatumReply ***")

	peer := utils.FindPeer(senderAddr.String())

	if peer == nil {
		fmt.Println("Peer non trouve...")
		return -1
	}

	node, ty := SearchFromHash(utils.Root, data[7:39], peer)

	okreply := func(codeReply uint8) bool {
		return codeReply == utils.PingReply
	}

	var DatumReply []byte
	if ty == -1 {
		DatumReply = utils.SignMessage(utils.GetDatum(binary.BigEndian.Uint32(data[0:4]), true, false, *node, nil, nil), privateKey)
		fmt.Println("Hash unknown !!!")
	} else {
		DatumReply = utils.GetDatum(binary.BigEndian.Uint32(data[0:4]), true, true, *node, nil, peer.CryptoKey)
	}

	channel := utils.FindChannelByName(channelName)

	for i := 0; i < len(channel.Peers); i += 1 {
		netAddr, err := net.ResolveUDPAddr("udp", channel.Peers[i].Adresse)
		if err != nil {
			fmt.Println("Problème lors de la creation de la socket")
			return -1
		}

		OkSend <- true
		data, _ = SendRequest(conn, netAddr, channel.Peers[i].Key, okreply, DatumReply)
		<-OkSend
	}
	return 0
}

func SendChannelReply(conn *net.UDPConn, id uint32, data []byte, destAddr net.Addr, privateKey *ecdsa.PrivateKey) int {
	if utils.DebugGlobal {
		fmt.Println("*** ChannelReply ***")
	}

	nameChannel := string(data[7 : len(data)-64])
	peer := utils.FindPeer(destAddr.String())
	if utils.PeerIsInChannel(nameChannel, peer.Name, []string{peer.Adresse}) == -1 {
		fmt.Println("Peer isn't even in the channel ??!?")
		return -1
	}

	switch data[4] {
	case utils.ChannelCreation:
		newChannel := &utils.Channel{
			Name:    nameChannel,
			Creator: GetPeerAdresses(peer.Name),
			Peers:   []*utils.Peer{peer},
			Chat:    []string{},
		}

		utils.Channels = append(utils.Channels, newChannel)

	case utils.ChannelJoin:
		utils.AddPeerToChannel(string(data[7:len(data)-64]), peer, []string{peer.Adresse})

	case utils.ChannelLeave, utils.ChannelExpulsion:
		utils.RemovePeerToChannel(string(data[7:len(data)-64]), peer, []string{peer.Adresse})
	case utils.ChannelMessage, utils.ChannelFile:
		break
	default:
		fmt.Println("BIG ERREUR !!!")
		return -1
	}

	SendPingReply(conn, destAddr, id)
	return 0
}

func KeepAlive(conn *net.UDPConn, destAddr string) {
	if utils.DebugGlobal {
		fmt.Println("*** KEEPALIVE ***")
	}

	for {

		time.Sleep(3 * time.Minute)

		if SendPingRequest(conn, destAddr) != nil {
			if utils.DebugGlobal {
				log.Println("succed : keepalive")
			}
		} else {
			if utils.DebugGlobal {
				log.Println("failed : keepalive")
			}

		}

	}

}

func NATTraversal(conn *net.UDPConn, peerAddr string, privateKey *ecdsa.PrivateKey) bool {
	if utils.DebugGlobal {
		fmt.Println("*** NATTraversal ***")
	}

	dst, err := net.ResolveUDPAddr("udp", peerAddr)
	if err != nil {
		fmt.Println("Error while resolving the peer address : ", err)
		return false
	}

	SendNatTraversalRequest(conn, dst, privateKey)

	return true
	// *** *** *** *** *** *** *** *** *** *** *** *** *** *** ***
}
