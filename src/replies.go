package src

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"encoding/binary"
	"fmt"
	"log"
	"net"
	"os"
	"protocoles-internet/utils"
	"strings"
	"time"
)

// une liste de peer disponible  à la connection

var ListPeerAvailable map[string]*utils.Peer = make(map[string]*utils.Peer)

func HandleRequest(conn *net.UDPConn, senderAddr net.Addr, data []byte, privateKey *ecdsa.PrivateKey) int {
	if utils.DebugAll || utils.DebugExecution {
		fmt.Println("*** HandleRequest ***")
		fmt.Println("Reception d'un message de :", senderAddr.String())
	}
	typemsg := data[4]
	id := binary.BigEndian.Uint32(data[0:4])
	length := binary.BigEndian.Uint16(data[5:7])

	peer, okConnect := utils.GetPeer(senderAddr.String())
	if okConnect {
		peer.ExpireTime = time.Now().Add(5 * time.Minute)
	}

	switch typemsg {
	case utils.PingRequest:
		return SendPingReply(conn, senderAddr, id)

	case utils.HelloRequest:
		return SendHelloReply(conn, senderAddr, data, privateKey)

	case utils.RootRequest:
		if !okConnect {
			return SendErrorReply(conn, senderAddr, id, "send helloReuqest first")
		} else {
			return SendRootReply(conn, senderAddr, id, privateKey)
		}

	case utils.DataRequest:
		if !okConnect {
			return SendErrorReply(conn, senderAddr, id, "send helloReuqest first")
		} else {
			var bufferNotEncrypted []byte = make([]byte, length+7)

			if peer.CryptoKey != nil {
				copy(bufferNotEncrypted, data[0:7])
				copy(bufferNotEncrypted[7:], utils.Decryption(data[7:], peer.CryptoKey))
				bufferNotEncrypted = bufferNotEncrypted[:7+length]

			} else {
				bufferNotEncrypted = data
			}
			return SendDatumReply(conn, senderAddr, id, bufferNotEncrypted, privateKey)
		}

	case utils.NatTraversalRequest:
		if !utils.OkIntermediary {
			return SendErrorReply(conn, senderAddr, id, "I never wanted to the intermediary in any NAT traversal !")
		}
		if !okConnect {
			return SendErrorReply(conn, senderAddr, id, "send helloReuqest first")

		} else {
			SendNatTraversalIntermediary(conn, senderAddr, data, privateKey)
			return 4
		}

	case utils.NatTraversalRequest2:
		if !okConnect {
			return SendErrorReply(conn, senderAddr, id, "send helloReuqest first")

		} else {
			SendNatTraversalReply(conn, id, data, senderAddr)
			return 5
		}

	case utils.SecretRequest:
		if !utils.OkConfi {
			return SendErrorReply(conn, senderAddr, id, "I never wanted to protect any of my exchange !")
		}

		if !okConnect {
			return SendErrorReply(conn, senderAddr, id, "send helloReuqest first")
		} else {
			return SendSecretReply(conn, senderAddr, data, id, privateKey)
		}

	case utils.ChatRequest:
		if !utils.OkMessage {
			return SendErrorReply(conn, senderAddr, id, "I never wanted to receive any message chat !")
		}
		if !okConnect {
			return SendErrorReply(conn, senderAddr, id, "send helloReuqest first")

		} else {
			return SendChatMsgReply(conn, senderAddr, id, data)
		}

	case utils.ChannelCreation, utils.ChannelMembers, utils.ChannelLeave, utils.ChannelMessage:
		if !utils.OkChannel {
			return SendErrorReply(conn, senderAddr, id, "I never wanted to interact with the channel part !")
		}
		if !okConnect {

			return SendErrorReply(conn, senderAddr, id, "send helloReuqest first")

		} else {
			return SendChannelReply(conn, id, data, senderAddr, privateKey)
		}
	case utils.ChannelFile:
		if !utils.OkChannel {
			return SendErrorReply(conn, senderAddr, id, "I never wanted to interact with the channel part !")
		}
		if !okConnect {
			return SendErrorReply(conn, senderAddr, id, "send helloReuqest first")
		} else {
			return SendDataChannelReply(conn, id, data, senderAddr, privateKey)
		}
	case utils.DownloadFinished:
		if !utils.OkChannel {
			return SendErrorReply(conn, senderAddr, id, "I never wanted to interact with the channel part !")
		}
		if !okConnect {
			return SendErrorReply(conn, senderAddr, id, "send helloReuqest first")
		} else {
			return SendDownloadFinishedReply(conn, id, data, senderAddr, privateKey)
		}
	default:
		SendErrorReply(conn, senderAddr, id, "Message type unknown")
		return int(typemsg)
	}
}

func SendPingReply(conn *net.UDPConn, senderAddr net.Addr, id uint32) int {
	if utils.DebugAll || utils.DebugExecution {
		log.Println("*** SendPingReply ***")
	}
	pingreply := utils.GetPing(id, true)
	n, err := conn.WriteTo(pingreply, senderAddr)
	if err != nil {
		log.Println(err)
		return -1
	}
	if utils.DebugAll {
		log.Println(" WriteTo len ", n)
	}
	return 0
}

func SendHelloReply(conn *net.UDPConn, senderAddr net.Addr, data []byte, privateKey *ecdsa.PrivateKey) int {
	if utils.DebugAll || utils.DebugExecution {
		fmt.Println("*** SendHelloReply ***")
	}
	id := binary.BigEndian.Uint32(data[0:4])
	length := binary.BigEndian.Uint16(data[5:7])

	if utils.DebugAll {
		log.Println("HandleRequest : helloRequest len(msg) = ", len(data))
	}

	// bitmap 4 byte + names qui doit etre au moins 1 byte du coups faut length >=5
	if len(data) != (7+int(length)+64) || length <= 4 {
		log.Println("data ", len(data), "length ", length)
		SendErrorReply(conn, senderAddr, binary.BigEndian.Uint32(data[0:4]), "bad length")
		return -1
	}

	sendername := data[7+4 : 7+length]

	key := GetCryptographickeys(string(sendername))
	if key == nil {
		fmt.Println("key nil", key)
		log.Println("Can't have key of Server")
		return -1
	}

	peerPublicKey := utils.ParsePublicKey(key)

	if !utils.VerifySignature(data[7+length:], peerPublicKey, data[:7+length]) {
		log.Println("(HandleRequest) HelloRequest : Signature not match")
		SendErrorReply(conn, senderAddr, binary.BigEndian.Uint32(data[0:4]), "signature not match")
		return -1
	}

	HelloReply := utils.GetHello(id, true, utils.Username, privateKey)
	n, err := conn.WriteTo(HelloReply, senderAddr)
	if err != nil {
		log.Println(err)
		return -1
	}

	if string(sendername) == utils.ServerName && fisrtHandshake {
		utils.OkHelloRequestServer <- true

	}

	if utils.DebugAll {
		log.Println("HandleRequest HELLOREPLY len(msg) send", n)
	}
	extensions := binary.BigEndian.Uint32(data[7:11])
	intermediary, crypto, message, channel := utils.GetExtensionsAutorized(uint32(extensions))

	_, ok := utils.GetPeer(senderAddr.String())

	if string(sendername) != utils.ServerName && !ok {
		newPeer :=
			&utils.Peer{
				Name:         string(sendername),
				Key:          peerPublicKey,
				Adresse:      senderAddr,
				Intermediary: intermediary,
				OkCrypto:     crypto,
				OkMessage:    message,
				OkChannel:    channel,
				CryptoKey:    nil,
				ExpireTime:   time.Now().Add(5 * time.Minute),
				Slidingw: &utils.SlidingW{
					FenetreSended: make(map[string]chan *utils.Reply),
					BufferToSend:  make(chan *utils.RequestS, 5000),
					BufferReceive: make(chan *utils.Datagramme, 5000),
				},
			}

		if !ok {
			go ThreadWrite(conn, newPeer)
		}
		utils.AddPeerConnected(newPeer)

	}

	return 1
}

func SendRootReply(conn *net.UDPConn, senderAddr net.Addr, id uint32, privateKey *ecdsa.PrivateKey) int {
	if utils.DebugAll || utils.DebugExecution {
		fmt.Println("*** SendRootReply ***")
	}

	fmt.Println("(Root Reply) SenderAddr : ", senderAddr.String())
	if senderAddr == nil {
		fmt.Println("PAS D4ADRESSE DE RETOUR!!!")
		return -1
	}

	hash := utils.GetHashOfNode(*utils.Root)
	if utils.DebugAll {
		fmt.Println("hash to reply", hash)
	}
	rootReply := utils.GetRoot(id, true, hash)

	if utils.DebugAll {
		fmt.Println("Hash envoyé : ", utils.GetHashOfNode(*utils.Root))
	}
	n, err := conn.WriteTo(utils.SignMessage(rootReply, privateKey), senderAddr)
	fmt.Println("rootReply send", rootReply[7:])
	if err != nil {
		fmt.Println("Erreur lors de l'envoie du write :", err)
		return -1
	}
	if utils.DebugAll {
		log.Println("HandleRequest ROOTREPLY len(msg) send ", n)
	}

	return n
}

func SendDatumReply(conn *net.UDPConn, senderAddr net.Addr, id uint32, data []byte, privateKey *ecdsa.PrivateKey) int {
	if utils.DebugAll || utils.DebugExecution {
		fmt.Println("*** SendDatumReply ***")
	}

	var DatumReply []byte
	peer := utils.FindPeer(senderAddr.String())

	if peer == nil {
		fmt.Println("Peer non trouve...")
		return -1
	}

	length := binary.BigEndian.Uint16(data[5:7])
	if length != 32 {
		log.Println("length recu ", length)
		SendErrorReply(conn, senderAddr, id, "bad length")
		return -1
	}

	if utils.DebugAll {
		fmt.Println("Hash demandé : ", data[7:39])
	}

	content := SearchHashFromMap(false, "", data[7:39])

	if content == nil {
		DatumReply = utils.SignMessage(utils.GetDatum2(binary.BigEndian.Uint32(data[0:4]), true, false, content, nil, peer.CryptoKey), privateKey)
		fmt.Println("Hash unknown !!!")
	} else {
		DatumReply = utils.GetDatum2(binary.BigEndian.Uint32(data[0:4]), true, true, content, nil, peer.CryptoKey)

		if utils.DebugAll {
			fmt.Println("Data id : ", binary.BigEndian.Uint32(DatumReply[0:4]))
			fmt.Println("code : ", DatumReply[4])
			fmt.Println("len : ", binary.BigEndian.Uint16(DatumReply[5:7]))
			fmt.Println("hash : ", DatumReply[7:39])
			fmt.Println("type de noeud : ", int(DatumReply[39]))
		}

		if len(DatumReply) > 40 {
			if utils.DebugAll {
				fmt.Println("value: ", DatumReply[40:binary.BigEndian.Uint16(DatumReply[5:7])])
			}
		}
	}

	n, err := conn.WriteTo(DatumReply, senderAddr)
	if utils.DebugAll {
		log.Println("HandleRequest DATUMREPLY len(msg) send", n)
	}
	if err != nil {
		log.Println(err)
		return -1
	}
	return n
}

func SendErrorReply(conn *net.UDPConn, senderAddr net.Addr, id uint32, msg string) int {
	if utils.DebugAll || utils.DebugExecution {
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

	if utils.DebugAll {
		log.Println("HandleRequest :ErrorReply n send ", n)
	}

	return n
}

func SendChatMsgReply(conn *net.UDPConn, senderAddr net.Addr, id uint32, data []byte) int {
	if utils.DebugAll || utils.DebugExecution {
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

	if utils.DebugAll {
		log.Println("Chat msg recv -> ", msgRecv)
	}

	l := len(peer.Chat)
	if l == 64 {
		peer.Chat = append(peer.Chat[1:], msgRecv)
	} else {
		peer.Chat = append(peer.Chat, msgRecv)
	}

	return SendPingReply(conn, senderAddr, id)

}

func SendNatTraversalIntermediary(conn *net.UDPConn, senderAddr net.Addr, data []byte, privateKey *ecdsa.PrivateKey) []byte {
	if utils.DebugAll || utils.DebugExecution {
		fmt.Println("*** SendNatTraversal ***")
	}

	// envoye de la requete à B
	length := binary.BigEndian.Uint16(data[5:7])

	if len(data) != 7+int(length)+64 || (length != 6 && length != 18) {
		SendErrorReply(conn, senderAddr, binary.BigEndian.Uint32(data[0:4]), "bad length")
		return nil
	}
	peer, _ := utils.GetPeer(senderAddr.String())

	if !utils.VerifySignature(data[7+length:], peer.Key, data[:7+length]) {
		SendErrorReply(conn, senderAddr, binary.BigEndian.Uint32(data[0:4]), "bad signature")
		return nil
	}

	// ipv4
	if length == 6 {

		peerAddrIP := data[7 : 7+(length-2)]
		ipv4 := net.IP(peerAddrIP)
		peerAddrPort := data[7+(length-2):]
		peerAddrPortStr := fmt.Sprintf("%d", binary.BigEndian.Uint16(peerAddrPort))

		peerAddr := fmt.Sprintf("%s:%s", ipv4.String(), peerAddrPortStr)
		peerAddrUDP, _ := net.ResolveUDPAddr("udp", peerAddr)

		_, connected := utils.GetPeer(peerAddr)
		if !connected {
			SendNatTraversalRequest(conn, peerAddrUDP, privateKey)
			if !handshake2(conn, peerAddrUDP, privateKey) {
				SendErrorReply(conn, senderAddr, binary.BigEndian.Uint32(data[0:4]), " can't connect with "+peerAddrUDP.String())
				return nil
			}

		}
		SendPingReply(conn, senderAddr, binary.BigEndian.Uint32(data[0:4]))

		getRequest := func() []byte {
			id := utils.GenereNewID()
			natTraversal := utils.GetNatTraversal(binary.BigEndian.Uint32(id), true, (peerAddrUDP.IP.To4() != nil), ipv4.String(), uint16(peerAddrUDP.Port))
			return utils.SignMessage(natTraversal, privateKey)
		}

		okreply := func(codeReply uint8) bool {
			return codeReply == 128
		}

		peer, _ := utils.GetPeer(peerAddrUDP.String())

		res, _ := SendRequest(conn, peerAddrUDP, peer.Key, okreply, getRequest)

		return res

	} else if length == 18 {

		peerAddrIP := data[7 : 7+(length-2)]
		ipv6 := net.IP(peerAddrIP)

		peerAddrPort := data[7+(length-2) : 7+length]
		peerAddrPortStr := fmt.Sprintf("%d", binary.BigEndian.Uint16(peerAddrPort))
		peerAddr := fmt.Sprintf("[%s]:%s", ipv6.String(), peerAddrPortStr)
		peerAddrUDP, _ := net.ResolveUDPAddr("udp", peerAddr)

		_, connected := utils.GetPeer(peerAddr)
		// send natravesalrq au serveur
		if !connected {
			SendNatTraversalRequest(conn, peerAddrUDP, privateKey)
			if !handshake2(conn, peerAddrUDP, privateKey) {
				SendErrorReply(conn, senderAddr, binary.BigEndian.Uint32(data[0:4]), " can't connect with "+peerAddrUDP.String())
				return nil
			}
		}

		SendPingReply(conn, senderAddr, binary.BigEndian.Uint32(data[0:4]))

		getRequest := func() []byte {
			id := utils.GenereNewID()
			natTraversal := utils.GetNatTraversal(binary.BigEndian.Uint32(id), true, (peerAddrUDP.IP.To16() != nil), ipv6.String(), uint16(peerAddrUDP.Port))
			return utils.SignMessage(natTraversal, privateKey)
		}

		okreply := func(codeReply uint8) bool {
			return codeReply == 128
		}
		peer, _ := utils.GetPeer(peerAddrUDP.String())

		res, _ := SendRequest(conn, peerAddrUDP, peer.Key, okreply, getRequest)

		return res

	} else {
		return nil
	}

}

func handshake2(conn *net.UDPConn, peerAddrUDP *net.UDPAddr, privateKey *ecdsa.PrivateKey) bool {
	RTT := utils.RTTi
	for {
		id := utils.GenereNewID()
		request := utils.GetHello(binary.BigEndian.Uint32(id), false, utils.Username, privateKey)
		key := fmt.Sprintf("%d:%s", binary.BigEndian.Uint32(id), peerAddrUDP.String())
		ChanRp := make(chan *utils.Datagramme)
		utils.MuFS.Lock()
		utils.FenetreSendedGlobal[key] = ChanRp
		utils.MuFS.Unlock()

		//l'envoi
		n, err := conn.WriteTo(request, peerAddrUDP)
		if err != nil {
			log.Println(err)
			return false
		}
		if utils.DebugAll {
			log.Println("send", n, "octets")
		}
		select {
		case rp := <-ChanRp:
			buffer := rp.Data
			length := binary.BigEndian.Uint16(buffer[5:7])

			if utils.DebugAll {
				muCount.Lock()
				countSendRequest--
				count := countSendRequest
				muCount.Unlock()
				log.Println("apres rp , count:", count)
			}

			fmt.Println("==>> Reception d'un HelloReply")
			// bitmap 4 byte + names qui doit etre au moins 1 byte du coups faut length >=5

			if len(buffer) != (7+int(length)+64) || length <= 4 {
				return false
			}
			signature := buffer[7+length:]

			sendername := buffer[7+4 : 7+length]

			key := GetCryptographickeys(string(sendername))
			if key == nil {
				fmt.Println("key nil", key)
				log.Println("Can't have key of Server")
				return false
			}

			destPublicKey := utils.ParsePublicKey(key)

			// Si la signature différent ignorée le message
			if !(utils.VerifySignature(signature, destPublicKey, buffer[:7+length])) {
				return false
			}

			extensions := binary.BigEndian.Uint32(buffer[7:11])
			intermediary, crypto, message, channel := utils.GetExtensionsAutorized(uint32(extensions))

			newPeer :=
				&utils.Peer{
					Name:         string(sendername),
					Key:          destPublicKey,
					Adresse:      peerAddrUDP,
					Intermediary: intermediary,
					OkCrypto:     crypto,
					OkMessage:    message,
					OkChannel:    channel,
					CryptoKey:    nil,
					ExpireTime:   time.Now().Add(5 * time.Minute),
					Slidingw: &utils.SlidingW{
						FenetreSended: make(map[string]chan *utils.Reply),
						BufferToSend:  make(chan *utils.RequestS, 5000),
						BufferReceive: make(chan *utils.Datagramme, 5000),
					},
				}
			utils.AddPeerConnected(newPeer)
			go ThreadWrite(conn, newPeer)
			go KeepAlive(conn, newPeer.Adresse.String())
			return true

		case <-time.After(time.Duration(RTT) * time.Second):
			if RTT >= utils.RTTseuil {
				log.Println("Reach RTT seuil retransmission failed")
				if utils.DebugAll {
					muCount.Lock()
					countSendRequest--
					count := countSendRequest
					muCount.Unlock()
					log.Println("apres rp , count:", count)
				}

				return false

			} else {
				RTT = RTT * 2
				continue

			}

		}
	}
}

func SendNatTraversalReply(conn *net.UDPConn, id uint32, data []byte, senderAddr net.Addr) {
	if utils.DebugAll || utils.DebugExecution {
		fmt.Println("*** SendNatTraversalReply ***")

		if utils.DebugAll {
			fmt.Println("id : ", binary.BigEndian.Uint32(data[0:4]))
			fmt.Println("type : ", data[4])
			fmt.Println("len : ", binary.BigEndian.Uint16(data[5:7]))
		}
	}

	length := binary.BigEndian.Uint16(data[5:7])

	if len(data) != 7+int(length)+64 || (length != 6 && length != 18) {
		SendErrorReply(conn, senderAddr, binary.BigEndian.Uint32(data[0:4]), "bad length")
		return
	}

	peer, _ := utils.GetPeer(senderAddr.String())
	if !utils.VerifySignature(data[7+length:], peer.Key, data[:7+length]) {
		SendErrorReply(conn, senderAddr, binary.BigEndian.Uint32(data[0:4]), "bad signature")
		return
	}

	// ipv4
	if length == 6 {

		peerAddrIP := data[7 : 7+(length-2)]
		ipv4 := net.IP(peerAddrIP)
		peerAddrPort := data[7+(length-2):]
		peerAddrPortStr := fmt.Sprintf("%d", binary.BigEndian.Uint16(peerAddrPort))

		peerAddr := fmt.Sprintf("%s:%s", ipv4.String(), peerAddrPortStr)
		fmt.Println(peerAddr)

		SendPingReply(conn, senderAddr, id)
		SendPingRequest(conn, peerAddr)

	} else if length == 18 {

		peerAddrIP := data[7 : 7+(length-2)]
		ipv6 := net.IP(peerAddrIP)
		peerAddrPort := data[7+(length-2) : 7+length]
		peerAddrPortStr := fmt.Sprintf("%d", binary.BigEndian.Uint16(peerAddrPort))
		peerAddr := fmt.Sprintf("[%s]:%s", ipv6.String(), peerAddrPortStr)
		SendPingReply(conn, senderAddr, id)
		SendPingRequest(conn, peerAddr)
	}

}

func SendSecretReply(conn *net.UDPConn, senderAddr net.Addr, data []byte, id uint32, privateKey *ecdsa.PrivateKey) int {
	if utils.DebugAll || utils.DebugExecution {
		fmt.Println("*** SendSecretReply ***")
	}

	if utils.DebugAll {
		fmt.Println("(secretReply) data reçu (donc secret signé)  ", data)
	}

	len := binary.BigEndian.Uint16(data[5:7])
	keyReconstructed, err := ecdh.P256().NewPublicKey(data[7 : 7+len])
	if err != nil {
		fmt.Println("Error while trying to reconstruct key : ", err)
		return -1
	}
	if utils.DebugAll {
		fmt.Println("Cle crypto reçu : ", keyReconstructed)
		fmt.Println("Ma cle crypto envoyé : ", utils.CryptoKeys.PublicKeyCrypto)
	}

	peer, ok := utils.GetPeer(senderAddr.String())
	if !ok {
		log.Println("peer n'existe pas dans sendSecretReply")
	}
	peer.CryptoKey = keyReconstructed

	secretReply := utils.GetSecret(id, true, utils.CryptoKeys.PublicKeyCrypto)

	n, err := conn.WriteTo(secretReply, senderAddr)
	if err != nil {
		fmt.Println("Error while trying to send secret reply : ", err)
		return -1
	}

	return n
}

func SendDownloadFinishedReply(conn *net.UDPConn, id uint32, data []byte, destAddr net.Addr, privateKey *ecdsa.PrivateKey) int {
	if utils.DebugAll || utils.DebugExecution {
		fmt.Println("*** DownloadFinishedReply ***")
	}

	body := data[7:]
	tmp := strings.Split(string(body), "\n")

	hash := tmp[1]
	if utils.DebugAll {
		fmt.Println("hash : ", hash)
	}

	peer := utils.FindPeer(destAddr.String())
	if utils.DownloadFollowCount[hash] == nil {
		utils.DownloadFollowCount[hash] = make(map[string]bool)
	}

	if utils.DownloadFollowCount[hash][peer.Name] {
		return 0
	}

	utils.DownloadFollowCount[hash][peer.Name] = true
	if utils.FollowUpDownload[hash] > 0 {
		utils.FollowUpDownload[hash]--
	}

	if utils.FollowUpDownload[hash] == 0 {
		// On peut supprimer le fichier du dossier upload-channel
		// On obtient le nom du fichier avec GetNameEntry

		entries := make(map[string]([]byte))
		GetEntries2(entries, utils.ChannelTree[hash])
		fileName := ""
		for name, _ := range entries {
			// Normalement, c'est qu'une entries mais vu que map, besoin de faire cette boucle
			fileName = string(entries[name])
		}

		path := "./upload-channel/" + fileName
		err := os.Remove(path)
		if err != nil {
			fmt.Println("Erreur lors de la suppression du fichier : ", err)
		}

		// On nettoie quand même les structures map
		delete(utils.ChannelTree, hash)
		delete(utils.DownloadFollowCount, hash)
		delete(utils.FollowUpDownload, hash)
	}

	SendPingReply(conn, destAddr, id)
	return 0
}

func SendDataChannelReply(conn *net.UDPConn, id uint32, data []byte, destAddr net.Addr, privateKey *ecdsa.PrivateKey) int {
	if utils.DebugAll || utils.DebugExecution {
		fmt.Println("*** DataChannelReply ***")
	}
	body := data[7:]

	tmp := strings.Split(string(body), "\n")

	nameChannel := tmp[0]
	hash := []byte(tmp[1])

	peerSender := utils.FindPeer(destAddr.String())

	channel := FindChannelByName(nameChannel)
	if !ContainsSlice([]string{destAddr.String()}, channel.Creator) {
		fmt.Println("hash demandé du fichier (premiere etape) : ", hash)

		DownloadAll(hash, "Downloads/Channels/"+nameChannel, nameChannel, peerSender)
		SendDownloadFinished(utils.ConnCommu, peerSender.Adresse, nameChannel, hash, privateKey)

	} else {
		// Nous sommes le creator du channel !!
		path := DownloadAll(hash, "Downloads/Channels/"+nameChannel, nameChannel, peerSender)
		SendDownloadFinished(utils.ConnCommu, peerSender.Adresse, nameChannel, hash, privateKey)

		// construction de l'arbre channeltree qui sera supprimer quand on aura reçu le bon nombre de finisheddownloading
		node := CreateTree([]string{path})
		hashNode := utils.GetHashOfNode(*node)

		utils.ChannelTree[string(hashNode)] = node
		InitArbreMap(true, channel.Name)

		addr, _ := net.ResolveUDPAddr("udp", peerSender.Adresse.String())

		SendDataChannel(utils.ConnCommu, nameChannel, hashNode, true, addr)
	}

	return 0
}

func SendChannelReply(conn *net.UDPConn, id uint32, data []byte, destAddr net.Addr, privateKey *ecdsa.PrivateKey) int {
	if utils.DebugAll || utils.DebugExecution {
		fmt.Println("*** ChannelReply ***")
	}

	length := binary.BigEndian.Uint16(data[5:7])
	body := data[7:]

	fmt.Println("body szie : ", len(body))

	peerSender := utils.FindPeer(destAddr.String())
	if utils.DebugAll {
		fmt.Println("REQUETE CHANNEL RECU DE : ", peerSender.Name)
	}

	switch data[4] {
	case utils.ChannelCreation: // XXX
		if utils.DebugAll {
			fmt.Println("ChannelCreation : donc ajout dans notre liste")
		}
		nameChannel := string(body[:length])

		newChannel := &utils.Channel{
			Name:    nameChannel,
			Creator: GetPeerAdresses(peerSender.Name),
			Peers:   []net.Addr{},
			Chat:    []string{},
		}

		utils.Channels = append(utils.Channels, newChannel)

	case utils.ChannelMembers: // XXX
		if utils.DebugAll {
			fmt.Println("ChannelMembers : donc +size(channelMembers) peer dans le channel")
		}

		body := data[7 : len(data)-64]
		tmp := strings.Split(string(body), "\n")
		fmt.Println("le tableau de membres recu apres slit", tmp)
		nameChannel := tmp[0]

		fmt.Println("nameChannel : ", string(nameChannel))

		var channelMembers []net.Addr = nil
		for _, item := range tmp[1:] {
			item = strings.TrimSpace(item)
			if len(item) == 0 {
				continue
			}
			addrStr := string(item)
			fmt.Printf("RAW MEMBER STRING = [%q]\n", addrStr)

			addr, err := net.ResolveUDPAddr("udp", addrStr)
			if err != nil {
				fmt.Println("ERREUR ARRIVE : ", err)
				return -1
			}

			channelMembers = append(channelMembers, addr)
			for _, addrPeer := range GetPeerAdresses(utils.Username) {
				if addrPeer == addrStr {
					fmt.Println("JE SUIS UN NOUVEAU MEMBER")
				}
			}
		}

		AddPeerIntoChannel(nameChannel, channelMembers)

	case utils.ChannelLeave: /// XXX
		if utils.DebugAll {
			fmt.Println("ChannelLeave: donc -1 peer dans le channel(TU ES LE PROPRIO)")
		}
		// Donc reception par le proprio qui doit refaire un channelMembers
		// donc on le supprime de notre liste et on renvoie la liste des membres sans cette personne
		nameChannel := string(body[:length])

		RemovePeerFromChannel(nameChannel, destAddr)
		channel := FindChannelByName(nameChannel)
		SendMembersChannel(conn, channel, privateKey)

		msgLeave := fmt.Sprintf("%s a quitte le channel", peerSender.Name)
		SendMessageChannel(conn, nameChannel, []byte(msgLeave), true, privateKey)

	case utils.ChannelMessage: //XXX
		if utils.DebugAll {
			fmt.Println("ChannelMessage")
		}

		body := data[7 : len(data)-64]

		if peerSender.CryptoKey != nil {
			body = utils.Decryption(body, peerSender.CryptoKey)
		}
		body = body[0:length]
		tmp := strings.Split(string(body), "\n")

		if len(tmp) < 2 {
			fmt.Println("Echec lors de la recuperation du texte du message")
			fmt.Println("Voici le body : ", body)
			return -1
		}
		nameChannel := tmp[0]

		if len(tmp[1]) < 1 {
			fmt.Println("Pas de message channel")
			return -1
		}
		msgRecv := tmp[1]
		fmt.Println("len(msgRecv) : ", len(msgRecv))
		fmt.Println("(replyChannel) msgRecv avant decryption : ", msgRecv)

		channel := FindChannelByName(nameChannel)
		fmt.Println("channelName :", channel.Name)

		fmt.Println("(ReplyChannel) msgRecv apres decryption : ", msgRecv)

		if ContainsSlice([]string{peerSender.Adresse.String()}, channel.Creator) {
			if len(channel.Chat) <= 79 {
				channel.Chat = append(channel.Chat, msgRecv)
			} else {
				channel.Chat = append(channel.Chat[1:], msgRecv)
			}
		} else {
			SendMessageChannel(conn, nameChannel, []byte(msgRecv), true, privateKey)
		}

	default:
		fmt.Println("BIG ERREUR !!!")
		return -1
	}

	SendPingReply(conn, destAddr, id)
	return 0
}
