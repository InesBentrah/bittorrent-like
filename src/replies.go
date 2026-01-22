package src

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"encoding/binary"
	"fmt"
	"log"
	"net"
	"protocoles-internet/utils"
	"strings"
	"time"
)

func HandleRequest(conn *net.UDPConn, senderAddr net.Addr, data []byte, privateKey *ecdsa.PrivateKey) int {
	if utils.DebugGlobal {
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

		//HelloRquest
	case utils.HelloRequest:

		return SendHelloReply(conn, senderAddr, data, privateKey)

	//RootRequest
	case utils.RootRequest:
		if !okConnect {
			return SendErrorReply(conn, senderAddr, id, "send helloReuqest first")
		} else {
			return SendRootReply(conn, senderAddr, id, privateKey)
		}
	// DatumRequest
	case utils.DataRequest:
		if !okConnect {
			return SendErrorReply(conn, senderAddr, id, "send helloReuqest first")
		} else {
			var bufferNotEncrypted []byte = make([]byte, length+7)

			if peer.CryptoKey != nil {
				copy(bufferNotEncrypted, data[0:7])
				copy(bufferNotEncrypted[7:], utils.Decryption(data[7:], peer.CryptoKey))
				bufferNotEncrypted = bufferNotEncrypted[:7+length]

				fmt.Println("body after decryption : ", bufferNotEncrypted[7:])
			} else {
				bufferNotEncrypted = data
				fmt.Println("body without decryption : ", bufferNotEncrypted[7:])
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
	case utils.ChannelCreation, utils.ChannelMembers, utils.ChannelLeave, utils.ChannelMessage, utils.ChannelFile:
		fmt.Println("Interaction channel (on recoit un type de requet channel) !!!")
		if !utils.OkChannel {
			return SendErrorReply(conn, senderAddr, id, "I never wanted to interact with the channel part !")
		}
		if !okConnect {

			return SendErrorReply(conn, senderAddr, id, "send helloReuqest first")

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

	// GetPublicKey of sender
	// verify signature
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

	if utils.DebugGlobal {
		log.Println("HandleRequest HELLOREPLY len(msg) send", n)
	}

	extensions := binary.BigEndian.Uint32(data[7:11])
	intermediary, crypto, message, channel := utils.GetExtensionsAutorized(uint32(extensions))
	fmt.Println("(SendHelloReply)intermediary", intermediary, "crypto", crypto, "message", message, "channel", channel)

	_, ok := utils.GetPeer(senderAddr.String())
	if string(sendername) != utils.ServerName && !ok {
		newPeer :=
			&utils.Peer{
				Name:         string(sendername),
				Key:          peerPublicKey,
				Adresse:      senderAddr,
				Intermediary: true,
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
	if utils.DebugGlobal {
		fmt.Println("*** SendRootReply ***")
	}

	fmt.Println("(Root Reply) SenderAddr : ", senderAddr.String())
	if senderAddr == nil {
		fmt.Println("PAS D4ADRESSE DE RETOUR!!!")
		return -1
	}

	hash := utils.GetHashOfNode(*utils.Root)
	if utils.DebugGlobal {
		fmt.Println("hash to reply", hash)
	}
	rootReply := utils.GetRoot(id, true, hash)

	if utils.DebugGlobal {
		fmt.Println("Hash envoyé : ", utils.GetHashOfNode(*utils.Root))
	}
	n, err := conn.WriteTo(utils.SignMessage(rootReply, privateKey), senderAddr)
	fmt.Println("rootReply send", rootReply[7:])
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
	if utils.DebugGlobal {
		fmt.Println("*** SendDatumReply ***")
	}
	//var reponse string

	var DatumReply []byte
	peer := utils.FindPeer(senderAddr.String())

	if peer == nil {
		fmt.Println("Peer non trouve...")
		return -1
	}

	length := binary.BigEndian.Uint16(data[5:7])
	if length != 32 {
		SendErrorReply(conn, senderAddr, id, "bad length")
		return -1
	}

	if utils.DebugGlobal {
		fmt.Println("Hash demandé : ", data[7:39])

	}
	fmt.Println("Hash demandé : ", data[7:39])

	//node, ty := SearchFromHash(utils.Root, data[7:39], peer)

	content := SearchHashFromMap(data[7:39])
	//log.Println("return node type", node.Type)

	if content == nil {
		DatumReply = utils.SignMessage(utils.GetDatum2(binary.BigEndian.Uint32(data[0:4]), true, false, content, nil, false, peer.CryptoKey), privateKey)
		fmt.Println("Hash unknown !!!")
	} else {
		DatumReply = utils.GetDatum2(binary.BigEndian.Uint32(data[0:4]), true, true, content, nil, false, peer.CryptoKey)

		if utils.DebugGlobal {
			fmt.Println("Data id : ", binary.BigEndian.Uint32(DatumReply[0:4]))
			fmt.Println("code : ", DatumReply[4])
			fmt.Println("len : ", binary.BigEndian.Uint16(DatumReply[5:7]))
			fmt.Println("hash : ", DatumReply[7:39])
			fmt.Println("type de noeud : ", int(DatumReply[39]))
		}

		if len(DatumReply) > 40 {
			if utils.DebugGlobal {
				fmt.Println("value: ", DatumReply[40:binary.BigEndian.Uint16(DatumReply[5:7])])

			}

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

	return SendPingReply(conn, senderAddr, id)

}

func SendNatTraversalIntermediary(conn *net.UDPConn, senderAddr net.Addr, data []byte, privateKey *ecdsa.PrivateKey) []byte {
	if utils.DebugGlobal {
		fmt.Println("*** SendNatTraversal ***")
	}

	SendPingReply(conn, senderAddr, binary.BigEndian.Uint32(data[0:4]))

	// envoye de la requete à B
	length := binary.BigEndian.Uint16(data[5:7])

	if len(data) != 7+int(length)+64 || (length != 6 && length != 18) {
		SendErrorReply(conn, senderAddr, binary.BigEndian.Uint32(data[0:4]), "bad length")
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

		getRequest := func() []byte {

			id := utils.GenereNewID()
			natTraversal := utils.GetNatTraversal(binary.BigEndian.Uint32(id), true, (peerAddrUDP.IP.To4() != nil), ipv4.String(), uint16(peerAddrUDP.Port))
			return natTraversal
		}

		okreply := func(codeReply uint8) bool {
			return codeReply == 128
		}

		res, _ := SendRequest(conn, peerAddrUDP, utils.FindPeer(peerAddr).Key, okreply, getRequest)

		return res

	} else if length == 18 {

		peerAddrIP := data[7 : 7+(length-2)]
		ipv6 := net.IP(peerAddrIP)
		peerAddrPort := data[7+(length-2) : 7+length]
		peerAddrPortStr := fmt.Sprintf("%d", binary.BigEndian.Uint16(peerAddrPort))
		peerAddr := fmt.Sprintf("[%s]:%s", ipv6.String(), peerAddrPortStr)
		peerAddrUDP, _ := net.ResolveUDPAddr("udp", peerAddr)

		getRequest := func() []byte {

			id := utils.GenereNewID()
			natTraversal := utils.GetNatTraversal(binary.BigEndian.Uint32(id), true, (peerAddrUDP.IP.To16() != nil), ipv6.String(), uint16(peerAddrUDP.Port))
			return natTraversal
		}

		okreply := func(codeReply uint8) bool {
			return codeReply == 128
		}

		res, _ := SendRequest(conn, peerAddrUDP, utils.FindPeer(peerAddr).Key, okreply, getRequest)

		return res

	} else {
		return nil
	}

}

func SendNatTraversalReply(conn *net.UDPConn, id uint32, data []byte, senderAddr net.Addr) {
	if utils.DebugGlobal {
		fmt.Println("*** SendNatTraversalReply ***")
		fmt.Println("id : ", binary.BigEndian.Uint32(data[0:4]))
		fmt.Println("type : ", data[4])
		fmt.Println("len : ", binary.BigEndian.Uint16(data[5:7]))
	}

	length := binary.BigEndian.Uint16(data[5:7])

	if len(data) != 7+int(length)+64 || (length != 6 && length != 18) {
		SendErrorReply(conn, senderAddr, binary.BigEndian.Uint32(data[0:4]), "bad length")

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
	if utils.DebugGlobal {
		fmt.Println("*** SendSecretReply ***")
	}

	fmt.Println("(secretReply) data reçu (donc secret signé)  ", data)

	len := binary.BigEndian.Uint16(data[5:7])
	keyReconstructed, err := ecdh.P256().NewPublicKey(data[7 : 7+len])
	if err != nil {
		fmt.Println("Error while trying to reconstruct key : ", err)
		return -1
	}
	fmt.Println("Cle crypto reçu : ", keyReconstructed)
	fmt.Println(" Ma cle crypto envoyé : ", utils.CryptoKeys.PublicKeyCrypto)

	peer, ok := utils.GetPeer(senderAddr.String())
	if !ok {
		log.Println("peer n'existe pas dans sendSecretReply")
	}
	peer.CryptoKey = keyReconstructed

	secretReply := utils.GetSecret(id, true, utils.CryptoKeys.PublicKeyCrypto)
	fmt.Println("msg signé (secret) : ", secretReply)

	n, err := conn.WriteTo(secretReply, senderAddr)
	if err != nil {
		fmt.Println("Error while trying to send secret reply : ", err)
		return -1
	}

	return n
}

func SendChannelReply(conn *net.UDPConn, id uint32, data []byte, destAddr net.Addr, privateKey *ecdsa.PrivateKey) int {
	fmt.Println("*** ChannelReply ***")

	length := binary.BigEndian.Uint16(data[5:7])
	nameAndMembers := string(data[7 : 7+length])

	tmp := strings.Split(nameAndMembers, "\n")
	nameChannel := tmp[0]

	fmt.Println("nameChannel : ", nameChannel)

	var channelMembers []net.Addr = nil
	for _, item := range tmp[1:] {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		fmt.Printf("RAW MEMBER STRING = [%q]\n", item)
		addr, err := net.ResolveUDPAddr("udp", item)
		if err != nil {
			fmt.Println("Error while trying to resolve UDP address : ", err)
		}
		channelMembers = append(channelMembers, addr)
	}

	peer := utils.FindPeer(destAddr.String())
	fmt.Println("REQUETE CHANNEL RECU DE : ", peer.Name)

	switch data[4] {
	case utils.ChannelCreation: // XXX
		fmt.Println("ChannelCreation : donc ajout dans notre liste")

		newChannel := &utils.Channel{
			Name:    nameChannel,
			Creator: GetPeerAdresses(peer.Name),
			Peers:   channelMembers,
			Chat:    []string{}, // on fait le choix que les nouveau arrivant ne voit pas les echanges precedents
		}

		utils.Channels = append(utils.Channels, newChannel)

	case utils.ChannelMembers: // XXX
		fmt.Println("ChannelMembers : donc +size(channelMembers) peer dans le channel")
		// Action de l'owner toujours
		fmt.Println("Personnes qui doivent être ajouté dans le channel : ", channelMembers)

		channel := FindChannelByName(nameChannel)
		if channel == nil {
			fmt.Println("JE VAIS TOUT CASSER LA!")
		}
		fmt.Println("Avant les ajout dans le channel : ", len(channel.Peers))
		AddPeerFromChannel(nameChannel, channelMembers)
		fmt.Println("Apres appel de add peer : ", len(channel.Peers))

	case utils.ChannelLeave: /// XXX
		fmt.Println("ChannelLeave: donc -1 peer dans le channel(TU ES LE PROPRIO)")
		// Donc reception par le proprio qui doit refaire un channelMembers
		// donc on le supprime de notre liste et on renvoie la liste des membres sans cette personne
		RemovePeerFromChannel(nameChannel, destAddr)
		channel := FindChannelByName(nameChannel)
		SendMembersChannel(conn, channel, privateKey)

		msgLeave := fmt.Sprintf("%s a quitte le channel", peer.Name)
		SendMessageChannel(conn, nameChannel, msgLeave, true, privateKey)

	case utils.ChannelMessage: //XXX
		fmt.Println("ChannelMessage")
		channel := FindChannelByName(nameChannel)

		msgRecv := string(data[7 : 7+length])
		if peer.CryptoKey != nil {
			msgRecv = string(utils.Decryption(data[7:7+length], peer.CryptoKey))
		}

		fmt.Println("peerName : ", peer.Name)
		if !ContainsSlice([]string{peer.Name}, channel.Creator) {
			if len(channel.Chat) <= 79 {
				channel.Chat = append(channel.Chat, msgRecv)
			} else {
				channel.Chat = append(channel.Chat[1:], msgRecv)
			}
		} else {
			SendMessageChannel(conn, nameChannel, string(msgRecv), true, privateKey)
		}

	case utils.ChannelFile:
		fmt.Println("ChannelFile")
		channel := FindChannelByName(nameChannel)

		if !ContainsSlice([]string{peer.Name}, channel.Creator) {
			DownloadAll(data[7:39], "Downloads/Channels/"+nameChannel, peer)
		} else {
			path := DownloadAll(data[7:39], "Downloads/Channels/"+nameChannel, peer)
			node := CreateTree([]string{path})

			addr, _ := net.ResolveUDPAddr("udp", peer.Adresse.String())

			SendDataChannel(utils.ConnCommu, nameChannel, node.Content, true, utils.PrivateKey, addr)
		}
	default:
		fmt.Println("BIG ERREUR !!!")
		return -1
	}
	SendPingReply(conn, destAddr, id)
	return 0
}
