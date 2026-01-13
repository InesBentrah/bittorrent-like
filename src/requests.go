package src

import (
	"bytes"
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

func SendRequest(conn *net.UDPConn, destAddr *net.UDPAddr, destPublicKey *ecdsa.PublicKey, okreply func(uint8) bool, getrequest func() []byte) ([]byte, int) {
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
	request := getrequest()

	id := binary.BigEndian.Uint32(request[:4])

	idstr := fmt.Sprintf("%d", id)
	key := idstr + ":" + destAddr.String()
	ReplyCh := make(chan utils.Datagramme)
	utils.MuFS.Lock()
	utils.FenetreSended[key] = ReplyCh
	utils.MuFS.Unlock()

	peer, okConnect := utils.GetPeer(destAddr.String())
	if okConnect {
		peer.ExpireTime = time.Now().Add(5 * time.Minute)
	}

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
				// supprimer l'ancien channel de reponse
				utils.MuFS.Lock()
				delete(utils.FenetreSended, key)
				utils.MuFS.Unlock()

				// regenerer un autre id

				request = getrequest()

				id := binary.BigEndian.Uint32(request[:4])

				idstr = fmt.Sprintf("%d", id)
				key = idstr + ":" + destAddr.String()
				ReplyCh = make(chan utils.Datagramme)
				utils.MuFS.Lock()
				utils.FenetreSended[key] = ReplyCh
				utils.MuFS.Unlock()

				fmt.Println("retransmission ")
				continue
			}

		}

		idReply := binary.BigEndian.Uint32(buffer[0:4])
		idRq := binary.BigEndian.Uint32(request[0:4])
		typemsg := buffer[4]
		length := binary.BigEndian.Uint16(buffer[5:7])
		switch typemsg {
		// if HelloReply
		case utils.HelloReply, utils.RootReply, utils.NatTraversalRequest2,
			utils.NoDataReply:
			log.Println("==>> Reception d'un HelloReply / RootReply / NatTraversalRequest2 / NoDataReply")
			log.Println(" SendRequest : typemsg", typemsg)

			if utils.DebugGlobal {
				fmt.Println("==>> Reception d'un HelloReply / RootReply / NatTraversalRequest2 / NoDataReply")
				fmt.Println(" SendRequest : id recu", idReply)
				fmt.Println(" SendRequest : id envoyé", idRq)
				fmt.Println(" SendRequest : len msg", length)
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
			log.Println("==>> Reception d'un PingReply ")
			return buffer, len(buffer)

		case utils.DataReply:
			log.Println("==>> Reception d'un DataReply")
			log.Println("len(buffer)", len(buffer), "length donné ", length)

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
			log.Println("==>> Reception d'un ErrorReply")
			log.Println("Message Error", buffer[7+length:])

			return nil, -1

		case utils.ChannelCreation, utils.ChannelJoin, utils.ChannelLeave, utils.ChannelExpulsion, utils.ChannelMessage:
			fmt.Println("==>> Reception d'un ChannelCreation / ChannelJoin / ChannelLeave / ChannelExpulsion")
			if !(utils.VerifySignature(buffer[7+length:], destPublicKey, buffer[:7+length])) {
				if utils.DebugGlobal {
					log.Println("PAS LA BONNE SIGNATURE !!!!!!")
				}
				SendErrorReply(conn, destAddr, idReply, "bad Signature")
			}

			nameChannel := string(buffer[7 : 7+length])
			peer := utils.FindPeer(destAddr.String())
			if PeerIsInChannel(nameChannel, peer.Name, []string{peer.Adresse}) == -1 {
				fmt.Println("Peer isn't even in the channel ??!?")
				return nil, -1
			}

			return buffer, len(buffer)

		case utils.ChannelFile:
			return buffer, len(buffer)

		default:
			log.Println("==>> Reception d'un TypeMsg unknown")
			SendErrorReply(conn, destAddr, idReply, "TypeMsg unknown")
			return nil, -1
		}

	}

}
func SendHelloRequest(con *net.UDPConn, destname string, destAddr string, destPublicKey *ecdsa.PublicKey, privateKey *ecdsa.PrivateKey) []byte {
	log.Println("*** SEND HELLOREQUEST ***")

	destAddrUDP, err := net.ResolveUDPAddr("udp", destAddr)
	if err != nil {
		log.Println("netResolveUDPAddr", err)
		return nil
	}

	getRequest := func() []byte {
		id := utils.GenereNewID()
		helloRq := utils.GetHello(binary.BigEndian.Uint32(id), false, utils.Username, privateKey)
		return helloRq
	}

	okreply := func(codeReply uint8) bool {
		return codeReply == utils.HelloReply
	}
	// faire la queue
	OkSend <- true
	data, _ := SendRequest(con, destAddrUDP, destPublicKey, okreply, getRequest)
	<-OkSend
	return data

}

func SendPingRequest(conn *net.UDPConn, destAddr string) []byte {
	log.Println("*** SEND PINGREQUEST ***")

	destAddrUDP, err := net.ResolveUDPAddr("udp", destAddr)
	if err != nil {
		log.Println("netResolveUDPAddr", err)
		return nil
	}
	getRequest := func() []byte {

		id := utils.GenereNewID()
		pingRq := utils.GetPing(binary.BigEndian.Uint32(id), false)
		return pingRq
	}
	okreply := func(codeReply uint8) bool {
		return codeReply == utils.PingReply
	}

	OkSend <- true
	data, _ := SendRequest(conn, destAddrUDP, nil, okreply, getRequest)
	<-OkSend
	return data
}

func SendRootRequest(conn *net.UDPConn, destAddr string, destPublicKey *ecdsa.PublicKey) ([]byte, int) {
	log.Println("*** SendRootRequest ***")

	destAddrUDP, err := net.ResolveUDPAddr("udp", destAddr)
	if err != nil {
		log.Println("Error netResolveUDPAddr", err)
		return []byte{0}, -1
	}

	getRequest := func() []byte {

		id := utils.GenereNewID()
		RootRq := utils.GetRoot(binary.BigEndian.Uint32(id), false, nil)
		return RootRq
	}
	okreply := func(codeReply uint8) bool {
		return codeReply == utils.RootReply
	}

	OkSend <- true
	data, n := SendRequest(conn, destAddrUDP, destPublicKey, okreply, getRequest)
	<-OkSend
	return data, n
}

func SendDatumRequest(conn *net.UDPConn, destAddr string, hash []byte, destPublicKey *ecdsa.PublicKey) ([]byte, int) {
	log.Println("*** SendDatumRequest ***")

	destAddrUDP, err := net.ResolveUDPAddr("udp", destAddr)
	if err != nil {
		log.Println("netResolveUDPAddr", err)
		return nil, -1
	}
	okreply := func(codeReply uint8) bool {
		return codeReply == 132 || codeReply == 133
	}

	peer := utils.FindPeer(destAddr)
	if peer == nil {
		return nil, -1
	} else {
		getRequest := func() []byte {
			id := utils.GenereNewID()
			DatumRq := utils.GetDatum(binary.BigEndian.Uint32(id), false, false, utils.Node{}, hash, peer.CryptoKey)
			return DatumRq
		}
		OkSend <- true
		data, x := SendRequest(conn, destAddrUDP, destPublicKey, okreply, getRequest)
		<-OkSend
		return data, x
	}

}

func SendNatTraversalRequest(conn *net.UDPConn, peerAddr net.Addr, privateKey *ecdsa.PrivateKey) []byte {
	log.Println("*** SendNatTraversalRequest ***")

	okreply := func(codeReply uint8) bool {
		return codeReply == 128
	}

	serverUDPAddr, _ := net.ResolveUDPAddr("udp", utils.AddrServeur.String())

	getRequest := func() []byte {
		id := utils.GenereNewID()
		natTraversal := utils.GetNatTraversal(binary.BigEndian.Uint32(id), false, (peerAddr.(*net.UDPAddr).IP.To4() != nil), peerAddr.(*net.UDPAddr).IP.String(), uint16(peerAddr.(*net.UDPAddr).Port))
		return utils.SignMessage(natTraversal, privateKey)
	}
	OkSend <- true
	data, _ := SendRequest(conn, serverUDPAddr, nil, okreply, getRequest)
	<-OkSend
	return data
}

func SendSecretRequest(conn *net.UDPConn, senderAddr net.Addr) int {
	log.Println("*** SendSecretRequest ***")

	getRequest := func() []byte {
		id := utils.GenereNewID()
		secret := utils.GetSecret(binary.BigEndian.Uint32(id), false, utils.CryptoKeys.PublicKeyCrypto)
		return secret
	}
	dstAddrUDP, _ := net.ResolveUDPAddr("udp", senderAddr.String())

	okreply := func(codeReply uint8) bool {
		return codeReply == 7
	}

	OkSend <- true
	_, n := SendRequest(conn, dstAddrUDP, utils.FindPeer(senderAddr.String()).Key, okreply, getRequest)
	<-OkSend
	return n
}

// Function returns -1 if error else the code of typeRequest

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

	getRequest := func() []byte {
		buf := make([]byte, len(message)+len(utils.Username)+3)
		copy(buf, append([]byte(utils.Username+" : "), message...))

		if peer.CryptoKey == nil {
			fmt.Println("CryptoKey nul...Impossible de continuer")
			return nil
		}

		rq := utils.GetChatMsg(binary.BigEndian.Uint32(id), []byte(message), peer.CryptoKey, false, privateKey, utils.CryptoKeys.PublicKeyCrypto)
		return rq
	}
	okreply := func(codeReply uint8) bool {
		return codeReply == utils.PingReply
	}
	// faire la queue
	OkSend <- true
	data, _ := SendRequest(conn, destAddrUDP, nil, okreply, getRequest)
	<-OkSend

	if len(peer.Chat) <= 59 {
		peer.Chat = append(peer.Chat, message)
		utils.AddPeerConnected(peer)
	} else {
		peer.Chat = append(peer.Chat[1:], message)
		utils.AddPeerConnected(peer)
	}

	return data

}

func SendCreateChannel(conn *net.UDPConn, channelName string, privateKey *ecdsa.PrivateKey) []byte {
	if utils.DebugGlobal {
		fmt.Println("*** CreateChannelRequest ***")
	}

	id := utils.GenereNewID()
	getRequest := func() []byte {
		rq := utils.GetChannel(binary.BigEndian.Uint32(id), false, true, channelName, utils.Username, privateKey)
		return rq
	}

	okreply := func(codeReply uint8) bool {
		return codeReply == utils.PingReply
	}

	channel := FindChannelByName(channelName)
	data := []byte{}
	for i := 0; i < len(channel.Peers); i += 1 {
		netAddr, err := net.ResolveUDPAddr("udp", channel.Peers[i].Adresse)
		if err != nil {
			fmt.Println("Problème lors de la creation de la socket")
			return nil
		}

		OkSend <- true
		data, _ = SendRequest(conn, netAddr, channel.Peers[i].Key, okreply, getRequest)
		<-OkSend
	}

	return data
}

func SendExpulsionChannel(conn *net.UDPConn, channelName string, peerExpulsed string, privateKey *ecdsa.PrivateKey) []byte {

	id := utils.GenereNewID()
	getRequest := func() []byte {
		rq := utils.GetChannel(binary.BigEndian.Uint32(id), false, false, channelName, peerExpulsed, privateKey)
		return rq
	}
	okreply := func(codeReply uint8) bool {
		return codeReply == utils.PingReply
	}

	channel := FindChannelByName(channelName)
	data := []byte{}
	for i := 0; i < len(channel.Peers); i += 1 {
		netAddr, err := net.ResolveUDPAddr("udp", channel.Peers[i].Adresse)
		if err != nil {
			fmt.Println("Problème lors de la creation de la socket")
			return nil
		}
		OkSend <- true
		data, _ = SendRequest(conn, netAddr, channel.Peers[i].Key, okreply, getRequest)
		<-OkSend
	}

	return data
}

func SendJoinChannel(conn *net.UDPConn, channelName string, peerAdded string, privateKey *ecdsa.PrivateKey) []byte {
	if utils.DebugGlobal {
		fmt.Println("*** JoinChannelRequest ***")
	}

	id := utils.GenereNewID()
	getRequest := func() []byte {
		rq := utils.GetChannel(binary.BigEndian.Uint32(id), true, true, channelName, peerAdded, privateKey)
		return rq
	}
	okreply := func(codeReply uint8) bool {
		return codeReply == utils.PingReply
	}

	channel := FindChannelByName(channelName)
	data := []byte{}
	for i := 0; i < len(channel.Peers); i += 1 {
		netAddr, err := net.ResolveUDPAddr("udp", channel.Peers[i].Adresse)
		if err != nil {
			fmt.Println("Problème lors de la creation de la socket")
			return nil
		}
		OkSend <- true
		data, _ = SendRequest(conn, netAddr, channel.Peers[i].Key, okreply, getRequest)
		<-OkSend
	}

	return data
}

func SendExitChannel(conn *net.UDPConn, channelName string, privateKey *ecdsa.PrivateKey) []byte {
	if utils.DebugGlobal {
		fmt.Println("*** ExitChannelRequest ***")
	}

	id := utils.GenereNewID()
	getRequest := func() []byte {
		rq := utils.GetChannel(binary.BigEndian.Uint32(id), true, false, channelName, utils.Username, privateKey)
		return rq
	}

	okreply := func(codeReply uint8) bool {
		return codeReply == utils.PingReply
	}

	channel := FindChannelByName(channelName)
	data := []byte{}
	for i := 0; i < len(channel.Peers); i += 1 {
		netAddr, err := net.ResolveUDPAddr("udp", channel.Peers[i].Adresse)
		if err != nil {
			fmt.Println("Problème lors de la creation de la socket")
			return nil
		}
		OkSend <- true
		data, _ = SendRequest(conn, netAddr, channel.Peers[i].Key, okreply, getRequest)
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

	channel := FindChannelByName(channelName)
	data := []byte{}
	for i := 0; i < len(channel.Peers); i += 1 {
		netAddr, err := net.ResolveUDPAddr("udp", channel.Peers[i].Adresse)
		if err != nil {
			fmt.Println("Problème lors de la creation de la socket")
			return nil
		}

		getRequest := func() []byte {
			rq := utils.GetChatMsg(binary.BigEndian.Uint32(id), []byte(message), channel.Peers[i].CryptoKey, true, privateKey, utils.CryptoKeys.PublicKeyCrypto)
			return rq
		}
		OkSend <- true
		data, _ = SendRequest(conn, netAddr, channel.Peers[i].Key, okreply, getRequest)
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
	fmt.Println("*** SendDataChannel ***")

	peer := utils.FindPeer(senderAddr.String())

	if peer == nil {
		fmt.Println("Peer non trouve...")
		return -1
	}

	node, ty := SearchFromHash(utils.Root, data[7:39], peer)

	okreply := func(codeReply uint8) bool {
		return codeReply == utils.PingReply
	}

	getRequest := func() []byte {
		var DatumReply []byte
		if ty == -1 {
			DatumReply = utils.SignMessage(utils.GetDatum(binary.BigEndian.Uint32(data[0:4]), true, false, *node, nil, nil), privateKey)
			fmt.Println("Hash unknown !!!")
		} else {
			DatumReply = utils.GetDatum(binary.BigEndian.Uint32(data[0:4]), true, true, *node, nil, peer.CryptoKey)
		}
		return DatumReply
	}

	channel := FindChannelByName(channelName)

	for i := 0; i < len(channel.Peers); i += 1 {
		netAddr, err := net.ResolveUDPAddr("udp", channel.Peers[i].Adresse)
		if err != nil {
			fmt.Println("Problème lors de la creation de la socket")
			return -1
		}

		OkSend <- true
		data, _ = SendRequest(conn, netAddr, channel.Peers[i].Key, okreply, getRequest)
		<-OkSend
	}
	return 0
}

func KeepAlive(conn *net.UDPConn, destAddr string) {
	if utils.DebugGlobal {
		fmt.Println("*** KEEPALIVE ***")
	}

	for {

		if SendPingRequest(conn, destAddr) != nil {
			if utils.DebugGlobal {
				log.Println("succed : keepalive")
			}
		} else {
			if utils.DebugGlobal {
				log.Println("failed : keepalive")
			}

		}

		time.Sleep(3 * time.Minute)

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
}

func HandShake(peerName string, conn *net.UDPConn) (bool, string) {
	if utils.DebugGlobal {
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
		return false, ""
	}
	peerPublicKey := utils.ParsePublicKey(key)

	// Envoi HelloRequest. Comme on est en UDP ,
	// une mécanisme de retransmission  est implémenté en backoff exponentielle
	// Mais qu'il faut aussi mettre des mecanisme si on recoit d'autre requete lorsqu'on attends de recevoir le reply

	var data []byte
	var peerAddr string
	for _, item := range peerAddress {
		if item == "" {
			log.Println(peerName + " adresses : NO ONE IS reacheable ")
			return false, ""
		} else {

			if peerName != utils.ServerName {
				NATTraversal(conn, item, utils.PrivateKey)
			}
			data = SendHelloRequest(conn, peerName, item, peerPublicKey, utils.PrivateKey)
			if data != nil {
				peerAddr = item
				break
			}

		}
	}
	if peerName == utils.ServerName {
		<-utils.OkHelloRequestServer
	}

	intermediary, crypto, message, channel := false, false, false, false

	if data != nil {
		extensions := binary.BigEndian.Uint32(data[7:11])
		intermediary, crypto, message, channel = utils.GetExtensionsAutorized(extensions)
	}

	peer, ok := utils.GetPeer(peerAddr)
	if !ok {
		newPeer := utils.Peer{
			Name:         peerName,
			Key:          peerPublicKey,
			Adresse:      peerAddr,
			ExpireTime:   time.Now().Add(5 * time.Minute),
			OkCrypto:     crypto,
			Intermediary: intermediary,
			OkMessage:    message,
			OkChannel:    channel,
		}
		utils.AddPeerConnected(&newPeer)
		go KeepAlive(conn, peerAddr)
		if utils.DebugGlobal {
			fmt.Println("lancer KeepAlive")
		}
	} else {
		peer.ExpireTime = time.Now().Add(5 * time.Minute)
	}

	netPeerAddr, _ := net.ResolveUDPAddr("udp", peerAddr)

	if utils.OkConfi && peer.OkCrypto {
		SendSecretRequest(conn, netPeerAddr)
	}

	return true, peerAddr
}
