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
	"sync"
	"time"
)

var fisrtHandshake bool = true
var TimeToCheckRq = 100 //ms
var countSendRequest int = 0
var muCount sync.Mutex
var countRl int = 0

func SendRequest(conn *net.UDPConn, destAddr *net.UDPAddr, destPublicKey *ecdsa.PublicKey, okreply func(uint8) bool, getrequest func() []byte) ([]byte, int) {

	if utils.DebugGlobal {
		muCount.Lock()
		countSendRequest++
		count := countSendRequest
		muCount.Unlock()

		log.Println("*** SendRequest ***", count)
		log.Println("*** SendRequest ***")
		log.Println("Envoie d'un message de :", destAddr.String())

		fmt.Println("Qui est :", utils.PeersConnected[destAddr.String()].Name)
	}

	var buffer []byte

	peer, ok := utils.GetPeer(destAddr.String())
	request := getrequest()

	if ok {
		peer.ExpireTime = time.Now().Add(5 * time.Minute)

		ChanRp := make(chan *utils.Reply)

		key := fmt.Sprintf("%d", binary.BigEndian.Uint32(request[0:4]))
		//log.Println("key")
		peer.Slidingw.Mu.Lock()
		peer.Slidingw.FenetreSended[key] = ChanRp
		peer.Slidingw.Mu.Unlock()

		Rq := &utils.RequestS{
			GetRq: getrequest,
			Rq:    request,
			Rp:    nil,
			RTT:   utils.RTTi,
		}

		fmt.Println("request send ", request, "typemsg", request[4])
		peer.Slidingw.BufferToSend <- Rq
		//log.Println(peer.Name, peer.Slidingw)
		var rp *utils.Reply

		//fmt.Println(binary.BigEndian.Uint32(request[0:4]))
		log.Printf("SEND chchannel=%v\n", ChanRp)
		rp = <-ChanRp

		if utils.DebugGlobal {
			muCount.Lock()
			countSendRequest--
			count := countSendRequest
			muCount.Unlock()
			log.Println("apres rp , count:", count)
		}

		if rp.Timeout || rp.Err != nil {
			log.Println("timeout ?", rp.Timeout, rp.Err)
			return nil, -1
		}
		buffer = rp.Data
		fmt.Println("reply receive type", rp.Data[4])

		// Teste si on a bien l'entete
		if len(buffer) < 7 {
			log.Println("even have the size of head ( 7 octet)  ignore")
			return nil, -1
		}

		idReply := binary.BigEndian.Uint32(buffer[0:4])
		idRq := binary.BigEndian.Uint32(request[0:4])
		typemsg := buffer[4]

		if !okreply(typemsg) {
			fmt.Println("type de msg :", typemsg)
			fmt.Println("rq : ", request[4])
			log.Println("not expected rp")
			return nil, -1
		}

		length := binary.BigEndian.Uint16(buffer[5:7])

		switch typemsg {
		// if HelloReply
		case utils.HelloReply:
			if utils.DebugGlobal {
				fmt.Println("==>> Reception d'un HelloReply")

			}
			// bitmap 4 byte + names qui doit etre au moins 1 byte du coups faut length >=5
			if len(buffer) != (7+int(length)+64) || length <= 4 {
				return nil, -1
			}
			signature := buffer[7+length:]
			// Si la signature différent ignorée le message
			if !(utils.VerifySignature(signature, destPublicKey, buffer[:7+length])) {
				if utils.DebugGlobal {
					log.Println("PAS LA BONNE SIGNATURE !!!!!!")
				}
			}
			return buffer, len(buffer)

		case utils.RootReply:
			if utils.DebugGlobal {
				fmt.Println("==>> Reception d'un RootReply ")

			}
			// il faut qu'il nous retourne une string de 32 byte
			if len(buffer) != (7+int(length)+64) || length != 32 {
				log.Println("taille non comforme")
				return nil, -1
			}
			signature := buffer[7+length:]
			// Si la signature différent ignorée le message
			if !(utils.VerifySignature(signature, destPublicKey, buffer[:7+length])) {
				if utils.DebugGlobal {
					log.Println("PAS LA BONNE SIGNATURE !!!!!!")
				}

			}
			return buffer, len(buffer)

		case utils.NoDataReply:
			if utils.DebugGlobal {
				fmt.Println("==>> NoDataReply")

			}

			if utils.DebugGlobal {
				fmt.Println(" SendRequest : id recu", idReply)
				fmt.Println(" SendRequest : id envoyé", idRq)
				fmt.Println(" SendRequest : len msg", length)
				fmt.Println(" SendRequest : typemsg", typemsg)
			}

			if len(buffer) != (7 + int(length) + 64) {
				return nil, -1
			}

			signature := buffer[7+length:]
			// Si la signature différent ignorée le message
			if !(utils.VerifySignature(signature, destPublicKey, buffer[:7+length])) {
				if utils.DebugGlobal {
					log.Println("PAS LA BONNE SIGNATURE !!!!!!")
				}
			}

			return buffer, len(buffer)

		//PingReply
		case utils.PingReply:
			if utils.DebugGlobal {
				log.Println("==>> Reception d'un PingReply ")
			}
			return buffer, len(buffer)

		case utils.DataReply:
			if utils.DebugGlobal {
				log.Println("==>> Reception d'un DataReply")

			}
			if utils.DebugGlobal {
				log.Println("len(buffer)", len(buffer), "length donné ", length)

			}

			if len(buffer) < (7 + 32) {
				log.Println("il y a pas de hash")
				return nil, -1
			}

			var bufferNotEncrypted []byte = make([]byte, len(buffer))

			if peer.CryptoKey != nil {
				copy(bufferNotEncrypted, buffer[0:7])
				copy(bufferNotEncrypted[7:], utils.Decryption(buffer[7:], peer.CryptoKey))
				bufferNotEncrypted = bufferNotEncrypted[:7+length]
			} else {
				bufferNotEncrypted = buffer
			}
			//fmt.Println("value decrypte : ", bufferNotEncrypted[7:])
			fmt.Println("datareply reeive ", len(bufferNotEncrypted), "octet", "champs len", length, "len(buffer[7:7+length])", len(bufferNotEncrypted[7:]))
			data := bufferNotEncrypted[7+32 : 7+length]
			hashdata := sha256.Sum256(data)

			if utils.DebugGlobal {
				fmt.Println("len body", length)
				fmt.Println("value : ", data)
				fmt.Println("data len :", len(data))

			}
			//fmt.Println("HashReplY ", bufferNotEncrypted[7:7+32])
			//fmt.Println("Hash(data) ", hashdata)
			if peer.CryptoKey != nil {
				if !bytes.Equal(hashdata[:], bufferNotEncrypted[7:7+32]) {
					log.Println("hash(DATA) != hashReply")
					return nil, -1
				}
				fmt.Println("hash decrypte : ", bufferNotEncrypted[7:7+32])
			} else {
				if !bytes.Equal(hashdata[:], bufferNotEncrypted[7:7+32]) {
					log.Println("hash(DATA) != hashReply")
					return nil, -1
				}
			}

			if utils.DebugGlobal {
				log.Println("h(data)==hashReply")
			}

			typeData := bufferNotEncrypted[4]
			value := bufferNotEncrypted[40:]

			// si dataRely est de type Directorory faut que len(Value) est un multiple de 64
			switch typeData {
			case utils.DIRECTORY:
				if len(value)%64 != 0 {
					log.Println("C'est un dir mais le length n'est pas un multiple de 64")
					return nil, -1
				}
			// si c'est un big ou bigDirectory -> faut que len(Value) est un multiple de 32
			case utils.BIG, utils.BIGDIRECTORY:
				if len(value)%32 != 0 {
					log.Println("C'est un big/bigdirectory mais le length n'est pas un multiple de 32")
					return nil, -1
				}
			}
			return bufferNotEncrypted, len(bufferNotEncrypted)

		case utils.ReplyError:
			log.Println("==>> Reception d'un ErrorReply")
			log.Println("Message Error", buffer[7+length:])

			return nil, -1

		case utils.ChannelCreation, utils.ChannelMembers, utils.ChannelLeave, utils.ChannelMessage:
			fmt.Println("==>> Reception d'un ChannelCreation / ChannelMembers / ChannelLeave / ChannelExpulsion")
			if !(utils.VerifySignature(buffer[7+length:], destPublicKey, buffer[:7+length])) {
				if utils.DebugGlobal {
					log.Println("PAS LA BONNE SIGNATURE !!!!!!")
				}
				SendErrorReply(conn, destAddr, idReply, "bad Signature")
			}

			nameChannel := string(buffer[7 : 7+length])
			peer := utils.FindPeer(destAddr.String())
			if PeerIsInChannel(nameChannel, []string{peer.Adresse.String()}) == -1 {
				fmt.Println("Peer isn't even in the channel ??!?")
				return nil, -1
			}

			return buffer, len(buffer)

		case utils.SecretReply:
			fmt.Println("==>> Reception d'un SecretReply")

			if !(utils.VerifySignature(buffer[7+length:], destPublicKey, buffer[:7+length])) {
				fmt.Println("PAS LA BONNE SIGNATURE !!!!!!")
				if utils.DebugGlobal {
					log.Println("PAS LA BONNE SIGNATURE !!!!!!")
				}
				SendErrorReply(conn, destAddr, idReply, "bad Signature")
			} else {

				fmt.Println("Cle reçu en reponse du request : ", buffer[7:7+length])
				fmt.Println("Reconstruction de la cle public crypto reçu !!!!")
				keyReconstructed, err := ecdh.P256().NewPublicKey(buffer[7 : 7+length])
				if err != nil {
					log.Println("SendRequest...SecretReply)", err)
					return nil, -1
				}

				peer, ok = utils.GetPeer(destAddr.String())
				if ok {
					peer.CryptoKey = keyReconstructed
				} else {
					log.Println("key n'est pas ajouté le peer n'est pas ajouté")
				}

			}

			return buffer, len(buffer)

		case utils.ChannelFile:
			return buffer, len(buffer)

		default:
			log.Println("==>> Reception d'un TypeMsg unknown")
			SendErrorReply(conn, destAddr, idReply, "TypeMsg unknown")
			return nil, -1
		}

	} else if request[4] == utils.HelloRequest || request[4] == utils.PingRequest {
		RTT := utils.RTTi
		Seuil := utils.RTTseuil

		//log.Println("dans le HelloReque")
		for {
			request = getrequest()
			key := fmt.Sprintf("%d:%s", binary.BigEndian.Uint32(request[0:4]), destAddr.String())
			ChanRp := make(chan *utils.Datagramme)
			utils.MuFS.Lock()
			utils.FenetreSendedGlobal[key] = ChanRp
			utils.MuFS.Unlock()

			//l'envoi
			n, err := conn.WriteTo(request, destAddr)
			if err != nil {
				log.Println(err)
				return nil, -1
			}
			if utils.DebugGlobal {
				log.Println("send", n, "octets")
			}
			select {
			case rp := <-ChanRp:
				buffer := rp.Data
				length := binary.BigEndian.Uint16(buffer[5:7])

				if utils.DebugGlobal {
					muCount.Lock()
					countSendRequest--
					count := countSendRequest
					muCount.Unlock()
					log.Println("apres rp , count:", count)
				}

				fmt.Println("==>> Reception d'un HelloReply")
				// bitmap 4 byte + names qui doit etre au moins 1 byte du coups faut length >=5
				if len(buffer) != (7+int(length)+64) || length <= 4 {
					return nil, -1
				}
				signature := buffer[7+length:]
				// Si la signature différent ignorée le message
				if !(utils.VerifySignature(signature, destPublicKey, buffer[:7+length])) {
					if utils.DebugGlobal {
						log.Println("PAS LA BONNE SIGNATURE !!!!!!")
					}
				}

				return buffer, rp.Size
			case <-time.After(time.Duration(RTT) * time.Second):
				if RTT >= Seuil {
					log.Println("Reach RTT seuil retransmission failed")
					if utils.DebugGlobal {
						muCount.Lock()
						countSendRequest--
						count := countSendRequest
						muCount.Unlock()
						log.Println("apres rp , count:", count)
					}

					return nil, -1
				} else {
					RTT = RTT * 2
					continue
				}

			}

		}

	}
	return nil, -1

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

	getRequest := func() []byte {
		id := utils.GenereNewID()
		helloRq := utils.GetHello(binary.BigEndian.Uint32(id), false, utils.Username, privateKey)
		// fmt.Println("helloRq", helloRq)

		// fmt.Println("id helloRQ : ", id)
		// fmt.Println("type hello RQ: ", helloRq[4])
		// fmt.Println("length hello RQ: ", binary.BigEndian.Uint16(helloRq[5:7]))
		// fmt.Println("extension hello RQ: ", binary.BigEndian.Uint32(helloRq[7:11]))
		// for i, b := range helloRq {
		// 	fmt.Printf("Byte[%02d]: ", i)
		// 	for bit := 7; bit >= 0; bit-- {
		// 		fmt.Print((b >> bit) & 1)
		// 	}
		// 	fmt.Println()
		// }
		// fmt.Println("name hello RQ: ", string(helloRq[11:]))
		return helloRq
	}

	okreply := func(codeReply uint8) bool {
		return codeReply == utils.HelloReply
	}

	data, _ := SendRequest(con, destAddrUDP, destPublicKey, okreply, getRequest)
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
	getRequest := func() []byte {

		id := utils.GenereNewID()
		pingRq := utils.GetPing(binary.BigEndian.Uint32(id), false)
		return pingRq
	}
	okreply := func(codeReply uint8) bool {
		return codeReply == utils.PingReply
	}

	data, _ := SendRequest(conn, destAddrUDP, nil, okreply, getRequest)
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

	data, n := SendRequest(conn, destAddrUDP, destPublicKey, okreply, getRequest)
	return data, n
}

func SendDatumRequest(conn *net.UDPConn, destAddr string, hash []byte, destPublicKey *ecdsa.PublicKey) ([]byte, int) {
	if utils.DebugGlobal {
		log.Println("*** SendDatumRequest ***")

	}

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
			DatumRq := utils.GetDatum(binary.BigEndian.Uint32(id), false, false, &utils.Node{}, hash, false, peer.CryptoKey)
			return DatumRq
		}
		data, x := SendRequest(conn, destAddrUDP, destPublicKey, okreply, getRequest)
		return data, x
	}

}

func SendNatTraversalRequest(conn *net.UDPConn, peerAddr net.Addr, privateKey *ecdsa.PrivateKey) []byte {
	if utils.DebugGlobal {
		log.Println("*** SendNatTraversalRequest ***")
	}

	okreply := func(codeReply uint8) bool {
		return codeReply == 128
	}

	serverUDPAddr, _ := net.ResolveUDPAddr("udp", utils.AddrServeur.String())

	getRequest := func() []byte {
		id := utils.GenereNewID()
		natTraversal := utils.GetNatTraversal(binary.BigEndian.Uint32(id), false, (peerAddr.(*net.UDPAddr).IP.To4() != nil), peerAddr.(*net.UDPAddr).IP.String(), uint16(peerAddr.(*net.UDPAddr).Port))
		return utils.SignMessage(natTraversal, privateKey)
	}
	data, _ := SendRequest(conn, serverUDPAddr, nil, okreply, getRequest)
	return data
}

func SendSecretRequest(conn *net.UDPConn, senderAddr net.Addr) int {
	log.Println("*** SendSecretRequest ***")

	fmt.Println("Mon secret crypto envoyé: ", utils.CryptoKeys.PublicKeyCrypto)

	getRequest := func() []byte {
		id := utils.GenereNewID()
		secret := utils.GetSecret(binary.BigEndian.Uint32(id), false, utils.CryptoKeys.PublicKeyCrypto)
		fmt.Println("msg signé (secret) : ", secret)

		return secret
	}
	dstAddrUDP, _ := net.ResolveUDPAddr("udp", senderAddr.String())

	okreply := func(codeReply uint8) bool {
		return codeReply == utils.SecretReply
	}

	_, n := SendRequest(conn, dstAddrUDP, utils.FindPeer(senderAddr.String()).Key, okreply, getRequest)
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

	getRequest := func() []byte {
		buf := make([]byte, len(message)+len(utils.Username)+3)
		copy(buf, append([]byte(utils.Username+" : "), message...))

		rq := utils.GetChatMsg(binary.BigEndian.Uint32(id), []byte(message), peer.CryptoKey, false, privateKey)
		return rq
	}
	okreply := func(codeReply uint8) bool {
		return codeReply == utils.PingReply
	}
	data, _ := SendRequest(conn, destAddrUDP, nil, okreply, getRequest)

	if len(peer.Chat) <= 59 {
		peer.Chat = append(peer.Chat, message)
	} else {
		peer.Chat = append(peer.Chat[1:], message)
	}
	return data

}

func SendCreateChannel(conn *net.UDPConn, channel *utils.Channel, privateKey *ecdsa.PrivateKey) []byte {
	if utils.DebugGlobal {
		fmt.Println("*** CreateChannelRequest ***")
	}
	fmt.Println("*** CreateChannelRequest ***")

	id := utils.GenereNewID()
	getRequest := func() []byte {
		rq := utils.GetChannel(binary.BigEndian.Uint32(id), false, true, channel, privateKey)
		return rq
	}

	okreply := func(codeReply uint8) bool {
		return codeReply == utils.PingReply
	}

	//channel := FindChannelByName(channelName)
	data := []byte{}

	for _, peer := range utils.GetPeers() {
		netAddr, err := net.ResolveUDPAddr("udp", peer.Adresse.String())
		if err != nil {
			fmt.Println("Problème lors de la creation de la socket")
			return nil
		}

		data, _ = SendRequest(conn, netAddr, peer.Key, okreply, getRequest)
	}

	return data
}

func SendMembersChannel(conn *net.UDPConn, channel *utils.Channel, privateKey *ecdsa.PrivateKey) []byte {
	if utils.DebugGlobal {
		fmt.Println("*** JoinChannelRequest ***")
	}
	fmt.Println("*** JoinChannelRequest ***")

	id := utils.GenereNewID()
	getRequest := func() []byte {
		rq := utils.GetChannel(binary.BigEndian.Uint32(id), true, true, channel, privateKey)
		return rq
	}
	okreply := func(codeReply uint8) bool {
		return codeReply == utils.PingReply
	}

	//channel := FindChannelByName(channelName)
	data := []byte{}

	// for i := 0; i < len(channel.Peers); i += 1 {
	// 	netAddr, err := net.ResolveUDPAddr("udp", channel.Peers[i].Adresse.String())
	// 	if err != nil {
	// 		fmt.Println("Problème lors de la creation de la socket")
	// 		return nil
	// 	}
	// 	data, _ = SendRequest(conn, netAddr, channel.Peers[i].Key, okreply, getRequest)
	// }

	// var creatorChannel *utils.Peer
	// ok := false
	// for _, addr := range channel.Creator {
	// 	creatorChannel, ok = utils.GetPeer(addr)
	// 	if ok {
	// 		break
	// 	}
	// }
	// netAddr, err := net.ResolveUDPAddr("udp", creatorChannel.Adresse.String())
	// if err != nil {
	// 	fmt.Println("Problème lors de la creation de la socket")
	// 	return nil
	// }
	// data, _ = SendRequest(conn, netAddr, creatorChannel.Key, okreply, getRequest)

	for _, peerAddr := range channel.Peers {
		netAddr, err := net.ResolveUDPAddr("udp", peerAddr.String())
		if err != nil {
			fmt.Println("Problème lors de la creation de la socket")
			return nil
		}

		peer := utils.FindPeer(peerAddr.String())

		data, _ = SendRequest(conn, netAddr, peer.Key, okreply, getRequest)
	}
	return data
}

func SendExitChannel(conn *net.UDPConn, channel *utils.Channel, privateKey *ecdsa.PrivateKey) []byte {
	if utils.DebugGlobal {
		fmt.Println("*** ExitChannelRequest ***")
	}

	fmt.Println("*** ExitChannelRequest ***")

	id := utils.GenereNewID()
	getRequest := func() []byte {
		rq := utils.GetChannel(binary.BigEndian.Uint32(id), true, false, channel, privateKey)
		return rq
	}

	okreply := func(codeReply uint8) bool {
		return codeReply == utils.PingReply
	}

	data := []byte{}
	// for i := 0; i < len(channel.Peers); i += 1 {
	// 	netAddr, err := net.ResolveUDPAddr("udp", channel.Peers[i].Adresse.String())
	// 	if err != nil {
	// 		fmt.Println("Problème lors de la creation de la socket")
	// 		return nil
	// 	}
	// 	data, _ = SendRequest(conn, netAddr, channel.Peers[i].Key, okreply, getRequest)
	// }

	var creatorChannel *utils.Peer
	ok := false
	for _, addr := range channel.Creator {
		creatorChannel, ok = utils.GetPeer(addr)
		if ok {
			break
		}
	}
	netAddr, err := net.ResolveUDPAddr("udp", creatorChannel.Adresse.String())
	if err != nil {
		fmt.Println("Problème lors de la creation de la socket")
		return nil
	}
	data, _ = SendRequest(conn, netAddr, creatorChannel.Key, okreply, getRequest)

	return data
}

func SendMessageChannel(conn *net.UDPConn, channelName string, message string, isCreator bool, privateKey *ecdsa.PrivateKey) []byte {
	if utils.DebugGlobal {
		fmt.Println("*** MessageChannelRequest ***")
	}
	fmt.Println("*** MessageChannelRequest ***")

	id := utils.GenereNewID()
	buf := make([]byte, len(message)+len(utils.Username)+3)
	copy(buf, append([]byte(utils.Username+" : "), message...))
	okreply := func(codeReply uint8) bool {
		return codeReply == utils.PingReply
	}

	channel := FindChannelByName(channelName)
	data := []byte{}
	if isCreator {
		for i := 0; i < len(channel.Peers); i += 1 {
			peer, _ := utils.GetPeer(channel.Peers[i].String())
			getRequest := func() []byte {
				rq := utils.GetChatMsg(binary.BigEndian.Uint32(id), []byte(message), peer.CryptoKey, true, privateKey)
				return rq
			}

			addr, _ := net.ResolveUDPAddr("udp", channel.Peers[i].String())
			data, _ = SendRequest(conn, addr, peer.Key, okreply, getRequest)
		}
	} else {
		var creatorChannel *utils.Peer
		ok := false
		for _, addr := range channel.Creator {
			creatorChannel, ok = utils.GetPeer(addr)
			if ok {
				break
			}
		}
		netAddr, err := net.ResolveUDPAddr("udp", creatorChannel.Adresse.String())
		if err != nil {
			fmt.Println("Problème lors de la creation de la socket")
			return nil
		}

		getRequest := func() []byte {
			rq := utils.GetChatMsg(binary.BigEndian.Uint32(id), []byte(message), creatorChannel.CryptoKey, true, privateKey)
			return rq
		}

		data, _ = SendRequest(conn, netAddr, creatorChannel.Key, okreply, getRequest)
	}

	if len(channel.Chat) <= 79 {
		channel.Chat = append(channel.Chat, message)
	} else {
		channel.Chat = append(channel.Chat[1:], message)
	}

	return data
}

func SendDataChannel(conn *net.UDPConn, channelName string, data []byte, isCreator bool, privateKey *ecdsa.PrivateKey, senderAddr *net.UDPAddr) int {
	fmt.Println("*** SendDataChannel ***")

	content := SearchHashFromMap(data[7:39])

	okreply := func(codeReply uint8) bool {
		return codeReply == utils.PingReply
	}

	channel := FindChannelByName(channelName)
	if isCreator {
		for i := 0; i < len(channel.Peers); i += 1 {
			addr, _ := net.ResolveUDPAddr("udp", channel.Peers[i].String())
			peerDest, _ := utils.GetPeer(channel.Peers[i].String())

			getRequest := func() []byte {
				var DatumReply []byte
				if content == nil {
					DatumReply = utils.SignMessage(utils.GetDatum2(binary.BigEndian.Uint32(data[0:4]), true, false, nil, nil, true, peerDest.CryptoKey), privateKey)
					fmt.Println("Hash unknown !!!")
				} else {
					DatumReply = utils.GetDatum2(binary.BigEndian.Uint32(data[0:4]), true, true, content, nil, true, peerDest.CryptoKey)
				}
				return DatumReply
			}

			data, _ = SendRequest(conn, addr, peerDest.Key, okreply, getRequest)
		}
	} else {
		var creatorChannel *utils.Peer
		ok := false
		for _, addr := range channel.Creator {
			creatorChannel, ok = utils.GetPeer(addr)
			if ok {
				break
			}
		}

		netAddr, err := net.ResolveUDPAddr("udp", creatorChannel.Adresse.String())
		if err != nil {
			fmt.Println("Problème lors de la creation de la socket")
			return 0
		}

		getRequest := func() []byte {
			var DatumReply []byte
			if content == nil {
				DatumReply = utils.SignMessage(utils.GetDatum2(binary.BigEndian.Uint32(data[0:4]), true, false, nil, nil, true, creatorChannel.CryptoKey), privateKey)
				fmt.Println("Hash unknown !!!")
			} else {
				DatumReply = utils.GetDatum2(binary.BigEndian.Uint32(data[0:4]), true, true, content, nil, true, creatorChannel.CryptoKey)
			}
			return DatumReply
		}
		data, _ = SendRequest(conn, netAddr, creatorChannel.Key, okreply, getRequest)
	}
	return 0
}

func KeepAlive(conn *net.UDPConn, destAddr string) {
	fmt.Println("*** KEEPALIVE *** with", destAddr)

	for {
		_, ok := utils.GetPeer(destAddr)
		if !ok {
			log.Println("disconnected to", destAddr)
			break

		}

		if SendPingRequest(conn, destAddr) != nil {
			if utils.DebugGlobal {
				log.Println("succed : keepalive : ", destAddr)
			}
		} else {
			if utils.DebugGlobal {
				log.Println("failed : keepalive", destAddr)
			}
			peer, _ := utils.GetPeer(destAddr)
			HandShake(peer.Name, conn)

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
	fmt.Println("*** HANDSHAKE ***")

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

	var peerAddr string
	var data []byte
	for _, item := range peerAddress {
		if item == "" {
			log.Println(peerName + " adresses : NO ONE IS reacheable ")
			return false, ""
		} else {

			data = SendHelloRequest(conn, peerName, item, peerPublicKey, utils.PrivateKey)
			if data != nil {
				fmt.Println("Succes de l'envoie du HelloRequest")
				peerAddr = item
				break
			} else {
				fmt.Println("(handshake) NATTraversal")
				NATTraversal(conn, item, utils.PrivateKey)
				data = SendHelloRequest(conn, peerName, item, peerPublicKey, utils.PrivateKey)
				if data != nil {
					peerAddr = item
					break
				}
			}

		}
	}

	if peerName == utils.ServerName && fisrtHandshake {
		<-utils.OkHelloRequestServer
		fisrtHandshake = false
	}

	intermediary, crypto, message, channel := false, false, false, false

	if data != nil {
		fmt.Println("Mise en place des options choisis")
		extensions := binary.BigEndian.Uint32(data[7:11])
		intermediary, crypto, message, channel = utils.GetExtensionsAutorized(uint32(extensions))
		fmt.Println("(HandShake)intermediary", intermediary, "crypto", crypto, "message", message, "channel", channel)
	}

	peer, ok := utils.GetPeer(peerAddr)

	addr, err := net.ResolveUDPAddr("udp", peerAddr)
	if err != nil {
		log.Println(err)
		return false, ""
	}

	if !ok {
		fmt.Println("AJOUT D'UN NOUVEAU PEER !!!")
		newPeer := &utils.Peer{
			Name:         peerName,
			Key:          peerPublicKey,
			Adresse:      addr,
			OkCrypto:     crypto,
			Intermediary: intermediary,
			CryptoKey:    nil,
			ExpireTime:   time.Now().Add(5 * time.Minute),
			Slidingw: &utils.SlidingW{
				FenetreSended: make(map[string]chan *utils.Reply),
				BufferToSend:  make(chan *utils.RequestS, 5000),
				BufferReceive: make(chan *utils.Datagramme, 5000),
			},
			OkMessage: message,
			OkChannel: channel,
		}
		utils.AddPeerConnected(newPeer)
		peer = newPeer
		go KeepAlive(conn, peerAddr)
		go ThreadWrite(conn, newPeer)

	} else {
		peer.ExpireTime = time.Now().Add(5 * time.Minute)

	}

	fmt.Println("")
	fmt.Println("Creation de la socket udp ...")
	netPeerAddr, _ := net.ResolveUDPAddr("udp", peerAddr)

	fmt.Println("ok apres ajout dans handshake", ok)
	fmt.Println("intermediary", peer.Intermediary)
	fmt.Println("crypto", peer.OkCrypto)
	fmt.Println("message", peer.OkMessage)
	fmt.Println("channel", peer.OkChannel)

	fmt.Println("Est que l'on va envoyer le secret ?")
	if peer != nil && utils.OkConfi && peer.OkCrypto && peer.CryptoKey == nil {
		fmt.Println("ET OUIIIIIIII, ON ENVOIE !!!")
		SendSecretRequest(conn, netPeerAddr)
	}

	return true, peerAddr
}

func ThreadListener(conn *net.UDPConn) {
	log.Println("*** ThreadListener ***")

	for {
		buffer := make([]byte, 2000)
		n, srcAddr, err := conn.ReadFrom(buffer)
		if err != nil {
			log.Fatal(err)
		}
		// if utils.DebugGlobal {
		// 	log.Println("****ThreadListener*******")
		// 	log.Println("ThreadListener", n, "octets recieve from", srcAddr.String())
		// 	log.Println("ThreadListener", "type msg ", buffer[4], "id", binary.BigEndian.Uint32(buffer[0:4]))

		// }
		log.Println("nombre octets receive", n, "from ", srcAddr.String())
		log.Println("ThreadListener", "type msg ", buffer[4], "id", binary.BigEndian.Uint32(buffer[0:4]))
		log.Println("ThreadListener", "content ", buffer[7:n])

		if n < 7 {
			continue
		}
		if buffer[4] == utils.ReplyError {
			fmt.Println("Erreur reçu :", string(buffer[7:]))
			continue
		}

		// si il est un resquest
		if utils.ThreadDebug {
			fmt.Println("(ThreadListener) Listener n to send ", n)
		}

		peer, ok := utils.GetPeer(srcAddr.String())
		if ok {
			peer.ExpireTime = time.Now().Add(5 * time.Minute)
		}
		if !ok || buffer[4] < 128 {
			//log.Println("dans le handler Request")
			if buffer[4] < 128 {
				utils.ChListenToWriteHandlerRequest <- &utils.Datagramme{
					Data:       buffer[:n],
					Size:       n,
					SenderAddr: srcAddr,
				}
			} else {
				key := fmt.Sprintf("%d:%s", binary.BigEndian.Uint32(buffer[0:4]), srcAddr)
				utils.MuFS.Lock()
				Chanrp, ok := utils.FenetreSendedGlobal[key]
				utils.MuFS.Unlock()
				if ok {
					Chanrp <- &utils.Datagramme{
						Data:       buffer[:n],
						Size:       n,
						SenderAddr: srcAddr,
					}
					utils.MuFS.Lock()
					delete(utils.FenetreSendedGlobal, key)
					utils.MuFS.Unlock()
				}

			}

		} else {
			if utils.DebugGlobal {
				countRl++
				log.Println("dans le receive reply: ", countRl)
			}

			peer.Slidingw.BufferReceive <- &utils.Datagramme{
				Data:       buffer[:n],
				Size:       n,
				SenderAddr: srcAddr,
			}

		}

	}

}

func ThreadHandlerRequest(conn *net.UDPConn) {
	for {
		data := <-utils.ChListenToWriteHandlerRequest
		if utils.ThreadDebug {
			fmt.Println("ThreadHandlerRequest", len(data.Data))
		}
		go func(rq *utils.Datagramme) {
			HandleRequest(conn, rq.SenderAddr, rq.Data, utils.PrivateKey)
		}(data)
	}

}

// thread qui implement la controle de congestion et backoff exponentielle

func ThreadWrite(conn *net.UDPConn, peer *utils.Peer) {
	log.Println("lancer ThreadWrite")

	CWND := utils.MSS
	Seuil := utils.Seuil

	var FenetreSended map[string]chan bool = make(map[string]chan bool)

	var TabToSend []*utils.RequestS = []*utils.RequestS{}
	var TabWaitAcksCourant map[string]bool = make(map[string]bool)
	timeout := make(chan *utils.RequestS, 1000)
	//log.Printf("SEND ch=%v timeout\n", timeout)
	countACKS := 0
	threadcount := 0
	//threadGlobal := 0

	countRqreci := 0
	countACKSrec := 0

	for {
		count := len(TabToSend)
		_, ok := utils.GetPeer(peer.Adresse.String())
		if !ok {
			log.Println("peer : ", peer.Name, "/", peer.Adresse, "has disconnected")
			break
		}
		if count+threadcount < int(CWND) {
			for {
				select {
				case rq := <-peer.Slidingw.BufferToSend:
					TabToSend = append(TabToSend, rq)
					key := fmt.Sprintf("%d", binary.BigEndian.Uint32(rq.Rq[0:4]))
					FenetreSended[key] = make(chan bool, 1)
					count++
					countRqreci++
					log.Println("Total rq receive ", countRqreci)
					continue
				default:
				}
				if count == 0 && countRqreci <= countACKSrec {
					time.Sleep(time.Duration(TimeToCheckRq) * time.Millisecond)
					//log.Println("sleep, len(tab):", len(TabToSend), "count:", count, "threadcount", threadcount, "threadglobal", threadGlobal)

				} else {
					break
				}
			}

		} else {
			count = max(0, int(CWND)-threadcount)
		}

		for _, rq := range TabToSend[:count] {
			fmt.Println("len rq avant envoi ", len(rq.Rq), "typmsg", rq.Rq[4])
			n, err := conn.WriteTo(rq.Rq, peer.Adresse)
			key := fmt.Sprintf("%d", binary.BigEndian.Uint32(rq.Rq[0:4]))
			peer.Slidingw.Mu.Lock()
			ChanRp := peer.Slidingw.FenetreSended[key]
			peer.Slidingw.Mu.Unlock()
			log.Println("WRITE ", n, "octets")

			if err != nil {
				log.Println(err)
				ChanRp <- &utils.Reply{
					Err: err,
				}
			} else {

				peer.Slidingw.Mu.Lock()
				_, ok2 := peer.Slidingw.FenetreSended[key]
				peer.Slidingw.Mu.Unlock()

				if !ok2 {
					continue
				}

				stop, ok := FenetreSended[key]

				TabWaitAcksCourant[key] = false

				if !ok {
					log.Println("pas de stop")
				} else {
					log.Println("encore le stop? encore attends reply ?", ok2)
					go func(msg *utils.RequestS, stopt chan bool) {
						lancerTimer(msg, timeout, stopt)
					}(rq, stop)
				}

			}

		}

		TabToSend = TabToSend[count:]

		for {
			select {
			case rp := <-peer.Slidingw.BufferReceive:
				key := fmt.Sprintf("%d", binary.BigEndian.Uint32(rp.Data[0:4]))

				peer.Slidingw.Mu.Lock()
				ChanRp, ok1 := peer.Slidingw.FenetreSended[key]
				peer.Slidingw.Mu.Unlock()
				stop, ok := FenetreSended[key]

				if ok {

					stop <- true

					if ok1 {
						ChanRp <- &utils.Reply{
							Data:    rp.Data,
							Timeout: false,
						}
						countACKSrec++
					} else {

					}

					peer.Slidingw.Mu.Lock()
					delete(peer.Slidingw.FenetreSended, key)
					peer.Slidingw.Mu.Unlock()
					delete(FenetreSended, key)

					_, ok := TabWaitAcksCourant[key]
					if ok {
						if CWND < Seuil {
							CWND++
						} else {
							countACKS++
							if countACKS == int(CWND) {
								CWND++
							}
						}
						threadcount--
					}
					//log.Println("receive data total rq receive", countRqreci, "total ACKreceive", countACKSrec, "threadlancer", threadcount)
				} else {
					//log.Println("ignorer msg id ", key, "typemsg", rp.Data[4])
				}
				continue

			default:

			}
			break
		}

		// verifier le timer pour voir s'il y a besoin d'une retransmission
		select {
		case rq := <-timeout:
			key := fmt.Sprintf("%d", binary.BigEndian.Uint32(rq.Rq[0:4]))

			if rq.RTT >= utils.RTTseuil {

				peer.Slidingw.Mu.Lock()
				ChanRp, ok := peer.Slidingw.FenetreSended[key]
				peer.Slidingw.Mu.Unlock()

				if ok {
					select {
					case ChanRp <- &utils.Reply{
						Timeout: true,
					}:
						log.Println("timeout send")
					default:
						log.Println("timeout can't send")

					}
				} else {
					log.Println("PLUS DE CHANEL RTT SEUIL")
				}

				peer.Slidingw.Mu.Lock()
				delete(peer.Slidingw.FenetreSended, key)
				peer.Slidingw.Mu.Unlock()

				delete(FenetreSended, key)

			} else {
				key := fmt.Sprintf("%d", binary.BigEndian.Uint32(rq.Rq[0:4]))

				peer.Slidingw.Mu.Lock()
				_, ok := peer.Slidingw.FenetreSended[key]
				peer.Slidingw.Mu.Unlock()

				if ok {
					TabToSend = append(TabToSend, rq)
				}
				_, ok = TabWaitAcksCourant[key]
				if ok {
					threadcount = 0
					TabWaitAcksCourant = make(map[string]bool)
					Seuil = Seuil / 2
					CWND = utils.MSS
				}

			}
			//log.Println(" len(tab):", len(TabToSend), "count:", count, "threadcount", threadcount, "threadglobal", threadGlobal)
			//log.Println("timeout : CWND", CWND)

		default:
		}
	}

}

func lancerTimer(msgThread *utils.RequestS, timeout chan *utils.RequestS, Stop chan bool) {

	//log.Printf("timeoutrecv ch=%v\n", timeout)
	if msgThread == nil {
		log.Println(msgThread == nil)
	}
	select {
	case <-time.After(time.Duration(msgThread.RTT) * time.Second):
		msgThread.RTT = msgThread.RTT * 2
		if msgThread.RTT >= utils.RTTseuil {
			log.Println("RTT reach seuil , stop")
		}
		timeout <- msgThread
		//log.Println("timeout Signal envoie ", binary.BigEndian.Uint32(msgThread.Rq[0:4]))

	case <-Stop:
		//log.Println("stop thread")

	}

}
