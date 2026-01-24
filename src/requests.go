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

	if utils.DebugAll || utils.DebugExecution {
		muCount.Lock()
		countSendRequest++
		count := countSendRequest
		muCount.Unlock()

		log.Println("*** SendRequest ***", count)
		if utils.DebugAll {
			log.Println("Envoie d'un message de :", destAddr.String())
			fmt.Println("Qui est :", utils.PeersConnected[destAddr.String()].Name)
		}
	}

	var buffer []byte

	peer, ok := utils.GetPeer(destAddr.String())
	request := getrequest()

	if ok {
		peer.ExpireTime = time.Now().Add(5 * time.Minute)

		ChanRp := make(chan *utils.Reply)

		key := fmt.Sprintf("%d", binary.BigEndian.Uint32(request[0:4]))
		peer.Slidingw.Mu.Lock()
		peer.Slidingw.FenetreSended[key] = ChanRp
		peer.Slidingw.Mu.Unlock()

		Rq := &utils.RequestS{
			GetRq: getrequest,
			Rq:    request,
			Rp:    nil,
			RTT:   utils.RTTi,
		}

		peer.Slidingw.BufferToSend <- Rq
		var rp *utils.Reply
		rp = <-ChanRp

		if utils.DebugAll {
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

		// Teste si on a bien l'entete
		if len(buffer) < 7 {
			log.Println("even have the size of head ( 7 octet)  ignore")
			return nil, -1
		}

		idReply := binary.BigEndian.Uint32(buffer[0:4])
		idRq := binary.BigEndian.Uint32(request[0:4])
		typemsg := buffer[4]

		if !okreply(typemsg) && utils.DebugAll {
			fmt.Println("type de msg :", typemsg)
			fmt.Println("rq : ", request[4])
			log.Println("not expected rp")
			return nil, -1
		}

		length := binary.BigEndian.Uint16(buffer[5:7])

		switch typemsg {
		case utils.HelloReply:
			if utils.DebugExecution || utils.DebugAll {
				fmt.Println("==>> Reception d'un HelloReply")
			}

			// bitmap 4 byte + names qui doit etre au moins 1 byte du coups faut length >=5
			if len(buffer) != (7+int(length)+64) || length <= 4 {
				return nil, -1
			}
			signature := buffer[7+length:]
			if !(utils.VerifySignature(signature, destPublicKey, buffer[:7+length])) {
				if utils.DebugAll {
					log.Println("PAS LA BONNE SIGNATURE !!!!!!")
				}
			}
			return buffer, len(buffer)

		case utils.RootReply:
			if utils.DebugExecution || utils.DebugAll {
				fmt.Println("==>> Reception d'un RootReply ")
			}

			// il faut qu'il nous retourne un string de 32 byte
			if len(buffer) != (7+int(length)+64) || length != 32 {
				log.Println("taille non comforme")
				return nil, -1
			}
			signature := buffer[7+length:]
			if !(utils.VerifySignature(signature, destPublicKey, buffer[:7+length])) {
				if utils.DebugAll {
					log.Println("PAS LA BONNE SIGNATURE !!!!!!")
				}

			}
			return buffer, len(buffer)

		case utils.NoDataReply:
			if utils.DebugExecution || utils.DebugAll {
				fmt.Println("==>> NoDataReply")
			}

			if utils.DebugAll {
				fmt.Println(" SendRequest : id recu", idReply)
				fmt.Println(" SendRequest : id envoyé", idRq)
				fmt.Println(" SendRequest : len msg", length)
				fmt.Println(" SendRequest : typemsg", typemsg)
			}

			if len(buffer) != (7 + int(length) + 64) {
				return nil, -1
			}

			signature := buffer[7+length:]
			if !(utils.VerifySignature(signature, destPublicKey, buffer[:7+length])) {
				if utils.DebugAll {
					log.Println("PAS LA BONNE SIGNATURE !!!!!!")
				}
			}

			return buffer, len(buffer)

		//PingReply
		case utils.PingReply:
			if utils.DebugExecution || utils.DebugAll {
				log.Println("==>> Reception d'un PingReply ")
			}
			return buffer, len(buffer)

		case utils.DataReply:
			if utils.DebugExecution || utils.DebugAll {
				log.Println("==>> Reception d'un DataReply")
			}

			if utils.DebugAll {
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

			data := bufferNotEncrypted[7+32 : 7+length]
			hashdata := sha256.Sum256(data)

			if utils.DebugExecution || utils.DebugAll || utils.DebugData {
				fmt.Println("len body", length)
				fmt.Println("value : ", data)
				fmt.Println("data len :", len(data))

			}

			if peer.CryptoKey != nil {
				if !bytes.Equal(hashdata[:], bufferNotEncrypted[7:7+32]) {
					log.Println("hash(DATA) != hashReply")
					return nil, -1
				}
				if utils.DebugAll {
					fmt.Println("hash decrypte : ", bufferNotEncrypted[7:7+32])
				}
			} else {
				if !bytes.Equal(hashdata[:], bufferNotEncrypted[7:7+32]) {
					log.Println("hash(DATA) != hashReply")
					return nil, -1
				}
			}

			if utils.DebugAll {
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
			if utils.DebugExecution || utils.DebugAll {
				log.Println("==>> Reception d'un ErrorReply")
				log.Println("Message Error", buffer[7+length:])
			}

			return nil, -1

		case utils.ChannelCreation, utils.ChannelMembers, utils.ChannelLeave, utils.ChannelMessage:
			if utils.DebugExecution || utils.DebugAll {
				fmt.Println("==>> Reception d'un ChannelCreation / ChannelMembers / ChannelLeave / ChannelExpulsion")
			}
			if !(utils.VerifySignature(buffer[7+length:], destPublicKey, buffer[:7+length])) {
				if utils.DebugAll {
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
			if utils.DebugExecution || utils.DebugAll {
				fmt.Println("==>> Reception d'un SecretReply")
			}
			if !(utils.VerifySignature(buffer[7+length:], destPublicKey, buffer[:7+length])) {
				fmt.Println("PAS LA BONNE SIGNATURE !!!!!!")
				if utils.DebugAll {
					log.Println("PAS LA BONNE SIGNATURE !!!!!!")
				}
				SendErrorReply(conn, destAddr, idReply, "bad Signature")
			} else {

				if utils.DebugAll {
					fmt.Println("clé crypto recu", buffer[7:7+length])
					fmt.Println("Reconstruction de la cle public crypto reçu !!!!")
				}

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
			if utils.DebugExecution || utils.DebugAll {
				fmt.Println("==>> Reception d'un ChannelFile")
			}
			return buffer, len(buffer)

		case utils.DownloadFinished:
			return buffer, len(buffer)

		default:
			if utils.DebugExecution || utils.DebugAll {
				log.Println("==>> Reception d'un TypeMsg unknown")
			}
			SendErrorReply(conn, destAddr, idReply, "TypeMsg unknown")
			return nil, -1
		}

	} else if request[4] == utils.HelloRequest || request[4] == utils.PingRequest {
		RTT := utils.RTTi
		Seuil := utils.RTTseuil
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
					fmt.Println("==>> Reception d'un HelloReply")
				}

				// bitmap 4 byte + names qui doit etre au moins 1 byte du coups faut length >=5

				if request[4] == utils.HelloRequest {
					if len(buffer) != (7+int(length)+64) || length <= 4 {
						return nil, -1
					}
					signature := buffer[7+length:]

					// Si la signature différent ignorée le message
					if !(utils.VerifySignature(signature, destPublicKey, buffer[:7+length])) {
						if utils.DebugAll {
							log.Println("PAS LA BONNE SIGNATURE !!!!!!")
						}
						return nil, -1
					}
					return buffer, rp.Size
				} else {
					return buffer, rp.Size
				}

			case <-time.After(time.Duration(RTT) * time.Second):
				if RTT >= Seuil {
					log.Println("Reach RTT seuil retransmission failed")
					if utils.DebugAll {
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

func SendHelloRequest(con *net.UDPConn, destAddr string, destPublicKey *ecdsa.PublicKey, privateKey *ecdsa.PrivateKey) []byte {
	if utils.DebugExecution || utils.DebugAll {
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
		return helloRq
	}

	okreply := func(codeReply uint8) bool {
		return codeReply == utils.HelloReply
	}

	data, _ := SendRequest(con, destAddrUDP, destPublicKey, okreply, getRequest)
	return data

}

func SendPingRequest(conn *net.UDPConn, destAddr string) []byte {
	if utils.DebugExecution || utils.DebugAll {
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
	if utils.DebugExecution || utils.DebugAll {
		log.Println("*** SendRootRequest ***")
	}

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
	if utils.DebugExecution || utils.DebugAll {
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
			DatumRq := utils.GetDatum(binary.BigEndian.Uint32(id), false, false, &utils.Node{}, hash, peer.CryptoKey)
			return DatumRq
		}
		data, x := SendRequest(conn, destAddrUDP, destPublicKey, okreply, getRequest)
		return data, x
	}

}

func SendNatTraversalRequest(conn *net.UDPConn, peerAddr net.Addr, privateKey *ecdsa.PrivateKey) []byte {
	if utils.DebugExecution || utils.DebugAll {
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
	if utils.DebugExecution || utils.DebugAll {
		log.Println("*** SendSecretRequest ***")
	}

	if utils.DebugAll {
		fmt.Println("Mon secret crypto envoyé: ", utils.CryptoKeys.PublicKeyCrypto)
	}

	getRequest := func() []byte {
		id := utils.GenereNewID()
		secret := utils.GetSecret(binary.BigEndian.Uint32(id), false, utils.CryptoKeys.PublicKeyCrypto)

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
	if utils.DebugExecution || utils.DebugAll {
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

		rq := utils.GetChatMsg(binary.BigEndian.Uint32(id), []byte(buf), peer.CryptoKey, privateKey)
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
	if utils.DebugExecution || utils.DebugAll {
		fmt.Println("*** CreateChannelRequest ***")
	}

	id := utils.GenereNewID()
	getRequest := func() []byte {
		rq := utils.GetChannel(binary.BigEndian.Uint32(id), false, true, channel, privateKey)
		return rq
	}

	okreply := func(codeReply uint8) bool {
		return codeReply == utils.PingReply
	}

	data := []byte{}

	for _, peer := range utils.GetPeers() {
		if peer.OkChannel {
			netAddr, err := net.ResolveUDPAddr("udp", peer.Adresse.String())
			if err != nil {
				fmt.Println("Problème lors de la creation de la socket")
				return nil
			}

			data, _ = SendRequest(conn, netAddr, peer.Key, okreply, getRequest)
		}
	}

	return data
}

func SendMembersChannel(conn *net.UDPConn, channel *utils.Channel, privateKey *ecdsa.PrivateKey) []byte {
	if utils.DebugExecution || utils.DebugAll {
		fmt.Println("*** SendMembersChannel ***")
	}
	id := utils.GenereNewID()
	getRequest := func() []byte {
		rq := utils.GetChannel(binary.BigEndian.Uint32(id), true, true, channel, privateKey)
		return rq
	}
	okreply := func(codeReply uint8) bool {
		return codeReply == utils.PingReply
	}

	data := []byte{}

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
	if utils.DebugExecution || utils.DebugAll {
		fmt.Println("*** ExitChannelRequest ***")
	}

	id := utils.GenereNewID()
	getRequest := func() []byte {
		rq := utils.GetChannel(binary.BigEndian.Uint32(id), true, false, channel, privateKey)
		return rq
	}

	okreply := func(codeReply uint8) bool {
		return codeReply == utils.PingReply
	}

	data := []byte{}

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

func SendMessageChannel(conn *net.UDPConn, channelName string, message []byte, isCreator bool, privateKey *ecdsa.PrivateKey) []byte {
	if utils.DebugExecution || utils.DebugAll {
		fmt.Println("*** MessageChannelRequest ***")
	}

	id := utils.GenereNewID()

	okreply := func(codeReply uint8) bool {
		return codeReply == utils.PingReply
	}

	channel := FindChannelByName(channelName)
	data := []byte{}

	if isCreator {
		fmt.Println("Je suis creator donc je vais chiffrer tout ça")
		for i := 0; i < len(channel.Peers); i += 1 {
			peer, _ := utils.GetPeer(channel.Peers[i].String())
			fmt.Println("Peer Name (preuve de la retrouvaille du peer) : ", peer.Name)
			getRequest := func() []byte {
				rq := utils.GetChannelMsg(binary.BigEndian.Uint32(id), message, channelName, peer.CryptoKey, privateKey)
				return rq
			}

			addr, _ := net.ResolveUDPAddr("udp", channel.Peers[i].String())
			data, _ = SendRequest(conn, addr, peer.Key, okreply, getRequest)
		}

		if len(channel.Chat) <= 79 {
			channel.Chat = append(channel.Chat, string(message))
		} else {
			channel.Chat = append(channel.Chat[1:], string(message))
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

		fmt.Println("Peer Name (preuve de la retrouvaille du creator) : ", creatorChannel.Name)
		getRequest := func() []byte {
			rq := utils.GetChannelMsg(binary.BigEndian.Uint32(id), message, channelName, creatorChannel.CryptoKey, privateKey)
			return rq
		}

		data, _ = SendRequest(conn, netAddr, creatorChannel.Key, okreply, getRequest)
	}

	return data
}

func SendDownloadFinished(conn *net.UDPConn, destAddr net.Addr, channelName string, hash []byte, privateKey *ecdsa.PrivateKey) {
	if utils.DebugAll || utils.DebugExecution {
		fmt.Println("*** SendDownloadFinished ***")
	}

	id := utils.GenereNewID()
	downloadFinished := utils.GetDownloadFinished(binary.BigEndian.Uint32(id), channelName, hash)
	downloadFinished = utils.SignMessage(downloadFinished, privateKey)

	okreply := func(codeReply uint8) bool {
		return codeReply == utils.PingReply
	}

	peer, _ := utils.GetPeer(destAddr.String())

	peerAddrUDP, _ := net.ResolveUDPAddr("udp", destAddr.String())
	getRequest := func() []byte {
		return downloadFinished
	}

	SendRequest(conn, peerAddrUDP, peer.Key, okreply, getRequest)
}

func SendDataChannel(conn *net.UDPConn, channelName string, hash []byte, isCreator bool, senderAddr *net.UDPAddr) ([]byte, int) {
	if utils.DebugExecution || utils.DebugAll {
		fmt.Println("*** SendDataChannel ***")
	}

	id := utils.GenereNewID()

	okreply := func(codeReply uint8) bool {
		return codeReply == utils.ChannelFileReply
	}

	hashAsked := hash[7+len(channelName)+1 : 7+len(channelName)+1+32]
	content := SearchHashFromMap(true, channelName, hashAsked)
	var data []byte
	var l int
	channel := FindChannelByName(channelName)
	if isCreator {
		for i := 0; i < len(channel.Peers); i += 1 {
			addr, _ := net.ResolveUDPAddr("udp", channel.Peers[i].String())
			peerDest, _ := utils.GetPeer(channel.Peers[i].String())

			getRequest := func() []byte {
				var DatumReply []byte
				DatumReply = utils.GetChannelFile(binary.BigEndian.Uint32(id), false, content, channel.Name, peerDest.CryptoKey)

				return DatumReply
			}

			utils.FollowUpDownload[string(hash)] += 1
			data, l = SendRequest(conn, addr, peerDest.Key, okreply, getRequest)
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
			return []byte{}, -1
		}

		getRequest := func() []byte {
			var DatumReply []byte
			DatumReply = utils.GetChannelFile(binary.BigEndian.Uint32(id), false, content, channel.Name, creatorChannel.CryptoKey)

			return DatumReply
		}
		utils.FollowUpDownload[string(hash)] += 1
		data, l = SendRequest(conn, netAddr, creatorChannel.Key, okreply, getRequest)
	}

	return data, l
}

func KeepAlive(conn *net.UDPConn, destAddr string) {
	if utils.DebugExecution || utils.DebugAll {
		fmt.Println("*** KEEPALIVE *** with", destAddr)
	}

	fmt.Println("*** KEEPALIVE *** with", destAddr)

	for {
		peer, ok := utils.GetPeer(destAddr)
		if !ok {
			log.Println("disconnected to", destAddr)
			break

		}

		if peer.Name == utils.ServerName {
			utils.MyAddr = GetPeerAdresses(utils.Username)
		}

		if SendPingRequest(conn, destAddr) != nil {
			if utils.DebugAll {
				log.Println("succed : keepalive : ", destAddr)
			}
		} else {
			if utils.DebugAll {
				log.Println("failed : keepalive", destAddr)
			}
			peer, _ := utils.GetPeer(destAddr)
			ok, _ := HandShake(peer.Name, conn)
			if ok {
				if peer.Name == utils.ServerName {
					utils.MyAddr = GetPeerAdresses(utils.Username)
				}
			} else {
				break
			}

		}

		time.Sleep(2 * time.Minute)

	}
	fmt.Println("en of keepAlive  with ", destAddr)

}

func NATTraversal(conn *net.UDPConn, peerAddr string, privateKey *ecdsa.PrivateKey) bool {
	if utils.DebugExecution || utils.DebugAll {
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
	if utils.DebugExecution || utils.DebugAll {
		fmt.Println("*** HANDSHAKE ***")
	}

	peerAddress := GetPeerAdresses(peerName)
	if utils.DebugAll {
		for i, item := range peerAddress {
			fmt.Println(i, ":", item)
		}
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

			data = SendHelloRequest(conn, item, peerPublicKey, utils.PrivateKey)
			if data != nil {
				if utils.DebugAll {
					fmt.Println("Succes de l'envoie du HelloRequest")
				}
				peerAddr = item
				break
			} else {
				if utils.DebugAll {
					fmt.Println("(handshake) NATTraversal")
				}
				NATTraversal(conn, item, utils.PrivateKey)
				data = SendHelloRequest(conn, item, peerPublicKey, utils.PrivateKey)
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
		extensions := binary.BigEndian.Uint32(data[7:11])
		intermediary, crypto, message, channel = utils.GetExtensionsAutorized(uint32(extensions))
		if utils.DebugAll {
			fmt.Println("Mise en place des options choisis")
			fmt.Println("(HandShake)intermediary", intermediary, "crypto", crypto, "message", message, "channel", channel)
		}
	}

	peer, ok := utils.GetPeer(peerAddr)

	addr, err := net.ResolveUDPAddr("udp", peerAddr)
	if err != nil {
		log.Println(err)
		return false, ""
	}

	if !ok {
		if utils.DebugAll {
			fmt.Println("AJOUT D'UN NOUVEAU PEER !!!")
		}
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
	if utils.DebugAll {
		fmt.Println("Creation de la socket udp ...")
		fmt.Println("ok apres ajout dans handshake", ok)
		fmt.Println("intermediary", peer.Intermediary)
		fmt.Println("crypto", peer.OkCrypto)
		fmt.Println("message", peer.OkMessage)
		fmt.Println("channel", peer.OkChannel)
		fmt.Println("Est que l'on va envoyer le secret ?")
	}

	netPeerAddr, _ := net.ResolveUDPAddr("udp", peerAddr)

	if peer != nil && utils.OkConfi && peer.OkCrypto && peer.CryptoKey == nil {
		if utils.DebugAll {
			fmt.Println("ET OUIIIIIIII, ON ENVOIE !!!")
		}
		SendSecretRequest(conn, netPeerAddr)
	}

	return true, peerAddr
}

func ThreadListener(conn *net.UDPConn) {
	if utils.DebugExecution || utils.DebugAll {
		log.Println("*** ThreadListener ***")
	}

	for {
		buffer := make([]byte, 2000)
		n, srcAddr, err := conn.ReadFrom(buffer)
		if err != nil {
			log.Fatal(err)
		}
		if utils.DebugAll || utils.DebugThread {
			log.Println("ThreadListener", n, "octets recieve from", srcAddr.String())
			log.Println("ThreadListener", "type msg ", buffer[4], "id", binary.BigEndian.Uint32(buffer[0:4]))
			log.Println("receive nombre octets receive", n, "from ", srcAddr.String(), "type msg ", buffer[4], "id", binary.BigEndian.Uint32(buffer[0:4]))
		}

		if n < 7 {
			continue
		}
		if buffer[4] == utils.ReplyError {
			fmt.Println("Erreur reçu :", string(buffer[7:]))
			continue
		}

		if utils.DebugThread {
			fmt.Println("(ThreadListener) Listener n to send ", n)
		}

		peer, ok := utils.GetPeer(srcAddr.String())
		if ok {
			peer.ExpireTime = time.Now().Add(5 * time.Minute)
		}
		if !ok || buffer[4] < 128 {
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
			if utils.DebugThread || utils.DebugAll {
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
	if utils.DebugExecution || utils.DebugAll {
		log.Println("*** ThreadHandlerRequest ***")
	}

	for {
		data := <-utils.ChListenToWriteHandlerRequest
		if utils.DebugThread {
			fmt.Println("ThreadHandlerRequest", len(data.Data))
		}
		go func(rq *utils.Datagramme) {
			HandleRequest(conn, rq.SenderAddr, rq.Data, utils.PrivateKey)
		}(data)
	}

}

// thread qui implement la controle de congestion et backoff exponentielle
func ThreadWrite(conn *net.UDPConn, peer *utils.Peer) {
	if utils.DebugExecution || utils.DebugAll {
		log.Println("*** ThreadWrite ***")
	}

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

		// if PEER is disconnected , no need to send request
		_, ok := utils.GetPeer(peer.Adresse.String())
		if !ok {
			log.Println("peer : ", peer.Name, "/", peer.Adresse, "has disconnected")
			break
		}

		// count is size of the request to send   , threadcount is the request waiting acks
		// so count + threadcount need to be lt int(CWND)
		for count+threadcount < int(CWND) {

			select {

			// remplit le tab s'il y a des places libre
			case rq := <-peer.Slidingw.BufferToSend:
				TabToSend = append(TabToSend, rq)
				// create a channel for stop the timer
				key := fmt.Sprintf("%d", binary.BigEndian.Uint32(rq.Rq[0:4]))
				FenetreSended[key] = make(chan bool, 1)

				// count is the number of the rq to send
				count++
				// countRqrec counting number of request
				countRqreci++
				if utils.DebugAll {
					log.Println("Total rq receive ", countRqreci)
				}
				continue
			default:
			}
			// if there are no request to send and non ACKS to receive then we sleep a while
			if count == 0 && countRqreci <= countACKSrec {
				time.Sleep(time.Duration(TimeToCheckRq) * time.Millisecond)
			} else {
				break
			}
		}

		// if the number of request to send is gt CWND
		if count+threadcount > int(CWND) {
			count = max(0, int(CWND)-threadcount)
		}

		// we send all
		for _, rq := range TabToSend[:count] {
			if utils.DebugAll {
				fmt.Println("len rq avant envoi ", len(rq.Rq), "typmsg", rq.Rq[4])
			}
			// envoir
			n, err := conn.WriteTo(rq.Rq, peer.Adresse)

			// recuperer le channel de reply
			key := fmt.Sprintf("%d", binary.BigEndian.Uint32(rq.Rq[0:4]))
			peer.Slidingw.Mu.Lock()
			ChanRp, hasReader := peer.Slidingw.FenetreSended[key]
			peer.Slidingw.Mu.Unlock()

			if utils.DebugThread {
				log.Println("WRITE ", n, "octets to ", peer.Adresse.String(), "typemsg", rq.Rq[4], "id", key)
			}

			if err != nil {
				if utils.DebugThread {
					log.Println(err)
				}
				ChanRp <- &utils.Reply{
					Err: err,
				}
			} else {
				// s'il n'existe de channel raply -> pas de lecteur .
				if !hasReader {
					continue
				}

				stop, hasrq := FenetreSended[key]

				TabWaitAcksCourant[key] = false

				if !hasrq {
					log.Println("pas de stop")
				} else {
					if utils.DebugThread {
						log.Println("encore le stop?", hasrq, "encore attends reply ?", ok)
					}
					threadcount++

					go func(msg *utils.RequestS, stopt chan bool) {
						lancerTimer(msg, timeout, stopt)
					}(rq, stop)
				}

			}
		}

		if count != 0 && utils.DebugThread {
			log.Println("à la fin d'envoie threadcount", threadcount, "taille de fenetre : ", CWND, "count to send ", count)
		}

		TabToSend = TabToSend[count:]

		for {
			select {
			case rp := <-peer.Slidingw.BufferReceive:
				key := fmt.Sprintf("%d", binary.BigEndian.Uint32(rp.Data[0:4]))

				peer.Slidingw.Mu.Lock()
				ChanRp, hasReader := peer.Slidingw.FenetreSended[key]
				peer.Slidingw.Mu.Unlock()

				if hasReader {
					// on suprimer le requete dans la fenetre
					peer.Slidingw.Mu.Lock()
					delete(peer.Slidingw.FenetreSended, key)
					peer.Slidingw.Mu.Unlock()

					ChanRp <- &utils.Reply{
						Data:    rp.Data,
						Timeout: false,
					}
					countACKSrec++

					if CWND < Seuil {
						CWND++
					} else {
						countACKS++
						if countACKS == int(CWND) {
							CWND++
						}
					}
					threadcount--

					if utils.DebugThread {
						log.Println("receive data total rq receive", countRqreci, "total ACKreceive", countACKSrec, "threadlancer", threadcount)
					}
				}

				stop, hasStop := FenetreSended[key]

				if hasStop {
					stop <- true
					delete(FenetreSended, key)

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
				ChanRp, hasReader := peer.Slidingw.FenetreSended[key]
				peer.Slidingw.Mu.Unlock()

				if hasReader {
					select {
					case ChanRp <- &utils.Reply{
						Timeout: true,
					}:
						if utils.DebugAll {
							log.Println("timeout send")
						}
					default:
						if utils.DebugAll {
							log.Println("timeout can't send")
						}

					}
					countACKSrec++
				} else {
					log.Println("PLUS DE CHANEL RTT SEUIL")
				}

				peer.Slidingw.Mu.Lock()
				delete(peer.Slidingw.FenetreSended, key)
				peer.Slidingw.Mu.Unlock()
				delete(FenetreSended, key)

			} else {
				// timeout < RTTseuil faut garder stop
				key := fmt.Sprintf("%d", binary.BigEndian.Uint32(rq.Rq[0:4]))

				peer.Slidingw.Mu.Lock()
				_, hasReader := peer.Slidingw.FenetreSended[key]
				peer.Slidingw.Mu.Unlock()

				if hasReader {
					TabToSend = append(TabToSend, rq)
				}
			}

			_, ok = TabWaitAcksCourant[key]
			if ok {
				threadcount = 0
				TabWaitAcksCourant = make(map[string]bool)
				Seuil = Seuil / 2
				CWND = utils.MSS
			}

		default:
		}
	}

}

func lancerTimer(msgThread *utils.RequestS, timeout chan *utils.RequestS, Stop chan bool) {
	if utils.DebugThread || utils.DebugExecution {
		log.Println("lancerTimer", binary.BigEndian.Uint32(msgThread.Rq[0:4]))
	}

	if utils.DebugThread {
		log.Printf("timeoutrecv ch=%v\n", timeout)
	}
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
		if utils.DebugThread {
			log.Println("timeout Signal envoie ", binary.BigEndian.Uint32(msgThread.Rq[0:4]))
		}

	case <-Stop:
		if utils.DebugThread {
			log.Println("stop thread")
		}
	}

}
