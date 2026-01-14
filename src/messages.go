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
		fmt.Println("*** SendRequest ***")
		fmt.Println("Envoie d'un message de :", destAddr.String())

	}
	//fmt.Println("Qui est :", utils.PeersConnected[destAddr.String()].Name)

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
		//log.Println(peer.Name, peer.Slidingw)
		var rp *utils.Reply

		//fmt.Println(binary.BigEndian.Uint32(request[0:4]))
		//log.Printf("SEND chchannel=%v\n", ChanRp)
		rp = <-ChanRp
		//fmt.Println(binary.BigEndian.Uint32(request[0:4]))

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

		// Teste si on a bien l'entete
		if len(buffer) < 7 {
			log.Println("even have the size of head ( 7 octet)  ignore")
			return nil, -1
		}

		idReply := binary.BigEndian.Uint32(buffer[0:4])
		idRq := binary.BigEndian.Uint32(request[0:4])
		typemsg := buffer[4]

		if !okreply(typemsg) {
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
				return nil, -1
			}

			if utils.DebugGlobal {
				log.Println("h(data)==hashReply")
			}

			typeData := data[0]
			value := data[1:]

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
			return buffer, len(buffer)

		case utils.ReplyError:
			log.Println("==>> Reception d'un ErrorReply")
			log.Println("Message Error", buffer[7+length:])

			return nil, -1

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
		return helloRq
	}

	okreply := func(codeReply uint8) bool {
		return codeReply == utils.HelloReply
	}
	// faire la queue
	data, _ := SendRequest(con, destAddrUDP, destPublicKey, okreply, getRequest)
	//fmt.Println("fin HelloRequest")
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
			DatumRq := utils.GetDatum(binary.BigEndian.Uint32(id), false, false, &utils.Node{}, hash, peer.CryptoKey)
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

	getRequest := func() []byte {
		id := utils.GenereNewID()
		secret := utils.GetSecret(binary.BigEndian.Uint32(id), false, utils.CryptoKeys.PublicKeyCrypto)
		return secret
	}
	dstAddrUDP, _ := net.ResolveUDPAddr("udp", senderAddr.String())

	okreply := func(codeReply uint8) bool {
		return codeReply == 7
	}

	_, n := SendRequest(conn, dstAddrUDP, utils.FindPeer(senderAddr.String()).Key, okreply, getRequest)
	return n
}

// Function returns -1 if error else the code of typeRequest
func HandleRequest(conn *net.UDPConn, senderAddr net.Addr, data []byte, privateKey *ecdsa.PrivateKey) int {
	if utils.DebugGlobal {
		fmt.Println("*** HandleRequest ***")
		fmt.Println("Reception d'un message de :", senderAddr.String())
		//fmt.Println("Qui est :", utils.PeersConnected[senderAddr.String()].Name)
	}

	if len(data) < 7 {
		SendErrorReply(conn, senderAddr, binary.BigEndian.Uint32(data[0:4]), "bad length")
		log.Println("even have the size of head ( 7 octet)  ignore")
		return -1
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
			SendNatTraversalReply(conn, id, data, senderAddr)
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
	if string(sendername) != utils.ServerName {
		newPeer :=
			&utils.Peer{
				Name:         string(sendername),
				Key:          peerPublicKey,
				Adresse:      senderAddr,
				Intermediary: true,
				ExpireTime:   time.Now().Add(5 * time.Minute),
				Slidingw: &utils.SlidingW{
					FenetreSended: make(map[string]chan *utils.Reply),
					BufferToSend:  make(chan *utils.RequestS, 5000),
					BufferReceive: make(chan *utils.Datagramme, 5000),
				},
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
	//node, ty := SearchFromHash(utils.Root, data[7:39], peer)

	content := SearchHashFromMap(data[7:39])
	//log.Println("return node type", node.Type)

	if content == nil {
		DatumReply = utils.SignMessage(utils.GetDatum2(binary.BigEndian.Uint32(data[0:4]), true, false, content, nil, nil), privateKey)
		fmt.Println("Hash unknown !!!")
	} else {
		DatumReply = utils.GetDatum2(binary.BigEndian.Uint32(data[0:4]), true, true, content, nil, peer.CryptoKey)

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

	len := binary.BigEndian.Uint16(data[5:7])
	keyReconstructed, _ := ecdh.P256().NewPublicKey(data[7 : 7+len])
	// faut proteger avec mutex
	peer := utils.PeersConnected[senderAddr.String()]
	peer.CryptoKey = keyReconstructed
	// idem faut proteger avec mutex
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
	getRequest := func() []byte {
		rq := utils.GetChatMsg(binary.BigEndian.Uint32(id), []byte(message), peer.CryptoKey, privateKey)
		return rq
	}
	okreply := func(codeReply uint8) bool {
		return codeReply == utils.PingReply
	}
	data, _ := SendRequest(conn, destAddrUDP, nil, okreply, getRequest)
	return data

}

func KeepAlive(conn *net.UDPConn, destAddr string) {
	fmt.Println("*** KEEPALIVE ***")

	for {
		_, ok := utils.GetPeer(destAddr)
		if !ok {
			log.Println("disconnected to", destAddr)
			break

		}

		if SendPingRequest(conn, destAddr) != nil {
			if utils.DebugGlobal {
				log.Println("succed : keepalive")
			}
		} else {
			if utils.DebugGlobal {
				log.Println("failed : keepalive")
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
	// *** *** *** *** *** *** *** *** *** *** *** *** *** *** ***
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
	for _, item := range peerAddress {
		if item == "" {
			log.Println(peerName + " adresses : NO ONE IS reacheable ")
			return false, ""
		} else {

			if SendHelloRequest(conn, peerName, item, peerPublicKey, utils.PrivateKey) != nil {
				peerAddr = item
				break
			} else {
				NATTraversal(conn, item, utils.PrivateKey)
				if SendHelloRequest(conn, peerName, item, peerPublicKey, utils.PrivateKey) != nil {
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

	peer, ok := utils.GetPeer(peerAddr)

	addr, err := net.ResolveUDPAddr("udp", peerAddr)
	if err != nil {
		log.Println(err)
		return false, ""
	}

	if !ok {
		newPeer := &utils.Peer{
			Name:       peerName,
			Key:        peerPublicKey,
			Adresse:    addr,
			ExpireTime: time.Now().Add(5 * time.Minute),
			Slidingw: &utils.SlidingW{
				FenetreSended: make(map[string]chan *utils.Reply),
				BufferToSend:  make(chan *utils.RequestS, 5000),
				BufferReceive: make(chan *utils.Datagramme, 5000),
			},
		}
		utils.AddPeerConnected(newPeer)
		go KeepAlive(conn, peerAddr)
		go ThreadWrite(conn, newPeer)
	} else {
		peer.ExpireTime = time.Now().Add(5 * time.Minute)
	}

	return true, peerAddr
}

func ThreadListener(conn *net.UDPConn) {
	log.Println("*** ThreadListener ***")

	for {
		buffer := make([]byte, 1500)
		n, srcAddr, err := conn.ReadFrom(buffer)
		if err != nil {
			log.Fatal(err)
		}
		if utils.DebugGlobal {
			log.Println("****ThreadListener*******")
			log.Println("ThreadListener", n, "octets recieve from", srcAddr.String())
			log.Println("ThreadListener", "type msg ", buffer[4], "id", binary.BigEndian.Uint32(buffer[0:4]))

		}
		//log.Println("ThreadListener", "type msg ", buffer[4], "id", binary.BigEndian.Uint32(buffer[0:4]))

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
			peer.ExpireTime = time.Now().Add(5 * time.Minute)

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

	var mu sync.Mutex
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
			_, err := conn.WriteTo(rq.Rq, peer.Adresse)
			key := fmt.Sprintf("%d", binary.BigEndian.Uint32(rq.Rq[0:4]))
			//log.Println("send ", n, "octet", " to ", peer.Adresse)
			peer.Slidingw.Mu.Lock()
			ChanRp := peer.Slidingw.FenetreSended[key]
			peer.Slidingw.Mu.Unlock()

			if err != nil {
				log.Println(err)
				ChanRp <- &utils.Reply{
					Err: err,
				}

			} else {
				threadcount++
				mu.Lock()
				stop, ok := FenetreSended[key]
				mu.Unlock()
				TabWaitAcksCourant[key] = false

				if !ok {
					stop = make(chan bool, 1)
					mu.Lock()
					FenetreSended[key] = stop
					mu.Unlock()
					go func(msg *utils.RequestS, stopt chan bool) {
						lancerTimer(msg, timeout, stopt)
					}(rq, stop)
				} else {
					go func(msg *utils.RequestS, stopt chan bool) {
						lancerTimer(msg, timeout, stopt)
					}(rq, stop)
				}

			}

		}

		TabToSend = TabToSend[count:]

		// vider le bufferReceive
		for {

			select {
			case rp := <-peer.Slidingw.BufferReceive:
				key := fmt.Sprintf("%d", binary.BigEndian.Uint32(rp.Data[0:4]))

				peer.Slidingw.Mu.Lock()
				ChanRp, ok1 := peer.Slidingw.FenetreSended[key]
				stop, ok := FenetreSended[key]
				peer.Slidingw.Mu.Unlock()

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
					delete(FenetreSended, key)
					peer.Slidingw.Mu.Unlock()

					//log.Println("after chanRP")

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

		for {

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
					delete(FenetreSended, key)
					peer.Slidingw.Mu.Unlock()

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
			break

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
