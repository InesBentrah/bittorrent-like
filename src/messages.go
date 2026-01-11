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

func SendRequest(conn *net.UDPConn, destAddr *net.UDPAddr, destPublicKey *ecdsa.PublicKey, okreply func(uint8) bool, getrequest func() []byte) ([]byte, int) {
	fmt.Println("*** SendRequest ***")

	fmt.Println("Envoie d'un message de :", destAddr.String())
	//fmt.Println("Qui est :", utils.PeersConnected[destAddr.String()].Name)

	var buffer []byte

	peer, ok := utils.GetPeer(destAddr.String())
	request := getrequest()

	if ok {
		peer.ExpireTime = time.Now().Add(5 * time.Minute)

		ChanRp := make(chan *utils.Reply)
		Rq := &utils.RequestS{
			GetRq:  getrequest,
			Rq:     request,
			WaitRp: ChanRp,
			Rp:     nil,
			RTT:    utils.RTTi,
		}

		peer.Slidingw.BufferToSend <- Rq
		fmt.Println("SendRequest AVANT <-chanRp")
		rp := <-ChanRp
		fmt.Println("SendRequest APREs <-chanRp")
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
			return buffer, len(buffer)

		case utils.RootReply:
			fmt.Println("==>> Reception d'un RootReply ")
			// il faut qu'il nous retourne une string de 32 byte
			if len(buffer) != (7+int(length)+64) || length != 32 {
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
			fmt.Println("==>> NoDataReply")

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
			log.Println("==>> Reception d'un PingReply ")
			return buffer, len(buffer)

		case utils.DataReply:
			log.Println("==>> Reception d'un DataReply")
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
		fmt.Println("dans la partie SENDRequest helloRequest ")
		RTT := utils.RTTi
		Seuil := utils.RTTseuil

		for {
			request = getrequest()
			key := fmt.Sprintf("%d:%s", binary.BigEndian.Uint32(request[0:4]), destAddr.String())
			ChanRp := make(chan *utils.Datagramme)
			utils.MuH.Lock()
			utils.HelloRpMap[key] = ChanRp
			utils.MuH.Unlock()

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
	data, _ := SendRequest(con, destAddrUDP, destPublicKey, okreply, getRequest)
	fmt.Println("fin HelloRequest")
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
		data, x := SendRequest(conn, destAddrUDP, destPublicKey, okreply, getRequest)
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

	ChanRp := make(chan *utils.Reply)
	peer, ok := utils.GetPeer(senderAddr.String())
	if ok {
		rq := &utils.RequestS{
			GetRq:  nil,
			Rq:     nil,
			WaitRp: ChanRp,
			Rp: &utils.Reply{
				Data:    pingreply,
				Timeout: false,
				N:       0,
				Err:     nil,
			},
		}

		peer.Slidingw.BufferToSend <- rq
		rp := <-ChanRp
		if rp.Err != nil || rp.Timeout {
			log.Println(rp.Err)
			return -1
		}
		if utils.DebugGlobal {
			log.Println(" WriteTo len ", rp.N)
		}

	} else {
		n, err := conn.WriteTo(pingreply, senderAddr)
		if err != nil {
			log.Println(err)
			return -1
		}
		if utils.DebugGlobal {
			fmt.Println("pingReply : ", n)
		}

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
	_, okConnect := utils.GetPeer(senderAddr.String())

	if string(sendername) != utils.ServerName && !okConnect {
		newPeer :=
			&utils.Peer{
				Name:         string(sendername),
				Key:          peerPublicKey,
				Adresse:      senderAddr,
				Intermediary: true,
				ExpireTime:   time.Now().Add(5 * time.Minute),
				Slidingw: &utils.SlidingW{
					BufferToSend:  make(chan *utils.RequestS, 5000),
					BufferReceive: make(chan *utils.Datagramme, 5000),
					BufferRp:      make(chan *utils.Datagramme, 5000),
				},
			}
		go ThreadWrite(conn, newPeer)
		go ThreadHandlerRequest(conn, newPeer)
		utils.AddPeerConnected(newPeer)

	}

	rpdata := utils.GetHello(id, true, utils.Username, privateKey)
	rp := &utils.Reply{
		Data: rpdata,
	}

	ChanRp := make(chan *utils.Reply)
	peer, ok := utils.GetPeer(senderAddr.String())
	if ok {

		rq := &utils.RequestS{
			GetRq:  nil,
			Rq:     nil,
			WaitRp: ChanRp,
			Rp:     rp,
		}

		peer.Slidingw.BufferToSend <- rq
		rp = <-ChanRp
		if rp.Err != nil || rp.Timeout {
			log.Println(rp.Err)
			return -1
		}

	} else {
		rpdata := utils.GetHello(id, true, utils.Username, privateKey)

		if string(sendername) == utils.ServerName && fisrtHandshake {
			n, err := conn.WriteTo(rpdata, senderAddr)
			if err != nil {
				log.Println(err)
				return -1
			}
			if utils.DebugGlobal {
				log.Println("SendHelloReply:", n)
			}
			utils.OkHelloRequestServer <- true

		}
	}

	if utils.DebugGlobal {
		log.Println("HandleRequest HELLOREPLY len(msg) send", rp.N)
	}

	return 1
}

func SendRootReply(conn *net.UDPConn, senderAddr net.Addr, id uint32, privateKey *ecdsa.PrivateKey) int {
	fmt.Println("*** SendRootReply ***")

	fmt.Println("(Root Reply) SenderAddr : ", senderAddr.String())
	if senderAddr == nil {
		fmt.Println("PAS D4ADRESSE DE RETOUR!!!")
		return -1
	}

	hash := utils.GetHashOfNode(*utils.Root)
	if utils.DebugGlobal {
		fmt.Println("hash to reply", hash)
	}
	rpdata := utils.GetRoot(id, true, hash)
	rp := &utils.Reply{
		Data: rpdata,
	}

	ChanRp := make(chan *utils.Reply)
	peer, _ := utils.GetPeer(senderAddr.String())
	rq := &utils.RequestS{
		GetRq:  nil,
		Rq:     nil,
		WaitRp: ChanRp,
		Rp:     rp,
	}

	peer.Slidingw.BufferToSend <- rq
	rp = <-ChanRp
	if rp.Err != nil || rp.Timeout {
		log.Println(rp.Err)
		return -1
	}

	if utils.DebugGlobal {
		log.Println("HandleRequest ROOTREPLY len(msg) send ", rp.N)
	}

	return rp.N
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

	length := binary.BigEndian.Uint16(data[5:7])
	if length != 32 {
		SendErrorReply(conn, senderAddr, id, "bad length")
		return -1
	}

	if utils.DebugGlobal {
		fmt.Println("Hash demandé : ", data[7:39])

	}
	node, ty := SearchFromHash(utils.Root, data[7:39], peer)

	if ty == -1 {
		DatumReply = utils.SignMessage(utils.GetDatum(binary.BigEndian.Uint32(data[0:4]), true, false, *node, nil, nil), privateKey)
		fmt.Println("Hash unknown !!!")
	} else {
		DatumReply = utils.GetDatum(binary.BigEndian.Uint32(data[0:4]), true, true, *node, nil, peer.CryptoKey)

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

	rp := &utils.Reply{
		Data: DatumReply,
	}

	ChanRp := make(chan *utils.Reply)
	rq := &utils.RequestS{
		GetRq:  nil,
		Rq:     nil,
		WaitRp: ChanRp,
		Rp:     rp,
	}

	peer.Slidingw.BufferToSend <- rq
	rp = <-ChanRp
	if rp.Err != nil || rp.Timeout {
		log.Println(rp.Err)
		return -1
	}
	return rp.N
}

func SendErrorReply(conn *net.UDPConn, senderAddr net.Addr, id uint32, msg string) int {
	if utils.DebugGlobal {
		fmt.Println("*** SendErrorReply ***")
	}
	ErrorReply := utils.GetError(id, msg)
	peer, _ := utils.GetPeer(senderAddr.String())

	rp := &utils.Reply{
		Data: ErrorReply,
	}

	ChanRp := make(chan *utils.Reply)
	rq := &utils.RequestS{
		GetRq:  nil,
		Rq:     nil,
		WaitRp: ChanRp,
		Rp:     rp,
	}

	peer.Slidingw.BufferToSend <- rq
	rp = <-ChanRp
	if rp.Err != nil || rp.Timeout {
		log.Println(rp.Err)
		return -1
	}

	return rp.N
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
		peerAddrUDP, err := net.ResolveUDPAddr("udp", peerAddr)
		if err != nil {
			log.Println(err, "SendNatTraversalIntermediary")
			return nil
		}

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
		log.Println("not ipv4 not ipv8")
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

	rp := &utils.Reply{
		Data: secretReply,
	}

	ChanRp := make(chan *utils.Reply)
	rq := &utils.RequestS{
		GetRq:  nil,
		Rq:     nil,
		WaitRp: ChanRp,
		Rp:     rp,
	}
	peer.Slidingw.BufferToSend <- rq

	rp = <-ChanRp
	if rp.Err != nil {
		log.Println(rp.Err)
		return -1
	}
	return rp.N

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
				BufferToSend:  make(chan *utils.RequestS, 5000),
				BufferReceive: make(chan *utils.Datagramme, 5000),
				BufferRp:      make(chan *utils.Datagramme, 5000),
			},
		}
		utils.AddPeerConnected(newPeer)
		go KeepAlive(conn, peerAddr)
		go ThreadWrite(conn, newPeer)
		go ThreadHandlerRequest(conn, newPeer)

		peer, ok = utils.GetPeer(peerAddr)

	} else {
		peer.ExpireTime = time.Now().Add(5 * time.Minute)
		utils.AddPeerConnected(peer)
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
			log.Println("ThreadListener", "type msg ", buffer[4])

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
		if !ok {
			if buffer[4] < 128 {
				go func(data []byte) {
					HandleRequest(conn, srcAddr, data, utils.PrivateKey)
				}(buffer[:n])
			} else {
				key := fmt.Sprintf("%d:%s", binary.BigEndian.Uint32(buffer[0:4]), srcAddr.String())
				utils.MuH.Lock()
				rpChan, ok := utils.HelloRpMap[key]
				utils.MuH.Unlock()
				if ok {
					rpChan <- &utils.Datagramme{
						Data:       buffer[:n],
						Size:       n,
						SenderAddr: srcAddr,
					}
				}

			}

		} else {
			peer.Slidingw.BufferReceive <- &utils.Datagramme{
				Data:       buffer[:n],
				Size:       n,
				SenderAddr: srcAddr,
			}

		}

	}

}

func ThreadHandlerRequest(conn *net.UDPConn, peer *utils.Peer) {

	for {
		_, ok := utils.GetPeer(peer.Adresse.String())
		if !ok {
			log.Println(peer.Name, "disconnected", "end of handlerRequest")
			break
		}
		data := <-peer.Slidingw.BufferReceive
		if data.Data[4] < 128 {
			go func(rq *utils.Datagramme) {
				HandleRequest(conn, peer.Adresse, rq.Data, utils.PrivateKey)
			}(data)

		} else {
			peer.Slidingw.BufferRp <- data
		}

	}

}

// thread qui implement la controle de congestion et backoff exponentielle

func ThreadWrite(conn *net.UDPConn, peer *utils.Peer) {
	log.Println("lancer ThreadWrite")

	CWND := utils.MSS
	Seuil := utils.Seuil

	var mu sync.Mutex
	var FenetreSended map[string]chan *utils.Datagramme = make(map[string]chan *utils.Datagramme)
	var FenetreSended2 map[string]*utils.RequestS = make(map[string]*utils.RequestS)
	var TabToSend []*utils.RequestS = []*utils.RequestS{}
	timeout := make(chan *utils.RequestS, 1000)

	countACKS := 0
	for {
		peer, ok := utils.GetPeer(peer.Adresse.String())
		if !ok {
			log.Println("peer : ", peer.Name, "/", peer.Adresse, "has disconnected")
			break
		}
		var tmp []*utils.RequestS
		for _, item := range TabToSend {

			if item.Rp == nil && item.RTT < utils.RTTseuil {
				tmp = append(tmp, item)
			} else {
				log.Println("item rp", item.Rp != nil, "timeout", item.RTT >= utils.RTTseuil, "objet traiter ou annuler")
				if item.Rp != nil && item.Rq == nil {
					log.Println("send reply")

				} else if item.Rp != nil {
					log.Println("send rq and receive rp")
				} else {
					log.Println("time out")

				}

			}
		}
		TabToSend = tmp
		count := 0
		if len(TabToSend) < int(CWND) {
			for {
				select {
				case rq := <-peer.Slidingw.BufferToSend:
					rq.RTT = utils.RTTi
					TabToSend = append(TabToSend, rq)
					log.Println("receive a rq")
					count++

					if count < int(CWND) {
						continue
					}

				default:

				}
				break

			}

		} else {
			count = int(CWND)
		}

		//fmt.Println(len(TabToSend))

		for _, msg := range TabToSend[:count] {
			if msg.Rq == nil {
				n, err := conn.WriteTo(msg.Rp.Data, peer.Adresse)
				msg.Rp.Err = err
				msg.Rp.N = n
				msg.WaitRp <- msg.Rp
			} else {
				go func(msgt *utils.RequestS) {
					doRequest(msgt, timeout, peer, FenetreSended, FenetreSended2, &mu, conn)
				}(msg)

			}
		}
		TabToSend = TabToSend[count:]

		//fmt.Println("fin de boucle")
		select {
		case rq := <-timeout:
			//fmt.Println("recu timeout")
			TabToSend = append(TabToSend, rq)
			CWND = utils.MSS
			Seuil = Seuil / 2
		case rp := <-peer.Slidingw.BufferRp:
			key := fmt.Sprintf("%d", binary.BigEndian.Uint32(rp.Data[0:4]))
			mu.Lock()
			rq, ok1 := FenetreSended2[key]
			chanRP, ok2 := FenetreSended[key]
			mu.Unlock()
			if ok1 && ok2 {
				chanRP <- rp
				rq.WaitRp <- &utils.Reply{
					Data:    rp.Data,
					Timeout: false,
					N:       rp.Size,
					Err:     nil,
				}
			}
			if CWND < Seuil {
				CWND++

			} else {
				countACKS++
				if countACKS == int(CWND) {
					CWND++
					countACKS = 0
				}
			}
		default:

		}

	}

}

func doRequest(msgThread *utils.RequestS, timeout chan *utils.RequestS, peer *utils.Peer, FenetreSended map[string]chan *utils.Datagramme, FenetreSended2 map[string]*utils.RequestS, mu *sync.Mutex, conn *net.UDPConn) {
	if msgThread == nil {
		fmt.Println(msgThread)
	}

	key := fmt.Sprintf("%d", binary.BigEndian.Uint32(msgThread.Rq[0:4]))

	waitRp := make(chan *utils.Datagramme, 1)

	mu.Lock()
	FenetreSended[key] = waitRp
	FenetreSended2[key] = msgThread
	mu.Unlock()
	n, err := conn.WriteTo(msgThread.Rq, peer.Adresse)
	log.Println(key, "write to ", peer.Adresse.String())
	if err != nil {
		log.Println(err)
		msgThread.WaitRp <- &utils.Reply{
			Data: nil,
			Err:  err,
			N:    n,
		}
	}
	select {
	case <-time.After(time.Duration(msgThread.RTT) * time.Second):
		msgThread.RTT = msgThread.RTT * 2
		log.Println("envoie time out")
		timeout <- msgThread
		log.Println("apres time out")

	case <-waitRp:
		log.Println("in the thread receive rp")
	}
	fmt.Println("fin thread")

}
