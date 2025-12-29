package main

import (
	"bufio"
	"crypto/ecdsa"
	"encoding/binary"
	"fmt"
	"log"
	"net"
	"os"
	"protocoles-internet/src"
	"protocoles-internet/utils"
	"time"
)

var privateKey *ecdsa.PrivateKey = utils.GeneratePrivateKey()
var publicKey *ecdsa.PublicKey = utils.GetPublicKey(privateKey)

var addrLocal *net.Addr = nil
var addrRemote *net.Addr = nil

func ThreadControl() {
	for {

		select {
		case rq := <-utils.ChWriteToControl:
			idstr := fmt.Sprintf("%d", rq.Idrq)
			utils.FenetreSended[idstr+":"+rq.DestAddr] = make(chan utils.Datagramme)
			rq.Oksend <- true
		case rp := <-utils.ChListenToControl:
			log.Println("Control receive rp")
			id := binary.BigEndian.Uint32(rp.Data[0:4])
			idstr := fmt.Sprintf("%d", id)
			key := string(idstr) + ":" + rp.SenderAddr.String()
			value, ok := utils.FenetreSended[key]
			if ok {
				value <- rp
			}
			delete(utils.FenetreSended, key)
		case rqTodelete := <-utils.ChDeleteRq:
			delete(utils.FenetreSended, rqTodelete)
		}

	}

}

func ThreadListener(conn *net.UDPConn) {
	log.Println("*** ThreadListener ***")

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
		if utils.ThreadDebug {
			fmt.Println("(ThreadListener) Listener n to send ", n)
		}
		dataTosend := utils.Datagramme{Data: buffer[:n], SenderAddr: srcAddr, Size: n}
		if typemsg < 128 {
			utils.ChListenToWriteHandlerRequest <- dataTosend
		} else {
			utils.ChListenToControl <- dataTosend
		}

	}

}

func ThreadHandlerRquest(conn *net.UDPConn) {
	for {
		data := <-utils.ChListenToWriteHandlerRequest
		if utils.ThreadDebug {
			fmt.Println("ThreadHandlerRequest", len(data.Data))
		}
		src.HandleRequest(conn, data.SenderAddr, data.Data, privateKey)
	}

}

func HandShake(peerName string, conn *net.UDPConn) (bool, string) {
	if utils.Debug {
		fmt.Println("*** HANDSHAKE ***")
	}
	peerAddress := src.GetPeerAdresses(peerName)
	for i, item := range peerAddress {
		fmt.Println(i, ":", item)
	}
	if len(peerAddress) <= 1 {
		log.Println(peerName + ": " + "hasn't register adresses")
		return false, ""
	}

	// TO GET PUBLIC KEY
	key := src.GetCryptographickeys(peerName)
	if key == nil {
		fmt.Println("key nil", key)
		log.Fatal("Can't have key of Server")
	}
	peerPublicKey := utils.ParsePublicKey(key)

	// Envoi HelloRequest. Comme on est en UDP ,
	// une mécanisme de retransmission  est implémenté en backoff exponentielle
	// Mais qu'il faut aussi mettre des mecanisme si on recoit d'autre requete lorsqu'on attends de recevoir le reply

	utils.MuPWC.Lock()
	okHanShake := make(chan bool)
	utils.PeersWaitToConnect[peerName] = okHanShake

	utils.MuPWC.Unlock()

	var peerAddr string
	for _, item := range peerAddress {
		if item == "" {
			log.Println(peerName + " adresses : NO ONE IS reacheable ")
			return false, ""
		} else {
			if src.SendHelloRequest(conn, peerName, item, peerPublicKey, privateKey) != nil {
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
		utils.PeersMaintainConnection[peerAddr] = time.Now().Add(3 * time.Minute)
	}
	utils.MuPWC.Lock()
	delete(utils.PeersWaitToConnect, peerAddr)
	utils.MuPWC.Unlock()

	return ok, peerAddr
}

func main() {

	// boucle to enter a peername
	scan := bufio.NewScanner(os.Stdin)
	for {
		fmt.Print("Enter a peername to subscribe please :")
		scan.Scan()
		utils.Username = scan.Text()
		fmt.Println("You enter name \"" + utils.Username + "\"")
		if src.Subscribe(utils.Username, publicKey) {
			go func() {
				for {
					time.Sleep(10 * time.Minute)
					if src.Subscribe(utils.Username, publicKey) {
						fmt.Println("Succeed to publish key")
					}
				}
			}()
			break
		} else {
			fmt.Println("The name has already used , try an another")
		}
	}

	utils.Root = src.ChooseRoot()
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
		utils.AddrServeur, err = net.ResolveUDPAddr("udp", peerAddr)
		go src.KeepAlive(conn, peerAddr)
		go func() {
			for {
				time.Sleep(10 * time.Minute)
				if src.Subscribe(utils.Username, publicKey) {
					fmt.Println("Published the key")
				} else {
					fmt.Println("Not published ")
				}
			}

		}()
	}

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
}
