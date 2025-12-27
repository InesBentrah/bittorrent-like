package utils

import (
	"crypto/rand"
	"net"
	"time"
)

/* *** Peers, Mutex and ID request *** */

func GenereNewID() []byte {
	id := make([]byte, 4)
	rand.Read(id)
	return id
}

func FindNamePeer(con net.Conn, peers map[string]Peer) string {
	addrSender := con.RemoteAddr().String()
	for _, peer := range peers {
		if peer.Adresse == addrSender {
			return peer.Name
		}
	}

	return ""
}

func AddPeerConnected(newpeer Peer) {
	muPeerC.Lock()
	defer muPeerC.Unlock()
	PeersConnected[newpeer.Adresse] = newpeer
	NameAddrConnect[newpeer.Name] = newpeer.Adresse
}

func GetPeer(addr string) (Peer, bool) {
	muPeerC.Lock()
	defer muPeerC.Unlock()
	value, ok := PeersConnected[addr]
	return value, ok
}

func GetPeerAddr(peername string) (string, bool) {
	muPeerC.Lock()
	defer muPeerC.Unlock()
	value, ok := NameAddrConnect[peername]
	return value, ok

}

func CleanPeerConnected() {
	muPeerC.Lock()
	defer muPeerC.Unlock()
	listToclean := []Peer{}
	for _, item := range PeersConnected {
		if item.ExpireTime.Before(time.Now()) {
			listToclean = append(listToclean, item)
		}
	}

	for _, item := range listToclean {
		adr := item.Adresse
		name := item.Name
		delete(PeersConnected, adr)
		delete(NameAddrConnect, name)
	}
}
