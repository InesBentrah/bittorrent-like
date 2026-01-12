package utils

import (
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"io"
	"net"
	"os"
	"time"
)

/* *** Peers, Mutex, file's manipulation and ID request *** */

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

func FindPeer(peerAddr string) *Peer {
	for _, peer := range PeersConnected {
		if peer.Adresse == peerAddr {
			return &peer
		}
	}

	return nil
}

func FindPeerByName(peerName string) *Peer {
	for _, peer := range PeersConnected {
		if peer.Name == peerName {
			return &peer
		}
	}

	return nil
}

func AddPeerConnected(newpeer *Peer) {
	MuPeerC.Lock()
	defer MuPeerC.Unlock()
	PeersConnected[newpeer.Adresse] = *newpeer
	NameAddrConnect[newpeer.Name] = newpeer.Adresse
}

func GetPeer(addr string) (*Peer, bool) {
	MuPeerC.Lock()
	defer MuPeerC.Unlock()
	value, ok := PeersConnected[addr]
	return &value, ok
}

func GetPeerAddr(peername string) (string, bool) {
	MuPeerC.Lock()
	defer MuPeerC.Unlock()
	value, ok := NameAddrConnect[peername]
	return value, ok

}

func RemovePeerConnected(peername string) bool {
	MuPeerC.Lock()
	defer MuPeerC.Unlock()
	peeradr, ok := NameAddrConnect[peername]
	delete(PeersConnected, peeradr)
	return ok

}

func CleanPeerConnected() {
	MuPeerC.Lock()
	defer MuPeerC.Unlock()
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

func CreateFileFromContent(peerName string, fileName string, data []byte) bool {
	_, err := os.Stat("Downloads")
	if err != nil && os.IsNotExist(err) {
		fmt.Println("=>> Creation du dossier")
		os.Mkdir("Downloads", 0755)
	}

	_, err = os.Stat("Downloads" + "/" + peerName)
	if err != nil && os.IsNotExist(err) {
		fmt.Println("=>> Creation du dossier")
		os.Mkdir("Downloads"+"/"+peerName, 0755)
	}

	fic, err := os.Create("Downloads/" + peerName + "/" + fileName)
	if err != nil {
		fmt.Printf("%q\n", fileName)
		fmt.Println("(CreateFileFromContent) Error while creating the file named "+fileName+" : ", err)
		return false
	}
	defer fic.Close()

	_, err = fic.Write(data)
	if err != nil {
		fmt.Println("(CreateFileFromContent) Error while writing the file named "+fileName+" : ", err)
		return false
	}

	return true
}

func ContentFile(name string) []byte {
	file, err := os.ReadFile(name)
	if err == os.ErrNotExist {
		fmt.Println("Error while opening the non existing file %s", name)
		return nil
	}
	if err != nil {
		fmt.Println("(ContentFile) Error while opening the file %s : ", name, err)
		return nil
	}

	return file
}

func CopyFile(src string, dst string) bool {
	fic, err := os.Open(src)
	if err != nil {
		fmt.Println("(copyFileOpen) Error while opening the file %s : ", src, err)
		return false
	}
	defer fic.Close()

	_, err = os.Stat(dst)
	if err != nil && os.IsNotExist(err) {
		os.Mkdir("out", 0755)
	}

	fic2, err := os.Create(dst)
	if err != nil {
		fmt.Println("(copyFileCreate)Error while creating the file %s : ", dst, err)
		return false
	}
	defer fic2.Close()

	_, err = io.Copy(fic2, fic)
	if err != nil {
		fmt.Println("(copyFileCopy)Error while copying the file %s to %s : ", src, dst, err)
		return false
	}

	return true
}

func GetHashOfNode(node Node) []byte {
	data := append([]byte{byte(node.Type)}, node.Content...)
	res := sha256.Sum256(data)
	return res[:]
}

func PeerIsInChannel(name string, peerName string, addrs []string) int {
	for _, channel := range Channels {
		for i, p := range channel.Peers {
			if p.Name == peerName && ContainsSlice([]string{p.Adresse}, addrs) {
				return i
			}
		}
	}
	return -1
}

func AddPeerToChannel(name string, peer *Peer, addrs []string) {
	for _, channel := range Channels {
		if channel.Name == name {
			isIn := PeerIsInChannel(name, peer.Name, addrs)

			if isIn != -1 {
				channel.Peers = append(channel.Peers, peer)
			}

			return
		}
	}
	fmt.Println("Channel not found!!!!")
}

func RemovePeerToChannel(name string, peer *Peer, addrs []string) {
	for _, channel := range Channels {
		if channel.Name == name {
			indexPeer := PeerIsInChannel(name, peer.Name, addrs)

			if indexPeer != -1 {
				channel.Peers = append(channel.Peers[:indexPeer], channel.Peers[indexPeer+1:]...)
			}

			return
		}
	}
	fmt.Println("Channel not found!!!!")
}

func FindChannelByName(name string) *Channel {
	for _, channel := range Channels {
		if channel.Name == name {
			return channel
		}
	}

	return nil
}

func ContainsSlice(tab1, tab2 []string) bool {
	x := len(tab1)
	if len(tab2) > x {
		x = len(tab2)
	}

	set := make(map[string]struct{}, x)

	if x == len(tab1) {
		for _, y := range tab1 {
			set[y] = struct{}{}
		}
		for _, y := range tab2 {
			if _, ok := set[y]; !ok {
				return false
			}
		}

	} else {
		for _, y := range tab2 {
			set[y] = struct{}{}
		}
		for _, y := range tab1 {
			if _, ok := set[y]; !ok {
				return false
			}
		}
	}

	return true
}
