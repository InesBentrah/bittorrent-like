package utils

import (
	"bufio"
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
			return peer
		}
	}

	return nil
}

func FindPeerByName(peerName string) *Peer {
	for _, peer := range PeersConnected {
		if peer.Name == peerName {
			return peer
		}
	}

	return nil
}

func AddPeerConnected(newpeer *Peer) {
	MuPeerC.Lock()
	defer MuPeerC.Unlock()
	PeersConnected[newpeer.Adresse] = newpeer
	NameAddrConnect[newpeer.Name] = newpeer.Adresse
}

func GetPeer(addr string) (*Peer, bool) {
	MuPeerC.Lock()
	defer MuPeerC.Unlock()
	value, ok := PeersConnected[addr]
	return value, ok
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
			listToclean = append(listToclean, *item)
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

func BoolToInt(x bool) int {
	if x {
		return 1
	} else {
		return 0
	}
}

func GetExtensionsAutorized(extensions uint32) (bool, bool, bool, bool) {
	bit0 := extensions&(1<<1) != 0
	bit1 := extensions&(1<<2) != 0
	bit2 := extensions&(1<<3) != 0
	bit3 := extensions&(1<<4) != 0

	return bit0, bit1, bit2, bit3
}

func AskConfirmation(queston string, scan *bufio.Scanner) bool {
	reponse := ""

	for {
		fmt.Print(queston + " (y/n)")
		scan.Scan()
		reponse = scan.Text()

		if reponse == "y" || reponse == "n" {
			return reponse == "y"
		}
	}
}
