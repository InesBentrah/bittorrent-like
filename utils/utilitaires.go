package utils

import (
	"bufio"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"os"
	"sync"
	"time"
)

/* *** Peers, Mutex, file's manipulation and ID request *** */

var iSN uint32 = 0
var mu sync.Mutex

func GenereNewID() []byte {
	mu.Lock()
	defer mu.Unlock()
	if iSN == 0 {
		i := make([]byte, 4)
		rand.Read(i)
		iSN = binary.BigEndian.Uint32(i)
	}
	id := make([]byte, 4)
	iSN++
	binary.BigEndian.PutUint32(id, iSN)

	return id
}

func FindPeer(peerAddr string) *Peer {
	MuPeerC.Lock()
	defer MuPeerC.Unlock()
	for _, peer := range PeersConnected {
		if peer.Adresse.String() == peerAddr {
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
	PeersConnected[newpeer.Adresse.String()] = newpeer
	NameAddrConnect[newpeer.Name] = newpeer.Adresse.String()
}

func GetPeer(addr string) (*Peer, bool) {
	MuPeerC.Lock()
	defer MuPeerC.Unlock()
	value, ok := PeersConnected[addr]
	return value, ok
}

func GetPeers() []*Peer {
	MuPeerC.Lock()
	defer MuPeerC.Unlock()

	var res []*Peer

	for _, peer := range PeersConnected {
		res = append(res, peer)
	}

	return res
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
	if ok {
		delete(PeersConnected, peeradr)
		delete(NameAddrConnect, peername)
	}
	return ok

}

func CleanPeerConnected() {
	MuPeerC.Lock()
	defer MuPeerC.Unlock()
	listToclean := []*Peer{}
	for _, item := range PeersConnected {
		if item.ExpireTime.Before(time.Now()) {
			if DebugPeers {
				fmt.Println("dans le clean connected", item.Name, ":", item.ExpireTime)
			}

			listToclean = append(listToclean, item)
		}
	}

	for _, item := range listToclean {
		adr := item.Adresse
		name := item.Name
		log.Println(name, "is delete from connected liste")
		delete(PeersConnected, adr.String())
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
		fmt.Printf("Error while opening the non existing file %s\n", name)
		return nil
	}
	if err != nil {
		fmt.Printf("(ContentFile) Error while opening the file %s : %s\n", name, err)
		return nil
	}

	return file
}

func CopyFile(src string, dst string) bool {
	fic, err := os.Open(src)
	if err != nil {
		fmt.Printf("(copyFileOpen) Error while opening the file %s : %s\n", src, err)
		return false
	}
	defer fic.Close()

	_, err = os.Stat(dst)
	if err != nil && os.IsNotExist(err) {
		os.Mkdir("out", 0755)
	}

	fic2, err := os.Create(dst)
	if err != nil {
		fmt.Printf("(copyFileCreate)Error while creating the file %s : %s\n", dst, err)
		return false
	}
	defer fic2.Close()

	_, err = io.Copy(fic2, fic)
	if err != nil {
		fmt.Printf("(copyFileCopy)Error while copying the file %s to %s : %s\n", src, dst, err)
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

func AskConfirmation(question string, scan *bufio.Scanner) bool {
	reponse := ""

	for {
		PrintAttente(question + " (y/n) :")
		scan.Scan()
		reponse = scan.Text()

		if reponse == "y" || reponse == "n" {
			return reponse == "y"
		}
	}
}

func PrintError(msg string, fatal bool) {
	if fatal {
		log.Fatal(baliseError + msg + CloseBalise)
	} else {
		fmt.Println(baliseError + msg + CloseBalise)
	}
}

func PrintAttente(msg string) {
	fmt.Println(balisePrintAttente + msg + CloseBalise + " ")
}

func PrintSuccess(msg string) {
	fmt.Println(baliseSuccess + msg + CloseBalise)
}
