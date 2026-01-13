package src

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"protocoles-internet/utils"
	"strings"
	"sync"
)

func PeerIsInChannel(name string, peerName string, addrs []string) int {
	for _, channel := range utils.Channels {
		for i, p := range channel.Peers {
			if p.Name == peerName && ContainsSlice([]string{p.Adresse}, addrs) {
				return i
			}
		}
	}
	return -1
}

func AddPeerFromChannel(name string, peer *utils.Peer, addrs []string) {
	for _, channel := range utils.Channels {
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

func RemovePeerFromChannel(name string, peer *utils.Peer, addrs []string) {
	for _, channel := range utils.Channels {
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

func FindChannelByName(name string) *utils.Channel {
	for _, channel := range utils.Channels {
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

func DownloadAll(hash []byte, path string, peer *utils.Peer) {
	fmt.Println("*** downloadAll ***")
	fmt.Print("path : ", path)

	data, l := SendDatumRequest(utils.ConnCommu, peer.Adresse, hash, peer.Key)
	if l <= 40 && data[39] == utils.NoDataReply {
		fmt.Println("Failure while asking data")
		return
	}

	switch data[39] {

	case utils.CHUNK, utils.BIG:
		fmt.Println("(chunk/big)path :", path)
		node := GetFile(data, peer)
		if node != nil {
			NodeToFic(peer, node, path, false)
		} else {
			fmt.Println("(downloadAll) aie aie aie...")
			return
		}
	case utils.DIRECTORY:
		fmt.Println("(directory)path :", path)

		entries := data[40:]
		err := os.MkdirAll(path, 0755)
		if err != nil {
			fmt.Println("(dir) Error while creating the directory : ", err)
			return
		}

		for i := 0; i+64 <= len(entries); i += 64 {
			name := string(bytes.Trim(entries[i:i+32], "\x00"))
			entryHash := entries[i+32 : i+64]

			DownloadAll(entryHash, filepath.Join(path+"/"+name), peer)
		}

	case utils.BIGDIRECTORY:
		entries := data[40:]
		for i := 0; i+32 <= len(entries); i += 32 {
			entryHash := entries[i : i+32]
			DownloadAll(entryHash, path, peer)
		}

	default:
		fmt.Println("(downloadAll)aie aie aieeeeee")
	}
}

func GetFile(dataReply []byte, peer *utils.Peer) *utils.Node {
	if dataReply[39] == utils.CHUNK {
		return &utils.Node{
			Type:    utils.CHUNK,
			Content: dataReply[40:],
		}

	} else {

		node := &utils.Node{
			Type:    utils.BIG,
			Content: dataReply[40:],
		}
		var wg sync.WaitGroup
		tabNode := make([]*utils.Node, len(dataReply[40:])/32)
		j := 0
		for i := 40; i < len(dataReply); i += 32 {

			wg.Add(1)
			go func(j int) {
				defer wg.Done()
				rp, ok := SendDatumRequest(utils.ConnCommu, peer.Adresse, dataReply[i:i+32], peer.Key)
				if ok == -1 {
					fmt.Println("Echec de la recupération de la réponse....")
					return
				}
				tabNode[j] = GetFile(rp, peer)
			}(j)
			j++
		}
		wg.Wait()
		node.Childrens = tabNode
		return node

	}
}

func GetNameEntry(value []byte, entries map[string]([]byte)) {
	for i := 0; i < len(value); i += 64 {
		entryname := string(value[i : i+32])
		entryname = strings.TrimRight(string(entryname), "\x00 ")
		hash := value[i+32 : i+64]
		entries[entryname] = hash
	}
}

func PrintArbre(root *utils.Node) {
	stack := []*utils.Node{root}
	stackS := []string{"."}

	for {
		if len(stack) <= 0 {
			break
		}
		curr := stack[0]
		stack = stack[1:]

		currp := stackS[0]
		stackS = stackS[1:]

		fmt.Println("dic ", currp)
		if curr.Type == utils.DIRECTORY {
			entries := make(map[string][]byte)
			GetNameEntry(curr.Content, entries)
			for entry, _ := range entries {
				fmt.Print(entry, " ")
			}

			for i, node := range curr.Childrens {
				if node.Type == utils.DIRECTORY {
					stack = append(stack, node)
					name := string(curr.Content[i*64 : i*64+32])

					stackS = append(stackS, currp+"/"+name)
				} else if node.Type == utils.BIGDIRECTORY {
					stack = append(stack, node)
					name := string(curr.Content[i*64 : i*64+32])
					stackS = append(stackS, currp+"/"+name+"(big-dir)")
				}
			}
		} else if curr.Type == utils.BIGDIRECTORY {
			for _, node := range curr.Childrens {
				stack = append(stack, node)
				stackS = append(stackS, currp)
			}

		}
		fmt.Println()
	}
}

func ThreadHandlerRquest(conn *net.UDPConn) {
	for {
		data := <-utils.ChListenToWriteHandlerRequest
		if utils.ThreadDebug {
			fmt.Println("ThreadHandlerRequest", len(data.Data))
		}
		go func(rq utils.Datagramme) {
			HandleRequest(conn, data.SenderAddr, data.Data, utils.PrivateKey)

		}(data)
	}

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

		typemsg := buffer[4]
		// si il est un resquest
		if utils.ThreadDebug {
			fmt.Println("(ThreadListener) Listener n to send ", n)
		}
		data := utils.Datagramme{Data: buffer[:n], SenderAddr: srcAddr, Size: n}
		if typemsg < 128 {
			utils.ChListenToWriteHandlerRequest <- data

		} else {
			idstr := fmt.Sprintf("%d", binary.BigEndian.Uint32(buffer[0:4]))
			key := idstr + ":" + srcAddr.String()
			utils.MuFS.Lock()
			chanReply, ok := utils.FenetreSended[key]
			utils.MuFS.Unlock()
			if ok {
				log.Println("Thread Listen send Reply")
				chanReply <- data
			}

		}

	}

}
