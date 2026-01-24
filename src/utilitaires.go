package src

import (
	"bytes"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"protocoles-internet/utils"
	"sync"
)

func PeerIsInChannel(channelName string, addrs []string) int {
	channel := FindChannelByName(channelName)
	if channel != nil {
		for i, p := range channel.Peers {
			if ContainsSlice([]string{p.String()}, addrs) {
				return i
			}
		}
	}

	return -1
}

func AddPeerIntoChannel(channelName string, members []net.Addr) {
	channel := FindChannelByName(channelName)
	if channel != nil {
		for _, peerAddr := range members {
			if PeerIsInChannel(channelName, []string{peerAddr.String()}) == -1 {
				channel.Peers = append(channel.Peers, peerAddr)
			}
		}
		return
	}
	fmt.Println("Channel not found!!!!")
}

func RemovePeerFromChannel(channelName string, peerAddr net.Addr) {
	channel := FindChannelByName(channelName)
	if channel != nil {
		indexPeer := PeerIsInChannel(channelName, []string{peerAddr.String()})

		if indexPeer != -1 {
			channel.Peers = append(channel.Peers[:indexPeer], channel.Peers[indexPeer+1:]...)
		}

		return
	}
	fmt.Println("Channel not found!!!!")
}

func FindChannelByName(channelName string) *utils.Channel {
	for _, channel := range utils.Channels {
		if channel.Name == channelName {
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

func DownloadAll(hash []byte, path string, nameComm string, peer *utils.Peer) string {
	if utils.DebugAll || utils.DebugExecution {
		fmt.Println("*** downloadAll ***")
	}
	if utils.DebugAll {
		fmt.Print("path : ", path)
		fmt.Println("(downloadAll) hash demandé : ", hash)
	}
	var data []byte
	var l int
	if nameComm == peer.Name {
		data, l = SendDatumRequest(utils.ConnCommu, peer.Adresse.String(), hash, peer.Key)
		if l <= 40 && data[39] == utils.NoDataReply {
			fmt.Println("Failure while asking data")
			return ""
		}
	} else {
		addr, _ := net.ResolveUDPAddr("udp", peer.Adresse.String())

		data, l = SendDataChannel(utils.ConnCommu, nameComm, hash, false, addr)
		if l <= 40 && data[39] == utils.NoDataReply {
			fmt.Println("Failure while asking data")
			return ""
		}
	}

	switch data[39] {

	case utils.CHUNK, utils.BIG:
		if utils.DebugAll {
			fmt.Println("(chunk/big)path :", path)
		}
		node := GetFile(data, peer)
		if node != nil {
			NodeToFic(nameComm, node, path, false)
		} else {
			fmt.Println("(downloadAll) aie aie aie...")
			return path
		}
	case utils.DIRECTORY:
		if utils.DebugAll {
			fmt.Println("(directory)path :", path)
		}
		entries := data[40:]
		err := os.MkdirAll(path, 0755)
		if err != nil {
			fmt.Println("(dir) Error while creating the directory : ", err)
			return ""
		}

		for i := 0; i+64 <= len(entries); i += 64 {
			name := string(bytes.Trim(entries[i:i+32], "\x00"))
			entryHash := entries[i+32 : i+64]

			DownloadAll(entryHash, filepath.Join(path+"/"+name), nameComm, peer)
		}

	case utils.BIGDIRECTORY:
		entries := data[40:]
		for i := 0; i+32 <= len(entries); i += 32 {
			entryHash := entries[i : i+32]
			DownloadAll(entryHash, path, nameComm, peer)
		}

	default:
		fmt.Println("(downloadAll)aie aie aieeeeee")
	}

	return path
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
			go func(z int, data []byte) {
				defer wg.Done()
				rp, ok := SendDatumRequest(utils.ConnCommu, peer.Adresse.String(), data, peer.Key)
				if ok == -1 {
					fmt.Println("Echec de la recupération de la réponse....")
					return
				}
				tabNode[z] = GetFile(rp, peer)
			}(j, dataReply[i:i+32])
			j++
		}
		wg.Wait()
		node.Childrens = tabNode
		return node

	}
}

func GetEntries2(entries map[string]([]byte), node *utils.Node) {
	switch node.Type {
	case utils.DIRECTORY:
		GetNameEntry(node.Content, entries)
	case utils.BIGDIRECTORY:
		for _, item := range node.Childrens {
			GetNameEntry(item.Content, entries)
		}
	}

}

func GetEntries(dataReply []byte, entries map[string]([]byte), peer *utils.Peer, root *utils.Node) {
	if utils.DebugAll {
		fmt.Println("datagram", len(dataReply))
		fmt.Println("value", len(dataReply[40:]))
	}

	switch dataReply[39] {
	case utils.DIRECTORY:
		if utils.DebugAll {
			fmt.Println("AJOUTER DANS LE MAP")
		}
		GetNameEntry(dataReply[40:], entries)
	case utils.BIGDIRECTORY:

		root.Childrens = make([]*utils.Node, (len(dataReply)-40)/32)

		j := 0

		for i := 40; i < len(dataReply); i += 32 {
			if utils.DebugAll {
				fmt.Println("start ", i, "end", i+32)
			}
			rp, ok := SendDatumRequest(utils.ConnCommu, peer.Adresse.String(), dataReply[i:i+32], peer.Key)
			if utils.DebugAll {
				fmt.Println("apres SendDatum")
			}
			if ok == -1 {
				return
			}
			if rp[4] == utils.DataReply {

				newnode := &utils.Node{
					Type:    utils.TypeNode(rp[39]),
					Content: rp[40:],
				}
				root.Childrens[j] = newnode
				j++
				GetEntries(rp, entries, peer, newnode)
			}

		}

	default:
		log.Println("not dir nor BigDir")

	}

}
