package src

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"protocoles-internet/utils"
	"sync"
)

func PeerIsInChannel(name string, peerName string, addrs []string) int {
	for _, channel := range utils.Channels {
		for i, p := range channel.Peers {
			if p.Name == peerName && ContainsSlice([]string{p.Adresse.String()}, addrs) {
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

	data, l := SendDatumRequest(utils.ConnCommu, peer.Adresse.String(), hash, peer.Key)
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
