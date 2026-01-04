package gui

import (
	"bufio"
	"fmt"
	"log"
	"net"
	"os"
	"protocoles-internet/src"
	"protocoles-internet/utils"
	"strings"
	"sync"
	"time"
)

func GuiTerminal() {
	// boucle to enter a peername
	scan := bufio.NewScanner(os.Stdin)

	utils.Root = src.ChooseRoot(scan)

	// fmt.Println("node content : ", (utils.Root).Content)
	for {
		fmt.Print("Enter a peername to subscribe please :")
		scan.Scan()
		utils.Username = scan.Text()
		fmt.Println("You enter name \"" + utils.Username + "\"")
		if src.Subscribe(utils.Username, utils.PublicKey) {
			go func() {
				for {
					time.Sleep(10 * time.Minute)
					if src.Subscribe(utils.Username, utils.PublicKey) {
						fmt.Println("Succeed to publish key")
					}
				}
			}()
			break
		} else {
			fmt.Println("The name has already used , try an another")
		}
	}

	conn, err := net.ListenUDP("udp", &net.UDPAddr{Port: 0})
	if err != nil {
		log.Fatal("After ListenUDP", err)
	}
	utils.ConnCommu = conn

	fmt.Println("localAddr", conn.LocalAddr(), "NAT addr", conn.RemoteAddr())

	//go ThreadControl()

	go src.ThreadListener(conn)

	go src.ThreadHandlerRquest(conn)

	//Hanshake avec le serveur
	ok, peerAddr := src.HandShake(utils.ServerName, conn)
	if !ok {
		log.Fatal("Can't reach server")
	} else {
		fmt.Println("HANSHAKE SUCCEED")
		utils.AddrServeur, err = net.ResolveUDPAddr("udp", peerAddr)
		go func() {
			for {
				time.Sleep(10 * time.Minute)
				if src.Subscribe(utils.Username, utils.PublicKey) {
					fmt.Println("Published the key")
					src.HandShake(utils.ServerName, conn)
				} else {
					fmt.Println("Not published ")
				}
			}

		}()
	}

	//* thread pour clean les peer non connecter
	go func() {
		timeSleep := 1 * time.Minute
		minTime := time.Now().Add(5 * time.Minute)
		for {
			time.Sleep(timeSleep)
			utils.CleanPeerConnected()
			minTime = time.Now().Add(5 * time.Minute)
			for _, peer := range utils.PeersConnected {
				if peer.ExpireTime.Before(minTime) {
					minTime = peer.ExpireTime
				}
			}
			timeSleep = time.Until(minTime)
		}

	}()
	listPeer := src.GetPeersList()
	time.Sleep(1 * time.Second)
	fmt.Println("MON ADRESSE: ", src.GetPeerAdresses(utils.Username))
	var peer *utils.Peer

	// start to connect

	for {
		fmt.Println("List of peers : ")
		for i, item := range listPeer {
			fmt.Println(i, ":", item)
		}
		scan.Scan()
		peername := scan.Text()
		fmt.Println("peername choose :", peername)

		addr, ok := utils.GetPeerAddr(peername)
		if !ok {
			ok, addr := src.HandShake(peername, utils.ConnCommu)
			if !ok {
				fmt.Println("cant reach choose another ")
			} else {
				peer, _ = utils.GetPeer(addr)
				break
			}
		} else {
			peer, _ = utils.GetPeer(addr)
			break
		}

	}

	_, err = os.Stat("Downloads")
	if err != nil {
		os.Mkdir("Downloads", 0755)
	}

	tmp1(conn, scan, peer)

}

func GetEntries(dataReply []byte, entries map[string]([]byte), peer *utils.Peer, root *utils.Node) {
	if utils.DebugGlobal {
		fmt.Println("datagram", len(dataReply))
		fmt.Println("value", len(dataReply[40:]))
	}

	switch dataReply[39] {
	case utils.DIRECTORY:
		if utils.DebugGlobal {
			fmt.Println("AJOUTER DANS LE MAP")
		}
		getNameEntry(dataReply[40:], entries)
	case utils.BIGDIRECTORY:

		root.Childrens = make([]*utils.Node, (len(dataReply)-40)/32)

		j := 0

		for i := 40; i < len(dataReply); i += 32 {
			if utils.DebugGlobal {
				fmt.Println("start ", i, "end", i+32)
			}
			rp, ok := src.SendDatumRequest(utils.ConnCommu, peer.Adresse, dataReply[i:i+32], peer.Key)
			if utils.DebugGlobal {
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
		fmt.Println("not dir nor BigDir")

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
				rp, ok := src.SendDatumRequest(utils.ConnCommu, peer.Adresse, dataReply[i:i+32], peer.Key)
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

func tmp1(conn *net.UDPConn, scan *bufio.Scanner, peer *utils.Peer) {
	if utils.DebugGlobal {
		fmt.Println("==>> Recherche de la clé public du serveur")
		// Demande du root du serveur
		fmt.Println("==>> Demande du root ")
	}
	tmp, _ := src.SendRootRequest(conn, peer.Adresse, peer.Key)
	if len(tmp) <= 0 {
		fmt.Println("Echec de la recupération de la réponse....")
		return
	}

	roohash := tmp[7 : 7+32]

	// get node rooot

	tmp, _ = src.SendDatumRequest(conn, peer.Adresse, roohash, peer.Key)
	if len(tmp) <= 0 {
		fmt.Println("Echec de la recupération de la réponse....")
		return
	}

	typeNode := tmp[39]
	Value := tmp[40:]

	root := &utils.Node{
		Type:    utils.TypeNode(typeNode),
		Content: Value,
	}

	entries := make(map[string]([]byte))

	GetEntries(tmp, entries, peer, root)

	parentNode := root
	var pentryname string
	var entryname string
	for {
		fmt.Println("all entryname you can enter :")
		for name, _ := range entries {
			fmt.Println(name)
		}
		fmt.Println("Enter a entryname to get or enter \"..\" ")
		scan.Scan()
		entryname = scan.Text()
		hash, ok := entries[entryname]
		if utils.DebugGlobal {
			fmt.Println("file enter :", entryname)
		}
		if !ok {
			if entryname == ".." {
				entries = make(map[string]([]byte))
				parentNode, ok = getParentOfNode(root, parentNode)
				if ok {
					getNameEntry(parentNode.Content, entries)
				} else {

				}

			} else {
				fmt.Println("entryname not valid")
				continue
			}

		} else {
			// cherche d'abord dans le root construit

			newnode, find := src.SearchFromHash(root, hash, peer)
			if find != -1 {

				if newnode.Type == utils.CHUNK || newnode.Type == utils.BIG {
					src.NodeToFic(peer, newnode, entryname)

				} else {
					entries = make(map[string]([]byte))
					getNameEntry(newnode.Content, entries)
					parentNode = newnode

				}
			} else {

				tmp, _ = src.SendDatumRequest(conn, peer.Adresse, hash, peer.Key)
				if len(tmp) == 0 {
					fmt.Println("Echec de la recupération de la réponse....")
					continue
				}
				if tmp[39] == utils.CHUNK || tmp[39] == utils.BIG {
					fmt.Println("file enter :", entryname)
					node := GetFile(tmp, peer)
					parentNode.Childrens = append(parentNode.Childrens, node)
					src.NodeToFic(peer, node, entryname)
				} else {

					entries = make(map[string]([]byte))

					newNode := &utils.Node{
						Type:    utils.TypeNode(tmp[39]),
						Content: tmp[40:],
					}
					parentNode.Childrens = append(parentNode.Childrens, newNode)
					fmt.Println("addNode ", entryname, "to ", pentryname)
					GetEntries(tmp, entries, peer, newNode)
					parentNode = newNode
					pentryname = entryname

				}
			}
		}

	}

}

func getParentOfNode(root *utils.Node, fnode *utils.Node) (*utils.Node, bool) {
	if fnode == root {
		return root, true
	} else {
		stack := []*utils.Node{root}
		for {
			if len(stack) <= 0 {
				return nil, false
			}
			curr := stack[0]
			stack = stack[1:]
			for _, child := range curr.Childrens {
				if child == fnode {
					return curr, true
				}
				stack = append(stack, child)
			}
		}
	}
}

func getNameEntry(value []byte, entries map[string]([]byte)) {
	for i := 0; i < len(value); i += 64 {
		entryname := string(value[i : i+32])
		entryname = strings.TrimRight(string(entryname), "\x00 ")
		hash := value[i+32 : i+64]
		entries[entryname] = hash
	}
}
