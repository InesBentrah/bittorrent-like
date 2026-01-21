package gui

import (
	"bufio"
	"bytes"
	"fmt"
	"log"
	"net"
	"os"
	"protocoles-internet/src"
	"protocoles-internet/utils"
	"sync"
	"time"
)

func GuiTerminal() {
	scan := bufio.NewScanner(os.Stdin)

	utils.OkIntermediary = utils.AskConfirmation("Do you want to be an intermediary to HandShake of others peers?", scan)
	utils.OkConfi = utils.AskConfirmation("Do you want to encrypt your files (and discussions) ?", scan)
	utils.OkMessage = utils.AskConfirmation("Do you want to chat with others peers ?", scan)
	utils.OkChannel = utils.AskConfirmation("Do you want to be invited in channels ?", scan)

	// boucle to enter a peername
	for {
		fmt.Print("Enter a peername to subscribe please :")
		scan.Scan()
		utils.Username = scan.Text()
		fmt.Println("You enter name \"" + utils.Username + "\"")
		if src.Subscribe(utils.Username, utils.PublicKey) {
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

	go src.ThreadListener(conn)
	go src.ThreadHandlerRequest(conn)

	//Hanshake avec le serveur
	ok, peerAddr := src.HandShake(utils.ServerName, conn)
	if !ok {
		log.Fatal("Can't reach server")
	} else {
		fmt.Println("HANSHAKE SUCCEED")
		utils.AddrServeur, err = net.ResolveUDPAddr("udp", peerAddr)
		go func() {
			for {
				log.Println("lancer le thread de republication")
				time.Sleep(10 * time.Minute)
				if src.Subscribe(utils.Username, utils.PublicKey) {
					log.Println("Published the key")
					ok, _ := src.HandShake(utils.ServerName, conn)
					if ok {
						log.Println("hanshake succede with server")
					} else {
						log.Println("handshake failed with server")
					}
				} else {
					fmt.Println(" publishedfaileds")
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
			utils.MuPeerC.Lock()
			for _, peer := range utils.PeersConnected {
				if peer.ExpireTime.Before(minTime) {
					if utils.DebugGlobal {
						fmt.Println("dans le clean connected", peer.Name, ":", peer.ExpireTime)
					}
					minTime = peer.ExpireTime
				}
			}
			utils.MuPeerC.Unlock()
			timeSleep = time.Until(minTime)
		}

	}()
	time.Sleep(1 * time.Second)
	fmt.Println("MON ADRESSE: ", src.GetPeerAdresses(utils.Username))
	var peer *utils.Peer

	// start to connect

	_, err = os.Stat("Downloads")
	if err != nil {
		os.Mkdir("Downloads", 0755)
	}

	for {
		fmt.Println("my username is ,", utils.Username)
		listPeer := src.GetPeersList()
		fmt.Println("MON ADRESSE: ", src.GetPeerAdresses(utils.Username))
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
				continue
			} else {
				peer, _ = utils.GetPeer(addr)
			}
		} else {
			peer, _ = utils.GetPeer(addr)
		}

		tmp1(conn, scan, peer)

	}

}

func GetEntries2(entries map[string]([]byte), node *utils.Node) {
	switch node.Type {
	case utils.DIRECTORY:
		src.GetNameEntry(node.Content, entries)
	case utils.BIGDIRECTORY:
		for _, item := range node.Childrens {
			src.GetNameEntry(item.Content, entries)
		}
	}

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
		src.GetNameEntry(dataReply[40:], entries)
	case utils.BIGDIRECTORY:

		root.Childrens = make([]*utils.Node, (len(dataReply)-40)/32)

		j := 0

		for i := 40; i < len(dataReply); i += 32 {
			if utils.DebugGlobal {
				fmt.Println("start ", i, "end", i+32)
			}
			rp, ok := src.SendDatumRequest(utils.ConnCommu, peer.Adresse.String(), dataReply[i:i+32], peer.Key)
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
	}

	var wg sync.WaitGroup
	//tabNode := make([]*utils.Node, (len(node2.Content) / 32))
	j := 0

	node := &utils.Node{
		Type:    utils.BIG,
		Content: dataReply[40:],
	}
	tabNode := make([]*utils.Node, (len(dataReply[40:]) / 32))

	for i := 40; i < len(dataReply); i += 32 {
		wg.Add(1)

		//log.Println("dans ", reply[i:i+32])
		go func(j int, hash []byte) {
			defer wg.Done()
			if utils.DebugGlobal {
				log.Println("dans thread", hash)
			}

			rp, _ := src.SendDatumRequest(utils.ConnCommu, peer.Adresse.String(), hash, peer.Key)

			rpfromlocal := src.SearchHashFromMap(hash)

			if rp == nil {
				tabNode = nil
				log.Println("pas datum pour hash", hash)
			} else {
				tabNode[j] = GetFile(rp, peer)
				if utils.DebugGlobal {
					log.Println("reply==replylocal? ", bytes.Equal(rp[39:], rpfromlocal))
					log.Println("*********************receivedata****************")
					log.Println(rp)
					log.Println("******************rplocal*******************************")
					log.Println(rpfromlocal)
				}

			}

		}(j, dataReply[i:i+32])
		j++
	}
	wg.Wait()

	node.Childrens = tabNode
	return node
}

func tmp1(conn *net.UDPConn, scan *bufio.Scanner, peer *utils.Peer) int {
	if utils.DebugGlobal {
		fmt.Println("==>> Recherche de la clé public du serveur")
		// Demande du root du serveur
		fmt.Println("==>> Demande du root ")
	}
	tmp, _ := src.SendRootRequest(conn, peer.Adresse.String(), peer.Key)
	if len(tmp) <= 0 {
		fmt.Println("Echec de la recupération de la réponse....")
		return -1
	}

	roohash := tmp[7 : 7+32]

	// get node rooot

	tmp, _ = src.SendDatumRequest(conn, peer.Adresse.String(), roohash, peer.Key)
	if len(tmp) <= 0 {
		fmt.Println("Echec de la recupération de la réponse....")
		return -1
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
		if entryname == "q" {
			fmt.Println("deconnection with", peer.Name)
			if peer.Name != utils.ServerName {
				utils.RemovePeerConnected(peer.Name)
			}
			return 0
		}
		if !ok {
			if entryname == ".." {
				entries = make(map[string]([]byte))
				parentNode, ok = getParentOfNode(root, parentNode)
				if ok {
					GetEntries2(entries, parentNode)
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
					src.NodeToFic(peer, newnode, entryname, true)

				} else {
					entries = make(map[string]([]byte))
					parentNode = newnode
					GetEntries2(entries, parentNode)
				}
			} else {

				start := time.Now()
				tmp, _ = src.SendDatumRequest(conn, peer.Adresse.String(), hash, peer.Key)
				if len(tmp) == 0 {
					fmt.Println("Echec de la recupération de la réponse....")
					continue
				}
				if tmp[39] == utils.CHUNK || tmp[39] == utils.BIG {
					fmt.Println("file enter :", entryname)
					node := GetFile(tmp, peer)
					end := time.Now()
					log.Println("time to have file ", entryname, ": ", end.Sub(start).Seconds())
					parentNode.Childrens = append(parentNode.Childrens, node)
					src.NodeToFic(peer, node, entryname, true)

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
