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
	if utils.DebugExecution || utils.DebugAll {
		fmt.Println("*** GuiTerminal ***")
	}
	scan := bufio.NewScanner(os.Stdin)

	utils.OkIntermediary = utils.AskConfirmation("Do you want to be an intermediary to HandShake of others peers?", scan)
	utils.OkConfi = utils.AskConfirmation("Do you want to encrypt your files (and discussions) ?", scan)
	utils.OkMessage = utils.AskConfirmation("Do you want to chat with others peers ?", scan)
	utils.OkChannel = utils.AskConfirmation("Do you want to be invited in channels ?", scan)
	fmt.Println("")
	// boucle to enter a peername
	for {
		utils.PrintAttente("Enter a peername to subscribe please :")
		scan.Scan()
		utils.Username = scan.Text()

		if utils.DebugAll {
			fmt.Println("You enter name \"" + utils.Username + "\"")
		}
		if src.Subscribe(utils.Username, utils.PublicKey) {
			break
		} else {
			utils.PrintError("The name has already used, try an another", false)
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
		utils.PrintError("Can't reach server", true)
	} else {
		if utils.DebugAll {
			fmt.Println("HANSHAKE SUCCEED")
		}
		utils.MyAddr = src.GetPeerAdresses(utils.Username)

		utils.AddrServeur, err = net.ResolveUDPAddr("udp", peerAddr)
		go func() {
			for {
				if utils.DebugAll {
					log.Println("lancer le thread de republication")
				}
				time.Sleep(5 * time.Minute)
				if src.Subscribe(utils.Username, utils.PublicKey) {
				} else {
					utils.PrintError("publishedfaileds", false)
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
					if utils.DebugAll {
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
	if utils.DebugAll {
		fmt.Println("MON ADRESSE: ", utils.MyAddr)
	}
	var peer *utils.Peer

	// start to connect

	_, err = os.Stat("Downloads")
	if err != nil {
		os.Mkdir("Downloads", 0755)
	}

	utils.PrintSuccess("⋆｡°✩ Your current username is " + utils.Username + " ✩°｡⋆\n")
	for {
		listPeer := src.GetPeersList()
		utils.PrintAttente("List of peers : ")
		x := 0
		for _, item := range listPeer[:len(listPeer)-1] {
			if item != utils.Username {
				fmt.Println(x, ":", item)
				x++
			}
		}
		utils.PrintAttente("\nEnter the peername you want to exchange with :")
		scan.Scan()
		peername := scan.Text()

		ok, addr := src.HandShake(peername, utils.ConnCommu)
		if !ok {
			utils.PrintError("cant reach.. Choose another !!", false)
			continue
		} else {
			peer, _ = utils.GetPeer(addr)
			if peername == utils.ServerName {
				utils.MyAddr = src.GetPeerAdresses(utils.Username)
			}
		}

		for {
			utils.PrintAttente("\nDo you want to download all of his/her files ?? (y/n)")
			scan.Scan()
			rp := scan.Text()
			if strings.ToLower(rp) == "y" {
				tmp, _ := src.SendRootRequest(conn, peer.Adresse.String(), peer.Key)
				if len(tmp) <= 0 {
					utils.PrintError("Error while trying to retrieve the response....", false)
					break
				}
				roohash := tmp[7 : 7+32]
				src.DownloadAll(roohash, "Downloads/"+peer.Name, peer.Name, peer)
				utils.PrintSuccess("-> End of telechargement")
			} else if strings.ToLower(rp) == "n" {
				tmp1(conn, scan, peer)
			} else {
				continue
			}
			break
		}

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
			if utils.DebugAll {
				log.Println("dans thread", hash)
			}
			rp, _ := src.SendDatumRequest(utils.ConnCommu, peer.Adresse.String(), hash, peer.Key)
			if rp == nil {
				tabNode = nil
				log.Println("pas datum pour hash", hash)
			} else {
				tabNode[j] = GetFile(rp, peer)
			}

		}(j, dataReply[i:i+32])
		j++
	}
	wg.Wait()

	node.Childrens = tabNode
	return node
}

func tmp1(conn *net.UDPConn, scan *bufio.Scanner, peer *utils.Peer) int {
	if utils.DebugAll {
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
	peer.Root = root

	entries := make(map[string]([]byte))

	src.GetEntries(tmp, entries, peer, root)

	parentNode := root
	var pentryname string
	var entryname string
	for {
		utils.PrintAttente("\nAll entryname you can enter :")
		for name, _ := range entries {
			fmt.Println("\t", name)
		}
		utils.PrintAttente("\nEnter a entryname to get or enter \"..\" ")
		scan.Scan()
		entryname = scan.Text()
		hash, ok := entries[entryname]
		if utils.DebugAll {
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
					src.GetEntries2(entries, parentNode)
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
					src.NodeToFic(peer.Name, newnode, entryname, true)

				} else {
					entries = make(map[string]([]byte))
					parentNode = newnode
					src.GetEntries2(entries, parentNode)
				}
			} else {

				start := time.Now()
				tmp, _ = src.SendDatumRequest(conn, peer.Adresse.String(), hash, peer.Key)
				if len(tmp) == 0 {
					utils.PrintError("Echec de la recupération de la réponse....", false)
					continue
				}
				if tmp[39] == utils.CHUNK || tmp[39] == utils.BIG {
					if utils.DebugAll {
						fmt.Println("file enter :", entryname)
					}
					node := GetFile(tmp, peer)
					end := time.Now()
					utils.PrintSuccess("Time to have file " + entryname + ": ")
					fmt.Println(end.Sub(start).Seconds())

					parentNode.Childrens = append(parentNode.Childrens, node)
					src.NodeToFic(peer.Name, node, entryname, true)

					utils.PrintSuccess("-> ⋆｡°✩ File downloaded with success ✩°｡⋆ <-")

				} else {

					entries = make(map[string]([]byte))

					newNode := &utils.Node{
						Type:    utils.TypeNode(tmp[39]),
						Content: tmp[40:],
					}
					parentNode.Childrens = append(parentNode.Childrens, newNode)
					if utils.DebugAll {
						fmt.Println("addNode ", entryname, "to ", pentryname)
					}
					src.GetEntries(tmp, entries, peer, newNode)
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
