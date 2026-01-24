package gui

import (
	"fmt"
	"html"
	"io"
	"log"
	"mime/multipart"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"protocoles-internet/src"
	"protocoles-internet/utils"
	"strings"
	"time"
)

var ValidationFile bool = false
var NameUsed bool = false
var FilesAdded []string
var FilesListState map[string]bool = make(map[string]bool)
var ActualPeer *utils.Peer = nil
var ActualChannel *utils.Channel = nil
var ActualChannelName string = ""
var ActualPeerName string = ""
var ErrorChannel = false

var FistAdd = true
var ErrorHandShake = false
var CurrentDirectory string
var CurrentHashAsked []byte
var LenCurrentHashAsked int
var HashDirectory [][]byte = make([][]byte, 1024)
var LenHashDirectory int
var Entries map[string]([]byte)
var CurrentNode *utils.Node

func SubscribeName(w http.ResponseWriter, r *http.Request) {
	fmt.Println("*** SuscribeName ***")
	if r.Method != "POST" {
		http.Error(w, "(SubscribeName) method not allowed", http.StatusMethodNotAllowed)
		return
	}
	r.ParseForm()
	name := r.Form.Get("name")

	_, utils.OkIntermediary = r.Form["ask-intermediary"]
	_, utils.OkConfi = r.Form["ask-crypto"]
	_, utils.OkMessage = r.Form["ask-messages"]
	_, utils.OkChannel = r.Form["ask-channel"]

	fmt.Println("OkIntermediary : ", utils.OkIntermediary)
	fmt.Println("OkConfi : ", utils.OkConfi)
	fmt.Println("OkMessage : ", utils.OkMessage)
	fmt.Println("OkChannel : ", utils.OkChannel)

	if utils.DebugAll {
		fmt.Println("name donné ", name)
	}

	if src.Subscribe(name, utils.PublicKey) {
		NameUsed = false
		utils.Username = name

		conn, err := net.ListenUDP("udp", &net.UDPAddr{Port: 0})
		utils.ConnCommu = conn
		if err != nil {
			log.Fatal("After ListenUDP", err)
		}
		if utils.DebugAll {
			fmt.Println("localAddr", conn.LocalAddr(), "NAT addr", conn.RemoteAddr())

		}

		go src.ThreadListener(conn)

		go src.ThreadHandlerRequest(conn)

		//Hanshake avec le serveur

		//fmt.Println("Premier appel de handshake...")
		ok, peerAddr := src.HandShake(utils.ServerName, conn)
		if !ok {
			log.Fatal("Can't reach server")
		} else {
			fmt.Println("HANSHAKE SUCCEED")
			utils.MyAddr = src.GetPeerAdresses(utils.Username)
			utils.AddrServeur, err = net.ResolveUDPAddr("udp", peerAddr)

			go func() {
				var x int
				for {
					time.Sleep(5 * time.Minute)
					if src.Subscribe(utils.Username, utils.PublicKey) {
						fmt.Println("Succeed to publish key")
						fmt.Println("Apppel n°", x, "de handshake...")
						ok, _ := src.HandShake(utils.ServerName, conn)
						if !ok {
							log.Fatal("Can't reach server")
						} else {
							fmt.Println("HANSHAKE SUCCEED")
							utils.MyAddr = src.GetPeerAdresses(utils.Username)
						}
						utils.MyAddr = src.GetPeerAdresses(utils.Username)
					}
				}
			}()
		}

		http.Redirect(w, r, "/share-files", http.StatusSeeOther)

	} else {
		NameUsed = true
		http.Redirect(w, r, "/name-get", http.StatusSeeOther)
	}
}

func uploadHandler(w http.ResponseWriter, r *http.Request) {
	fmt.Println("*** uploadHandler ***")

	const maxUploadSize = 50 << 20 // 50MB total (à ajuster)
	r.Body = http.MaxBytesReader(w, r.Body, maxUploadSize)

	if err := r.ParseMultipartForm(maxUploadSize); err != nil {
		// 	// http.Error(w, "Fichiers trop gros ou requête invalide", http.StatusBadRequest)
		fmt.Println("Error : ", err)
	}

	// Récupère la liste des fichiers
	fmt.Println("Verification de la taille du multipartform : ", r.MultipartForm)
	if r.MultipartForm == nil || r.MultipartForm.File == nil {
		utils.Root = src.CreateTree([]string{})
		src.InitArbreMap(false, "")
		http.Redirect(w, r, "/share-files", http.StatusSeeOther)
		return
	}

	fileHeaders := r.MultipartForm.File["files"]

	if len(fileHeaders) == 0 {
		utils.Root = src.CreateTree([]string{})
		src.InitArbreMap(false, "")

		fmt.Println("(upload) passage de validationfile a true")
		ValidationFile = true
		fmt.Println("==>> Redirection vers /share-files")
		http.Redirect(w, r, "/share-files", http.StatusSeeOther)
		return
	}

	// Suppression des fichiers qu'il ya avit dans uploads
	uploadDir := "./uploads"
	if FistAdd {
		err := os.RemoveAll(uploadDir)
		if err != nil {
			panic(err)
		}
		FistAdd = false
	}

	// Creation du dossier
	if err := os.MkdirAll(uploadDir, 0755); err != nil {
		http.Error(w, "Impossible de créer le dossier uploads", http.StatusInternalServerError)
		return
	}

	fmt.Println("==>> Boucle des fichiers gérés")
	for _, fh := range fileHeaders {
		src, err := fh.Open()
		if err != nil {
			FilesAdded = append(FilesAdded, fh.Filename)
			FilesListState[fh.Filename] = false
			continue
		}

		original := filepath.Base(fh.Filename)
		original = strings.ReplaceAll(original, " ", "_")
		dstPath := filepath.Join(uploadDir, original)

		dst, err := os.Create(dstPath)
		if err != nil {
			src.Close()
			FilesAdded = append(FilesAdded, fh.Filename)
			FilesListState[fh.Filename] = false
			continue
		}

		_, copyErr := io.Copy(dst, src)

		defer dst.Close()
		defer src.Close()

		if copyErr != nil {
			FilesAdded = append(FilesAdded, fh.Filename)
			FilesListState[fh.Filename] = false
			continue
		}

		FilesListState[fh.Filename] = true
		FilesAdded = append(FilesAdded, original)
	}

	files, err := os.ReadDir("./uploads")
	if err != nil {
		log.Fatal("uplaod apres un readdir : ", err)
	}
	var filesnames []string

	for _, file := range files {
		fmt.Println(file.Name())
		filesnames = append(filesnames, "./uploads/"+file.Name())
	}
	fmt.Println("filenames", filesnames)
	utils.Root = src.CreateTree(filesnames)
	src.InitArbreMap(false, "")

	fmt.Println("CREATION DU ROOT")
	fmt.Println("PRINT DE UPLOAD")
	src.PrintArbre(utils.Root)

	fmt.Println("(uploadddd) passage de validationfile a true")
	ValidationFile = true

	http.Redirect(w, r, "/share-files", http.StatusSeeOther)
}

func handshakeHandler(w http.ResponseWriter, r *http.Request) {
	r.ParseForm()
	fmt.Println("*** handshakeHandler ***")
	ActualPeerName = r.Form.Get("peer")

	if ActualPeerName != "" {
		fmt.Println("Demande de comm avec peer")

		addr, ok := utils.GetPeerAddr(ActualPeerName)
		if !ok {
			log.Println("not already connected")
			if utils.ConnCommu == nil {
				http.Error(w, "had to suscirbe  before use", http.StatusBadRequest)
				return
			} else {
				ok, _ := src.HandShake(ActualPeerName, utils.ConnCommu)
				if !ok {
					fmt.Println("BIG ERREUR LA")
					ErrorHandShake = true

					http.Redirect(w, r, "/chooseCommunication", http.StatusSeeOther)
					return
				}
				if ActualPeerName == utils.ServerName {
					utils.MyAddr = src.GetPeerAdresses(utils.Username)
				}
				addr, _ = utils.GetPeerAddr(ActualPeerName)
			}
		}

		peer, _ := utils.GetPeer(addr)
		fmt.Println("peer name : ", peer.Name)
		ActualPeer = peer

		fmt.Println("Handshake with peer", ActualPeerName, "done")

		data, _ := src.SendRootRequest(utils.ConnCommu, peer.Adresse.String(), peer.Key)
		fmt.Println("--- data asked (du root) --- : ", data[7:39])
		CurrentHashAsked, LenCurrentHashAsked = src.SendDatumRequest(utils.ConnCommu, peer.Adresse.String(), data[7:39], peer.Key)

		fmt.Println("Root asked")
		root := &utils.Node{
			Type:    utils.TypeNode(CurrentHashAsked[39]),
			Content: CurrentHashAsked[40:],
		}

		ActualPeer.Root = root
		HashDirectory[LenHashDirectory] = CurrentHashAsked
		LenHashDirectory += 1

		fmt.Println("BLOCK DE NOEUDS")
		CurrentNode = ActualPeer.Root
		Entries = make(map[string]([]byte))
		src.GetEntries(CurrentHashAsked, Entries, ActualPeer, CurrentNode)
		utils.AddPeerConnected(ActualPeer)

		fmt.Println("GO SUR COMMUNICATION")
		os.MkdirAll("Downloads/"+ActualPeerName, 0755)
		http.Redirect(w, r, "/communication", http.StatusSeeOther)
		return

	} else if ActualChannelName != "" {
		ActualChannel = src.FindChannelByName(ActualChannelName)

		if r.FormValue("enter-channel") != "" {
			http.Redirect(w, r, "/channel", http.StatusSeeOther)
			return
		} else if r.FormValue("create-channel") != "" {
			http.Redirect(w, r, "/create-channel", http.StatusSeeOther)
			return
		}
	}
}

func communicationSetting() (string, string) {
	tree := ""

	for name := range Entries {
		s := `<label class="item"><input type="radio" name="filename" value="%s"><span class="indent">%s</span></label>`
		tree += fmt.Sprintf(s+"<br><br>", name, html.EscapeString(name))
	}

	chat := ""
	for i := 0; i < len(ActualPeer.Chat); i++ {
		chat += fmt.Sprintf(`<div class="chat">%s</div>`, html.EscapeString(ActualPeer.Chat[i]))
	}

	return tree, chat
}

func communicationHandler(w http.ResponseWriter, r *http.Request) {
	fmt.Println("*** communicationHandler ***")
	if ActualPeerName == "" || CurrentDirectory == "" {
		http.Redirect(w, r, "/chooseCommunication", http.StatusSeeOther)
		return
	}

	r.ParseForm()
	filename := r.Form.Get("filename")
	msg := r.Form.Get("message")

	if r.FormValue("download-all") != "" {
		src.DownloadAll(CurrentHashAsked[7:39], "Downloads/"+ActualPeer.Name+"/"+CurrentDirectory, ActualPeerName, ActualPeer)
		http.Redirect(w, r, "/communication", http.StatusSeeOther)
		return

	} else if r.FormValue("tree-back") != "" {
		if LenHashDirectory > 1 {
			LenHashDirectory -= 1
			CurrentHashAsked = HashDirectory[LenHashDirectory-1]

			CurrentDirectory = CurrentDirectory[:len(CurrentDirectory)-1]
			x := strings.LastIndex(CurrentDirectory, "/")
			CurrentDirectory = CurrentDirectory[:x+1]

			CurrentNode, _ = src.SearchFromHash(CurrentNode, CurrentHashAsked, ActualPeer)
			Entries = make(map[string]([]byte))
			src.GetEntries(CurrentHashAsked, Entries, ActualPeer, CurrentNode)
		}
		http.Redirect(w, r, "/communication", http.StatusSeeOther)
		return
	}

	if filename == "" && msg != "" {
		// c'est un envoi de messages
		src.SendChatMsg(utils.ConnCommu, ActualPeer.Adresse.String(), msg, utils.PrivateKey)

	} else if filename != "" {
		hash, _ := Entries[filename]

		// C'est un datumRequest
		CurrentHashAsked, LenCurrentHashAsked = src.SendDatumRequest(utils.ConnCommu, ActualPeer.Adresse.String(), hash, ActualPeer.Key)
		if CurrentHashAsked != nil {
			if CurrentHashAsked[4] != utils.DataReply {
				fmt.Println("CE N'EST PAS UNE DATAREPLY !!!!")
				return
			}

			if CurrentHashAsked[39] == utils.CHUNK || CurrentHashAsked[39] == utils.BIG {
				os.MkdirAll("Downloads/"+ActualPeerName+"/"+CurrentDirectory, 0755)
				node := src.GetFile(CurrentHashAsked, ActualPeer)
				src.NodeToFic(ActualPeerName, node, filename, true)

			} else if CurrentHashAsked[39] == utils.DIRECTORY || CurrentHashAsked[39] == utils.BIGDIRECTORY {
				HashDirectory[LenHashDirectory] = CurrentHashAsked
				LenHashDirectory += 1

				CurrentDirectory += string(filename + "/")
				CurrentNode, _ = src.SearchFromHash(CurrentNode, CurrentHashAsked, ActualPeer)

				fmt.Println("CurrentNode.Content : ", CurrentNode.Content)

				Entries = make(map[string]([]byte))
				src.GetEntries(CurrentHashAsked, Entries, ActualPeer, CurrentNode)
			}

		}

	}
	http.Redirect(w, r, "/communication", http.StatusSeeOther)
}

func channelHandler(w http.ResponseWriter, r *http.Request) {
	fmt.Println("*** channelHandler ***")
	fmt.Println("ActualChannelName : ", ActualChannelName)
	fmt.Println("liste des peers du channel:", ActualChannel.Peers)
	c := src.FindChannelByName(ActualChannelName)
	fmt.Println("liste des peers duchannel (mais appel direct le channel au cas où) :", c.Peers)

	fmt.Println("*** channelHandler ***")
	if ActualChannel == nil {
		http.Redirect(w, r, "/chooseCommunication", http.StatusSeeOther)
		return
	}

	r.ParseForm()

	isCreator := src.ContainsSlice(ActualChannel.Creator, utils.MyAddr)

	selectedPeers := []*utils.Peer{}

	if peers, ok := r.Form["peer-rm"]; ok {
		for _, peerName := range peers {
			peer := utils.FindPeerByName(peerName)
			selectedPeers = append(selectedPeers, peer)
		}
	}
	if peers, ok := r.Form["peer-add"]; ok {
		for _, peerName := range peers {
			peer := utils.FindPeerByName(peerName)
			selectedPeers = append(selectedPeers, peer)
		}
	}
	fileHeaders := []*multipart.FileHeader{}

	r.ParseMultipartForm(50 << 20)
	if r.MultipartForm != nil && r.MultipartForm.File != nil {
		if fh, ok := r.MultipartForm.File["files"]; ok {
			fileHeaders = fh
		}
	}

	if len(fileHeaders) > 0 {
		fmt.Println("(actionchannel)Envoyer d'un fichier")
		uploads := "./upload-channel/"
		os.MkdirAll(uploads, 0755)

		fileHeaders := r.MultipartForm.File["files"]

		var files []string
		for _, file := range fileHeaders {
			src, err := file.Open()
			if err != nil {
				continue
			}

			dstPath := filepath.Join(uploads, file.Filename)
			dst, err := os.Create(dstPath)
			if err != nil {
				src.Close()
				continue
			}

			io.Copy(dst, src)
			dst.Close()
			src.Close()

			files = append(files, dstPath)
		}

		filesChannels, err := os.ReadDir(uploads)
		if err != nil {
			log.Fatal("uplaod apres un readdir : ", err)
		}
		var filesnames []string

		for _, file := range filesChannels {
			fmt.Println(file.Name())
			filesnames = append(filesnames, uploads+file.Name())
		}

		fmt.Println("filenames", filesnames)
		node := src.CreateTree(filesnames)
		hashNode := utils.GetHashOfNode(*node)
		utils.ChannelTree[string(hashNode)] = node
		src.InitArbreMap(true, ActualChannelName)

		netAddr, err := net.ResolveUDPAddr("udp", utils.MyAddr[0])
		if err == nil {
			src.SendDataChannel(utils.ConnCommu, ActualChannelName, hashNode, isCreator, netAddr)
		}

		src.SendMessageChannel(utils.ConnCommu, ActualChannelName, []byte("[📎 "+utils.Username+" sent a file ("+fileHeaders[0].Filename+")📎]"), isCreator, utils.PrivateKey)

	} else if r.FormValue("quit") != "" {
		fmt.Println("(actionchannel) Quitter le channel")
		src.SendExitChannel(utils.ConnCommu, ActualChannel, utils.PrivateKey)

	} else if r.Form.Get("message") != "" {
		fmt.Println("(actionchannel)Envoyer un message")
		msg := append([]byte(utils.Username+" : "), []byte(r.Form.Get("message"))...)
		fmt.Println("msg : ", msg)
		src.SendMessageChannel(utils.ConnCommu, ActualChannelName, msg, isCreator, utils.PrivateKey)

	} else if r.FormValue("action-rm") != "" {
		fmt.Println("(actionchannel)Expulser des peers")

		for _, peer := range selectedPeers {
			src.RemovePeerFromChannel(ActualChannelName, peer.Adresse)
			msgLeave := fmt.Sprintf("%s a été expulsé du channel", html.EscapeString(peer.Name))
			src.SendMessageChannel(utils.ConnCommu, ActualChannelName, []byte(msgLeave), true, utils.PrivateKey)
		}
		src.SendMembersChannel(utils.ConnCommu, ActualChannel, utils.PrivateKey)

	} else if r.FormValue("action-add") != "" {
		fmt.Println("(actionchannel)Inviter des peers")

		var selectedPeersAddr []net.Addr
		for _, peer := range selectedPeers {
			fmt.Println("peer name : ", peer.Name)
			selectedPeersAddr = append(selectedPeersAddr, peer.Adresse)
			msgInvitation := fmt.Sprintf("%s a été ajouté au channel", html.EscapeString(peer.Name))
			src.SendMessageChannel(utils.ConnCommu, ActualChannelName, []byte(msgInvitation), true, utils.PrivateKey)
		}
		fmt.Println("Nbr of peer added : ", len(selectedPeersAddr))

		src.AddPeerIntoChannel(ActualChannelName, selectedPeersAddr)
		src.SendMembersChannel(utils.ConnCommu, ActualChannel, utils.PrivateKey)
	} else {
		fmt.Println("rien ud tout mdrrr")
	}

	http.Redirect(w, r, "/channel", http.StatusSeeOther)
}

func createOrJoinChannel(w http.ResponseWriter, r *http.Request) {
	if utils.Root == nil {
		http.Redirect(w, r, "/share-files", http.StatusSeeOther)
		return
	}

	fmt.Println("*** createOrJoinChannel ***")
	r.ParseForm()
	ActualChannelName = r.Form.Get("channel")

	if r.FormValue("create-channel") != "" {

		fmt.Println("(createOrJoin) create channel")
		channelName := r.Form.Get("channel-name")
		if channelName != "" {
			fmt.Println("il y a un name")
			if src.FindChannelByName(channelName) == nil {
				fmt.Println("on creer un nouveau channel vu que celui ci n'existe pas dans ma liste")
				// je justifie tout de suite le fait que l'on teste juste sur les groupes que dont user est membre (ou createur).
				// On a des applications de communications qu ne bloque pas les groupes de mêmes noms donc tester sur les groupes d'user est déjà ça...
				newChannel := &utils.Channel{
					Name:    channelName,
					Creator: utils.MyAddr,
					Peers:   []net.Addr{},
					Chat:    []string{},
				}
				fmt.Println("nombres de channels membres : ", len(utils.Channels))
				fmt.Println("AJout du channel dans la liste des channels")
				utils.Channels = append(utils.Channels, newChannel)

				fmt.Println("Apres ajout du channels dans notre liste")
				fmt.Println("nombres de channels membres : ", len(utils.Channels))
				ActualChannel = newChannel
				ActualChannelName = channelName

				src.SendCreateChannel(utils.ConnCommu, newChannel, utils.PrivateKey)
				http.Redirect(w, r, "/channel", http.StatusSeeOther)
				return
			} else {
				ErrorChannel = true
				fmt.Println("le channel exist deja")
				http.Redirect(w, r, "/create-channel", http.StatusSeeOther)
				return
			}
		} else {
			http.Redirect(w, r, "/create-channel", http.StatusSeeOther)
			return
		}

	} else if r.FormValue("enter-channel") != "" && ActualChannelName != "" {

		ActualChannel = src.FindChannelByName(ActualChannelName)
		if ActualChannel == nil {
			fmt.Println("oh wow...")
		}
		tmp := src.PeerIsInChannel(ActualChannelName, utils.MyAddr)
		isCreator := src.ContainsSlice(ActualChannel.Creator, utils.MyAddr)

		fmt.Println("isCreator : ", isCreator)
		fmt.Println("tmp (indice de placement dans le channel "+ActualChannelName+") : ", tmp)
		if tmp != -1 || isCreator {
			ActualChannel = src.FindChannelByName(ActualChannel.Name)
			http.Redirect(w, r, "/channel", http.StatusSeeOther)
			return
		} else {
			fmt.Println("pas dans le channel")
			http.Redirect(w, r, "/chooseCommunication", http.StatusSeeOther)
			return
		}
	}
	fmt.Println("on a ni create ni join (ou join mais sans selection)")
	http.Redirect(w, r, "/chooseCommunication", http.StatusSeeOther)
}
