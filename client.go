package main

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"encoding/binary"
	"fmt"
	"html"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"protocoles-internet/src"
	"protocoles-internet/utils"
	"strings"
	"sync"
	"time"
)

var privateKey *ecdsa.PrivateKey = utils.GeneratePrivateKey()
var publicKey *ecdsa.PublicKey = utils.GetPublicKey(privateKey)

var addrLocal *net.Addr = nil
var addrRemote *net.Addr = nil

var validationFile bool = false
var nameUsed bool = false
var filesAdded []string
var filesListState map[string]bool = make(map[string]bool)
var ActualPeerName string = ""
var ActualPeer *utils.Peer = nil
var fistAdd = true
var errorHandShake = false
var currentDirectory string
var currentHashAsked []byte
var lenCurrentHashAsked int
var hashDirectory [][]byte = make([][]byte, 1024)
var lenHashDirectory int
var entries map[string]([]byte)
var currentNode *utils.Node

var connCommu *net.UDPConn = nil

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

func ThreadHandlerRquest(conn *net.UDPConn) {
	for {
		data := <-utils.ChListenToWriteHandlerRequest
		if utils.ThreadDebug {
			fmt.Println("ThreadHandlerRequest", len(data.Data))
		}
		go func(rq utils.Datagramme) {
			src.HandleRequest(conn, data.SenderAddr, data.Data, privateKey)

		}(data)
	}

}

func HandShake(peerName string, conn *net.UDPConn) (bool, string) {
	if utils.DebugGlobal {
		fmt.Println("*** HANDSHAKE ***")
	}
	peerAddress := src.GetPeerAdresses(peerName)
	for i, item := range peerAddress {
		fmt.Println(i, ":", item)
	}
	if len(peerAddress) <= 1 {
		log.Println(peerName + ": " + "hasn't register adresses")
		return false, ""
	}

	// TO GET PUBLIC KEY
	key := src.GetCryptographickeys(peerName)
	if key == nil {
		fmt.Println("key nil", key)
		return false, ""
	}
	peerPublicKey := utils.ParsePublicKey(key)

	// Envoi HelloRequest. Comme on est en UDP ,
	// une mécanisme de retransmission  est implémenté en backoff exponentielle
	// Mais qu'il faut aussi mettre des mecanisme si on recoit d'autre requete lorsqu'on attends de recevoir le reply

	var peerAddr string
	for _, item := range peerAddress {
		if item == "" {
			log.Println(peerName + " adresses : NO ONE IS reacheable ")
			return false, ""
		} else {

			if peerName != utils.ServerName {
				src.NATTraversal(conn, item, privateKey)
			}
			if src.SendHelloRequest(conn, peerName, item, peerPublicKey, privateKey) != nil {
				peerAddr = item
				break
			}

		}
	}
	if peerName == utils.ServerName {
		<-utils.OkHelloRequestServer
	}

	peer, ok := utils.GetPeer(peerAddr)
	if !ok {
		newPeer := utils.Peer{
			Name:       peerName,
			Key:        peerPublicKey,
			Adresse:    peerAddr,
			ExpireTime: time.Now().Add(5 * time.Minute),
		}
		utils.AddPeerConnected(newPeer)
		go src.KeepAlive(conn, peerAddr)
	} else {
		peer.ExpireTime = time.Now().Add(5 * time.Minute)
	}

	return ok, peerAddr
}

func NameGet(w http.ResponseWriter, r *http.Request) {
	msg := ""
	if nameUsed {
		msg = "Already used"
	}

	data := `<!DOCTYPE html>
		<html>
		<head>
		<meta charset="UTF-8">
		<title> Subscribe </title>
		<link rel="stylesheet" type="text/css" href="/css/nameGet.css">
		</head>
		<body>
		<div class="form-container">
			<h3>Enter a username </h3>
			<form action="/subcribe-name" method="post">
			<input type="text" name="name" color="red" placeholder="` + msg + `" required />
			<input type="submit" value="Registration"/>
			</form>
		</div>
		</body>
		</html>`

	if r.Method != "HEAD" && r.Method != "GET" {
		http.Error(w, "(nameget) method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprintf(w, data)
}

func SubscribeName(w http.ResponseWriter, r *http.Request) {
	fmt.Println("*** SuscribeName ***")
	if r.Method != "POST" {
		http.Error(w, "(SubscribeName) method not allowed", http.StatusMethodNotAllowed)
		return
	}
	r.ParseForm()
	name := r.Form.Get("name")

	if utils.DebugGlobal {
		fmt.Println("name donné ", name)
	}

	if src.Subscribe(name, publicKey) {
		nameUsed = false
		utils.Username = name

		conn, err := net.ListenUDP("udp", &net.UDPAddr{Port: 0})
		connCommu = conn
		if err != nil {
			log.Fatal("After ListenUDP", err)
		}
		fmt.Println("localAddr", conn.LocalAddr(), "NAT addr", conn.RemoteAddr())

		go ThreadListener(conn)

		go ThreadHandlerRquest(conn)

		//Hanshake avec le serveur

		ok, peerAddr := HandShake(utils.ServerName, conn)
		if !ok {
			log.Fatal("Can't reach server")
		} else {
			fmt.Println("HANSHAKE SUCCEED")
			utils.AddrServeur, err = net.ResolveUDPAddr("udp", peerAddr)

			go func() {
				for {
					time.Sleep(10 * time.Minute)
					if src.Subscribe(utils.Username, publicKey) {
						fmt.Println("Succeed to publish key")
						ok, _ := HandShake(utils.ServerName, conn)
						if !ok {
							log.Fatal("Can't reach server")
						} else {
							fmt.Println("HANSHAKE SUCCEED")
						}
					}
				}
			}()

		}

		http.Redirect(w, r, "/share-files", http.StatusSeeOther)

	} else {
		nameUsed = true
		http.Redirect(w, r, "/name-get", http.StatusSeeOther)
	}

}

func UploadFiles(w http.ResponseWriter, r *http.Request) {
	utils.Root = &utils.Node{}

	if utils.Username == "" {
		http.Redirect(w, r, "/name-get", http.StatusSeeOther)
	}

	if r.Method == http.MethodGet {
		validation := ""
		errors := ""

		if validationFile {
			files := []string{}
			filesNotOk := []string{}

			for _, file := range filesAdded {
				if filesListState[file] {
					files = append(files, "<li>"+"✅ "+file+"</li>")
				} else {
					filesNotOk = append(files, "<li>"+"❌ "+file+"</li>")
				}
			}

			validation = `<ul id="files-list">` + strings.Join(files, "") + `</ul>`
			errors = `<ul id="files-list">` + strings.Join(filesNotOk, "") + `</ul>`
		}

		data := `<!DOCTYPE html>
			<html>
			<head>
				<meta charset="UTF-8">
				<title>Share files</title>
				<link rel="stylesheet" type="text/css" href="/css/shareFiles.css">
			</head>
			<body>
			<div class="forms">
				<div class="form-container">
					<h2>Select your files</h2>
					<form method="post" action="/share-files" enctype="multipart/form-data">
						<input type="file" id="files" name="files" multiple />
						<br><br>
						<h6>All files ready while be copied into the folder "uploads".</h6>
						<br>
						<input type="submit" value="Vérifier"/>
					</form>
				</div>
				<br><br>
				<div class="files-state">
					<div class="form-container-ok">
						<h3>Files ready</h3>
						<form action="/peersChoice" method="post" enctype="multipart/form-data">` + validation + `<input type="submit" value="Envoyer"/></form>
					</div>
					<br><br>
					<div class="form-container-ko">
						<h3>Files with error encountered</h3>
						<form action="/share-files" method="post" enctype="multipart/form-data">` + errors + `<input type="submit" value="Réessayer"/></form>
					</div>
				</div>
			</div>
			</body>
			</html>
			`

		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, data)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "(upload loader) not allowed method", http.StatusMethodNotAllowed)
		return
	}

	uploadHandler(w, r)
}

func uploadHandler(w http.ResponseWriter, r *http.Request) {
	fmt.Println("*** uploadHandler ***")

	const maxUploadSize = 50 << 20 // 50MB total (à ajuster)
	r.Body = http.MaxBytesReader(w, r.Body, maxUploadSize)

	if err := r.ParseMultipartForm(maxUploadSize); err != nil {
		http.Error(w, "Fichiers trop gros ou requête invalide", http.StatusBadRequest)
		return
	}

	// Récupère la liste des fichiers
	fileHeaders := r.MultipartForm.File["files"]
	if len(fileHeaders) == 0 {
		utils.Root = src.CreateTree([]string{})

		validationFile = true
		fmt.Println("==>> Redirection vers /share-files")
		http.Redirect(w, r, "/share-files", http.StatusSeeOther)
		return
	}

	// Suppression des fichiers qu'il ya avit dans uploads
	uploadDir := "./uploads"
	if fistAdd {
		err := os.RemoveAll(uploadDir)
		if err != nil {
			panic(err)
		}
		fistAdd = false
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
			filesAdded = append(filesAdded, fh.Filename)
			filesListState[fh.Filename] = false
			continue
		}

		original := filepath.Base(fh.Filename)
		original = strings.ReplaceAll(original, " ", "_")
		newName := fmt.Sprintf("%d_%s", time.Now().UnixNano(), original)
		dstPath := filepath.Join(uploadDir, newName)

		dst, err := os.Create(dstPath)
		if err != nil {
			src.Close()
			filesAdded = append(filesAdded, fh.Filename)
			filesListState[fh.Filename] = false
			continue
		}

		_, copyErr := io.Copy(dst, src)

		defer dst.Close()
		defer src.Close()

		if copyErr != nil {
			filesAdded = append(filesAdded, fh.Filename)
			filesListState[fh.Filename] = false
			continue
		}

		filesListState[fh.Filename] = true
		filesAdded = append(filesAdded, original)
	}

	files, err := os.ReadDir("./uploads")
	if err != nil {
		log.Fatal(err)
	}
	var filesnames []string

	for _, file := range files {
		fmt.Println(file.Name())
		filesnames = append(filesnames, "./uploads/"+file.Name())
	}
	fmt.Println("filenames", filesnames)
	utils.Root = src.CreateTree(filesnames)

	validationFile = true
	http.Redirect(w, r, "/share-files", http.StatusSeeOther)
}

func choosePersonneToExchange(w http.ResponseWriter, r *http.Request) {
	if utils.Root == nil {
		fmt.Println("*** PAS DE ROOT ***")
		http.Redirect(w, r, "/share-files", http.StatusSeeOther)
	}

	fmt.Println("*** choosePersonneToExchange ***")
	if r.Method != "HEAD" && r.Method != "GET" && r.Method != "POST" {
		http.Error(w, "(choose personne to exchange) not allowed method", http.StatusMethodNotAllowed)
		return
	}

	msg := ""
	if errorHandShake {
		msg = fmt.Sprintf(`<div class="err"><p>Error during handshake with %s</p></div><br>`, ActualPeerName)
	}

	peers := src.GetPeersList()

	options := ""
	for _, item := range peers {
		if item != "" && item != utils.Username {
			options = options + "<option value=\"" + item + "\">" + item + "</option>"
		}
	}

	currentDirectory = "./"

	const data = `<!DOCTYPE html>
					<html>
					<head>
						<meta charset="UTF-8">
						<title>Select a peer</title>
						<link rel="stylesheet" type="text/css" href="/css/peerList.css">
					</head>
					<body>
						<div class="form-container">
							<h2>Choose a person:</h2>
							<form action="/Handshake" method="get">
								<select name="peer" id="peer-select" required>
									<option value="">--Please choose an option--</option>
									%s
								</select>
								<br><br>
								<div class="info">
									%s
								</div>
								<input type="submit" value="Begin communication"/>
							</form>
							<br>
							<form action="/share-files" method="get">
								<input type="submit" value="Go back"/>
							</form>
						</div>
					</body>
					</html>`

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprintf(w, data, options, msg)
}

func handshakeHandler(w http.ResponseWriter, r *http.Request) {
	r.ParseForm()
	ActualPeerName = r.Form.Get("peer")

	addr, ok := utils.GetPeerAddr(ActualPeerName)
	if !ok {
		log.Println("not already connected")
		if connCommu == nil {
			http.Error(w, "had to suscirbe  before use", http.StatusBadRequest)
			return
		} else {
			ok, _ := HandShake(ActualPeerName, connCommu)
			if !ok {
				errorHandShake = true

				http.Redirect(w, r, "/peersChoice", http.StatusSeeOther)
			}
		}
	}

	_, err := os.Stat("Downloads")
	if err != nil {
		os.Mkdir("Downloads", 0755)
	}

	peer, _ := utils.GetPeer(addr)
	ActualPeer = &peer
	data, x := src.SendRootRequest(connCommu, peer.Adresse, peer.Key)
	currentHashAsked, lenCurrentHashAsked = src.SendDatumRequest(connCommu, peer.Adresse, data[7:7+x], peer.Key)

	root := &utils.Node{
		Type:    utils.TypeNode(currentHashAsked[39]),
		Content: currentHashAsked[40:],
	}

	ActualPeer.Root = root
	hashDirectory[lenHashDirectory] = currentHashAsked
	lenHashDirectory += 1

	currentNode = ActualPeer.Root
	entries = make(map[string]([]byte))
	GetEntries(currentHashAsked, entries, ActualPeer, currentNode)
	utils.AddPeerConnected(*ActualPeer)

	http.Redirect(w, r, "/communication", http.StatusSeeOther)
}

func communicationSetting() (string, string) {
	tree := ""

	for name := range entries {
		s := `<label class="item"><input type="radio" name="filename" value="%s"><span class="indent">%s</span></label>`
		tree += fmt.Sprintf(s+"<br><br>", name, name)
	}

	chat := ""
	for i := 0; i < len(ActualPeer.Chat); i++ {
		chat += fmt.Sprintf(`<div class="chat">%s</div>`, html.EscapeString(ActualPeer.Chat[i]))
	}

	return tree, chat
}

func communicationPeer(w http.ResponseWriter, r *http.Request) {
	if ActualPeerName == "" || currentDirectory == "" {
		http.Redirect(w, r, "/peersChoice", http.StatusSeeOther)
		return
	}

	fmt.Println("current Hash : ", currentHashAsked)

	tree, chat := communicationSetting()

	// Le rafraichissement de la page se fera chaque 15 secondes
	data := `<!DOCTYPE html>
				<html>
				<head>
					<meta http-equiv="refresh" content="15">
					<title>Exchange</title>
					<link rel="stylesheet" type="text/css" href="/css/communicationPage.css">
				</head>
				<body>
				<div class="container">
					<div class="buttons">
						<form action="/peersChoice" method="get" class="back-form">
							<input class="back" type="submit" value="Go back"/>
						</form>
						<br>
						<form action="/send-request" method="get" class="back-form">
							<input class="all" name="download-all" type="submit" value="Download all"/>
						</form>
					</div>
					<form class="tree" action="/send-request">
						<img src="/icons/folder.png" class="icon"><span>%s</span>
						<br><br>
						%s
						<br><br>
						<input type="submit" name="tree-back" value=".."/>
						<input type="submit" name="get" value="Get"/>
					</form>
					<br><br><br>
					<div class="chat">
						<img src="/icons/messages.png" class="icon"><span>Chat with %s</span>
						<br><br><br>
						<div class="messages">
						%s
						</div>
						<form class="chat-form" action="/send-request" method="post">
							<input type="text" name="message" placeholder="Enter your message" required>
							<input type="submit" value="Send">
						</form>
					</div>
					<br><br>
				</div>
				</body>
				</html>`

	fmt.Fprintf(w, data, currentDirectory, tree, ActualPeerName, chat)
}

func downloadAll(hash []byte, path string, peer *utils.Peer) {
	fmt.Println("*** downloadAll ***")

	data, l := src.SendDatumRequest(connCommu, peer.Adresse, hash, peer.Key)
	if l <= 40 && data[39] == utils.NoDataReply {
		fmt.Println("Failure while asking data")
		return
	}

	switch data[39] {

	case utils.CHUNK, utils.BIG:
		fmt.Println("(chunk/big)path :", path)
		node := GetFile(data, peer)
		if node != nil {
			src.NodeToFic(peer, node, path, false)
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

			downloadAll(entryHash, filepath.Join(path+"/"+name), peer)
		}

	case utils.BIGDIRECTORY:
		entries := data[40:]
		for i := 0; i+32 <= len(entries); i += 32 {
			entryHash := entries[i : i+32]
			downloadAll(entryHash, path, peer)
		}

	default:
		fmt.Println("(downloadAll)aie aie aieeeeee")
	}
}

func communicationHandler(w http.ResponseWriter, r *http.Request) {
	r.ParseForm()
	filename := r.Form.Get("filename")
	msg := r.Form.Get("message")

	if r.FormValue("download-all") != "" {
		downloadAll(currentHashAsked[7:39], "Downloads/"+ActualPeerName+"/"+currentDirectory, ActualPeer)
		http.Redirect(w, r, "/communication", http.StatusSeeOther)
		return

	} else if r.FormValue("tree-back") != "" {
		if lenHashDirectory > 1 {
			lenHashDirectory -= 1
			currentHashAsked = hashDirectory[lenHashDirectory-1]

			currentDirectory = currentDirectory[:len(currentDirectory)-1]
			x := strings.LastIndex(currentDirectory, "/")
			currentDirectory = currentDirectory[:x+1]

			currentNode, _ = src.SearchFromHash(currentNode, currentHashAsked, ActualPeer)
			entries = make(map[string]([]byte))
			GetEntries(currentHashAsked, entries, ActualPeer, currentNode)
		}
		http.Redirect(w, r, "/communication", http.StatusSeeOther)
		return
	}

	if filename == "" && msg != "" {
		// c'est un envoi de messages
		src.SendChatMsg(connCommu, ActualPeer.Adresse, msg, privateKey)

	}
	hash, _ := entries[filename]

	// C'est un datumRequest
	currentHashAsked, lenCurrentHashAsked = src.SendDatumRequest(connCommu, ActualPeer.Adresse, hash, ActualPeer.Key)
	hashDirectory[lenHashDirectory] = currentHashAsked
	lenHashDirectory += 1

	if currentHashAsked[39] == utils.CHUNK || currentHashAsked[39] == utils.BIG {
		node := GetFile(currentHashAsked, ActualPeer)
		src.NodeToFic(ActualPeer, node, filename, true)

	} else if currentHashAsked[39] == utils.DIRECTORY || currentHashAsked[39] == utils.BIGDIRECTORY {
		currentDirectory += string(filename + "/")
		currentNode, _ = src.SearchFromHash(currentNode, currentHashAsked, ActualPeer)

		fmt.Println("currentNode.Content : ", currentNode.Content)

		entries = make(map[string]([]byte))
		GetEntries(currentHashAsked, entries, ActualPeer, currentNode)
	}

	http.Redirect(w, r, "/communication", http.StatusSeeOther)
}

func main() {
	if !utils.InteractionTerminal {
		http.HandleFunc("/name-get", NameGet)
		http.HandleFunc("/subcribe-name", SubscribeName)
		http.HandleFunc("/share-files", UploadFiles)
		http.HandleFunc("/check-files", uploadHandler)
		http.HandleFunc("/peersChoice", choosePersonneToExchange)
		http.HandleFunc("/Handshake", handshakeHandler)
		http.HandleFunc("/communication", communicationPeer)
		http.HandleFunc("/send-request", communicationHandler)

		http.Handle("/icons/", http.StripPrefix("/icons/", http.FileServer(http.Dir("interfaces/icons"))))
		http.Handle("/css/", http.StripPrefix("/css/", http.FileServer(http.Dir("interfaces/css"))))
		err := http.ListenAndServe(":8080", nil)
		log.Fatal("ListenAndServe: ", err)
	} else {
		// boucle to enter a peername
		scan := bufio.NewScanner(os.Stdin)

		utils.Root = src.ChooseRoot(scan)

		// fmt.Println("node content : ", (utils.Root).Content)
		for {
			fmt.Print("Enter a peername to subscribe please :")
			scan.Scan()
			utils.Username = scan.Text()
			fmt.Println("You enter name \"" + utils.Username + "\"")
			if src.Subscribe(utils.Username, publicKey) {
				go func() {
					for {
						time.Sleep(10 * time.Minute)
						if src.Subscribe(utils.Username, publicKey) {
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
		connCommu = conn

		fmt.Println("localAddr", conn.LocalAddr(), "NAT addr", conn.RemoteAddr())

		//go ThreadControl()

		go ThreadListener(conn)

		go ThreadHandlerRquest(conn)

		//Hanshake avec le serveur
		ok, peerAddr := HandShake(utils.ServerName, conn)
		if !ok {
			log.Fatal("Can't reach server")
		} else {
			fmt.Println("HANSHAKE SUCCEED")
			utils.AddrServeur, err = net.ResolveUDPAddr("udp", peerAddr)
			go func() {
				for {
					time.Sleep(10 * time.Minute)
					if src.Subscribe(utils.Username, publicKey) {
						fmt.Println("Published the key")
						utils.RemovePeerConnected(utils.ServerName)
						HandShake(utils.ServerName, conn)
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
		var peer utils.Peer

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
				ok, addr := HandShake(peername, connCommu)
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

		tmp1(conn, scan, &peer)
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
					src.NodeToFic(peer, newnode, entryname, true)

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

func getNameEntry(value []byte, entries map[string]([]byte)) {
	for i := 0; i < len(value); i += 64 {
		entryname := string(value[i : i+32])
		entryname = strings.TrimRight(string(entryname), "\x00 ")
		hash := value[i+32 : i+64]
		entries[entryname] = hash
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
		getNameEntry(dataReply[40:], entries)
	case utils.BIGDIRECTORY:

		root.Childrens = make([]*utils.Node, (len(dataReply)-40)/32)

		j := 0

		for i := 40; i < len(dataReply); i += 32 {
			if utils.DebugGlobal {
				fmt.Println("start ", i, "end", i+32)
				fmt.Println(connCommu)
			}
			rp, ok := src.SendDatumRequest(connCommu, peer.Adresse, dataReply[i:i+32], peer.Key)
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
				rp, ok := src.SendDatumRequest(connCommu, peer.Adresse, dataReply[i:i+32], peer.Key)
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
