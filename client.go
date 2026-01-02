package main

import (
	"bufio"
	"crypto/ecdsa"
	"encoding/binary"
	"fmt"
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

var fistAdd = true

var connCommu *net.UDPConn = nil
var CurrPeerConnected *utils.Peer = nil
var CurrList map[string][]byte = nil

func ThreadListener(conn *net.UDPConn) {
	log.Println("*** ThreadListener ***")

	for {
		buffer := make([]byte, 1500)
		n, srcAddr, err := conn.ReadFrom(buffer)
		if err != nil {
			log.Fatal(err)
		}
		if utils.Debug {
			log.Println("****ThreadListener*******")
			log.Println("ThreadListener", n, "octets recieve from", srcAddr.String())
			log.Println("ThreadListener", "type msg ", buffer[4])

			if buffer[4] == utils.ReplyError {
				fmt.Println("Erreur reçu :", string(buffer[7:]))
			}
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
		src.HandleRequest(conn, data.SenderAddr, data.Data, privateKey)
	}

}

func HandShake(peerName string, conn *net.UDPConn) (bool, string) {
	if utils.Debug {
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
		log.Fatal("Can't have key of Server")
	}
	peerPublicKey := utils.ParsePublicKey(key)

	// Envoi HelloRequest. Comme on est en UDP ,
	// une mécanisme de retransmission  est implémenté en backoff exponentielle
	// Mais qu'il faut aussi mettre des mecanisme si on recoit d'autre requete lorsqu'on attends de recevoir le reply

	utils.MuPWC.Lock()
	okHanShake := make(chan bool)
	utils.PeersWaitToConnect[peerName] = okHanShake

	utils.MuPWC.Unlock()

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

	ok := <-okHanShake
	if ok {
		newPeer := utils.Peer{
			Name:       peerName,
			Key:        peerPublicKey,
			Adresse:    peerAddr,
			ExpireTime: time.Now().Add(5 * time.Minute),
		}

		utils.AddPeerConnected(newPeer)
		utils.PeersMaintainConnection[peerAddr] = time.Now().Add(3 * time.Minute)
	}
	utils.MuPWC.Lock()
	delete(utils.PeersWaitToConnect, peerAddr)
	utils.MuPWC.Unlock()

	return ok, peerAddr
}

func nameGet(w http.ResponseWriter, r *http.Request) {
	const data = `<!DOCTYPE html>
<html>
<head></head>
<body>
<div style="margin:auto;">
<form action="/subcribe-name" method="post">
Enter a name to subscribe: <input type="text" name="name"/> <input type="submit"/></form>
</div>
</body>
</html>`

	if r.Method != "HEAD" && r.Method != "GET" {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprintf(w, data)
}

func subscribeName(w http.ResponseWriter, r *http.Request) {

	if r.Method != "POST" {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	r.ParseForm()
	name := r.Form.Get("name")

	fmt.Println("name donné ", name)

	if src.Subscribe(name, publicKey) {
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
			go src.KeepAlive(conn, peerAddr)

			go func() {
				for {
					time.Sleep(10 * time.Minute)
					if src.Subscribe(utils.Username, publicKey) {
						fmt.Println("Succeed to publish key")
						utils.RemovePeerConnected(utils.Server.Name)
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

		const data = `
		<!DOCTYPE html>
<html lang="fr">
<head>
  <meta charset="UTF-8">
  <title>Choisir un fichier</title>
</head>
<body>
  <h2>Partager des fichiers</h2>

  <form action="/share-files" method="post"  enctype="multipart/form-data">
    <input type="file" id="files" name="files" multiple />
    <br><br>
    <button type="submit">Envoyer</button>
  </form>

</body>
</html>
`
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, data)

	} else {

		const data = `<!DOCTYPE html>
			<html>
			<head></head>
			<body>
			<div style="margin:auto;">
			<form action="/subcribe-name" method="post">
			Enter a name to subscribe: <input type="text" name="name"/> <input type="submit"/></form>
			<div style="color:#f60814ff;">The name is used , try an another </div>
			</div>
			</body>
			</html>`

		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, data)
	}

}

func uploadFiles(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "not allowed method", http.StatusMethodNotAllowed)
		return
	}

	const data = `
		<!DOCTYPE html>
<html lang="fr">
<head>
  <meta charset="UTF-8">
  <title>Choisir un fichier</title>
</head>
<body>
  <h2>Partager des fichiers</h2>

  <form action="/share-files" method="post"  enctype="multipart/form-data">
    <input type="file" id="files" name="files" multiple />
    <br><br>
    <button type="submit">Envoyer</button>
  </form>

</body>
</html>
`
	fmt.Fprintf(w, data)

}

func uploadHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "not allowed method", http.StatusMethodNotAllowed)
		return
	}

	const maxUploadSize = 50 << 20 // 50MB total (à ajuster)
	r.Body = http.MaxBytesReader(w, r.Body, maxUploadSize)

	if err := r.ParseMultipartForm(maxUploadSize); err != nil {
		http.Error(w, "Fichiers trop gros ou requête invalide", http.StatusBadRequest)
		return
	}

	// Récupère la liste des fichiers
	fileHeaders := r.MultipartForm.File["files"]
	if len(fileHeaders) == 0 {
		http.Error(w, "Aucun fichier reçu (champ 'files')", http.StatusBadRequest)
		return
	}

	uploadDir := "./uploads"
	if fistAdd {
		err := os.RemoveAll(uploadDir)
		if err != nil {
			panic(err)
		}
		fistAdd = false
	}

	if err := os.MkdirAll(uploadDir, 0755); err != nil {
		http.Error(w, "Impossible de créer le dossier uploads", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprintf(w, "Upload réussi ✅ (%d fichier(s))<br><br>", len(fileHeaders))

	for _, fh := range fileHeaders {
		src, err := fh.Open()
		if err != nil {
			fmt.Fprintf(w, "❌ Erreur ouverture: %s<br>", fh.Filename)
			continue
		}

		original := filepath.Base(fh.Filename)
		original = strings.ReplaceAll(original, " ", "_")
		newName := fmt.Sprintf("%d_%s", time.Now().UnixNano(), original)
		dstPath := filepath.Join(uploadDir, newName)

		dst, err := os.Create(dstPath)
		if err != nil {
			src.Close()
			fmt.Fprintf(w, "❌ Erreur création: %s<br>", original)
			continue
		}

		_, copyErr := io.Copy(dst, src)

		dst.Close()
		src.Close()

		if copyErr != nil {
			fmt.Fprintf(w, "❌ Erreur écriture: %s<br>", original)
			continue
		}

		fmt.Fprintf(w, "✅ %s → %s<br>", original, dstPath)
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

	fmt.Fprintf(w, `<form action="/upload-files" method="post">
  <button type="submit">go back to choose another files to update</button>
</form> `)

	fmt.Fprintf(w, `<form action="/StartExchange">
  <button type="submit">Start To Exchange Files </button>
</form> `)

}

func choosePersonneToExchange(w http.ResponseWriter, r *http.Request) {
	if r.Method != "HEAD" && r.Method != "GET" {
		http.Error(w, "not allowed method", http.StatusMethodNotAllowed)
		return
	}

	peers := src.GetPeersList()
	const data = `<!DOCTYPE html>
			<html>
			<head></head>
			<body>
			<div style="margin:auto;">
			<form action="/Handshake" method="get">
			<label for="peer-select">Choose a personne:</label>
			<select name="peer" id="peer-select">
			<option value="">--Please choose an option--</option>
			%s
			</select>

			<button type="submit">Envoyer</button>

			</form>
			</div>
			</body>
			</html>`
	options := ""
	for _, item := range peers {
		if item != "" && item != utils.Username {
			options = options + "<option value=\"" + item + "\">" + item + "</option>"
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprintf(w, data, options)

}

func handshakeHandler(w http.ResponseWriter, r *http.Request) {
	r.ParseForm()
	peername := r.Form.Get("peer")

	_, ok := utils.GetPeerAddr(peername)
	if !ok {
		log.Println("not already connected")
		if connCommu == nil {
			http.Error(w, "had to suscirbe  before use", http.StatusBadRequest)
			return
		} else {
			ok, _ := HandShake(peername, connCommu)
			if !ok {

				peers := src.GetPeersList()
				const data = `<!DOCTYPE html>
			<html>
			<head></head>
			<body>
			<div style="margin:auto;">
			<form action="/Handshake" method="get">
			<label for="peer-select">Choose a personne:</label>
			<select name="peer" id="peer-select">
			<option value="">--Please choose an option--</option>
			%s
			</select>
			<div style="color:#f60814ff;">Can't connect to %s</div>

			<button type="submit">Envoyer</button>

			</form>
			</div>
			</body>
			</html>`
				options := ""
				for _, item := range peers {
					if item != "" && item != utils.Username {
						options = options + "<option value=\"" + item + "\">" + item + "</option>"
					}
				}
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				fmt.Fprintf(w, data, options, peername)
				return

			}

		}

	}

	addr, ok := utils.GetPeerAddr(peername)
	peer, _ := utils.GetPeer(addr)
	CurrPeerConnected = &peer
	CurrList = make(map[string][]byte)
	log.Println("Send Root")
	root, n := src.SendRootRequest(connCommu, peer.Adresse, peer.Key)
	log.Println("Send Root")

	tmp, l := src.SendDatumRequest(connCommu, peer.Adresse, root[7:7+n], peer.Key)
	data := tmp[7+32 : 7+l]
	cpt := 0
	for {
		entry := data[cpt : cpt+64]
		nameEntry := string(entry[:32])
		hashEntry := entry[32:]
		CurrList[nameEntry] = hashEntry
		fmt.Fprintf(w, "<br>%s</br>", nameEntry)
		cpt += 64
		if cpt >= len(data) {
			break
		}
	}

}

func main() {
	if !utils.InteractionTerminal {
		http.HandleFunc("/name-get", nameGet)
		http.HandleFunc("/subcribe-name", subscribeName)
		http.HandleFunc("/share-files", uploadHandler)
		http.HandleFunc("/StartExchange", choosePersonneToExchange)
		http.HandleFunc("/Handshake", handshakeHandler)

		err := http.ListenAndServe(":8080", nil)
		log.Fatal("ListenAndServe: ", err)
	} else {
		// boucle to enter a peername
		scan := bufio.NewScanner(os.Stdin)

		utils.Root = src.ChooseRoot(scan)
		fmt.Println("node content : ", utils.Root.Content)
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
			go src.KeepAlive(conn, peerAddr)
			go func() {
				for {
					time.Sleep(10 * time.Minute)
					if src.Subscribe(utils.Username, publicKey) {
						fmt.Println("Published the key")
						HandShake(utils.ServerName, conn)
					} else {
						fmt.Println("Not published ")
					}
				}

			}()
		}

		//* thread pour clean les peer non connecter
		go func() {
			timeSleep := 2 * time.Minute
			minTime := time.Now().Add(3 * time.Minute)
			for {
				time.Sleep(timeSleep)
				utils.CleanPeerConnected()
				minTime = time.Now().Add(3 * time.Minute)
				for _, peer := range utils.PeersConnected {
					if peer.ExpireTime.Before(minTime) {
						minTime = peer.ExpireTime
					}
				}
				timeSleep = time.Until(minTime)
			}

		}()
		// listPeer := src.GetPeersList()

		time.Sleep(1 * time.Second)
		fmt.Println("MON ADRESSE: ", src.GetPeerAdresses(utils.Username))

		// fmt.Println("List of peers : ")
		// for x, item := range listPeer {
		// 	fmt.Println(x, " : ", item)
		// }

		// connCommu = conn

		// fmt.Print("A qui voulais vous vous connectez (numéro)?")
		// scan.Scan()
		// peer := strings.TrimSpace(scan.Text())

		// peerIndex, _ := strconv.Atoi(peer)
		// fmt.Println("numero entree", peerIndex)
		// fmt.Println("-", listPeer[peerIndex], "-")

		// res, _ := HandShake(listPeer[peerIndex], conn)

		//if !res {
		//	log.Fatal("Can't reach ", listPeer[peerIndex])
		//}

		// tmp1(conn, scan, listPeer[peerIndex])

		//src.NATTraversal(conn, src.GetPeerAdresses(listPeer[peerIndex])[0], privateKey)
		for {

		}

	}
}

func tmp1(conn *net.UDPConn, scan *bufio.Scanner, peerName string) {
	peerAddr := src.GetPeerAdresses(peerName)
	fmt.Println("==>> Recherche de la clé public du serveur")
	peer := utils.FindPeer(peerAddr[0], utils.PeersConnected)
	if peer == nil {
		fmt.Println("Echec de la recherche de la clé du serveur !!!")
		return
	}

	// Demande du root du serveur
	fmt.Println("==>> Demande du root ")
	tmp, _ := src.SendRootRequest(conn, peer.Adresse, peer.Key)
	if len(tmp) == 0 {
		fmt.Println("Echec de la recupération de la réponse....")
		return
	}

	roohash := tmp[7 : 7+32]

	// get node rooot

	tmp, _ = src.SendDatumRequest(conn, peer.Adresse, roohash, peer.Key)
	if len(tmp) == 0 {
		fmt.Println("Echec de la recupération de la réponse....")
		return
	}

	typeNode := tmp[39]
	Value := tmp[40:]

	root := &utils.Node{
		Type:    utils.TypeNode(typeNode),
		Content: Value,
	}

	curRoot := root

	newtmp := true
	var entries map[string]([]byte)
	for {
		if newtmp {
			entries = make(map[string]([]byte))
			GetEntries(tmp, entries, peer, curRoot)
			newtmp = false
		}

		index := 0
		for name, _ := range entries {
			fmt.Println(index, ":", name)
			index++
		}
		fmt.Println("Enter a entryname to get")
		scan.Scan()
		entryname := scan.Text()
		hash, ok := entries[entryname]
		fmt.Println("file enter :", entryname)
		if !ok {
			fmt.Println("entryname not valid")
			continue
		} else {
			tmp, _ = src.SendDatumRequest(conn, peer.Adresse, hash, peer.Key)
			if len(tmp) == 0 {
				fmt.Println("Echec de la recupération de la réponse....")
				return
			}
			if tmp[39] == utils.CHUNK || tmp[39] == utils.BIG {
				node := GetFile(tmp, peer)
				fmt.Println(node)
				src.NodeToFic(node, entryname)
			} else {
				newtmp = true
			}
		}

	}

	/*
		if tmp[39] == utils.CHUNK || tmp[39] == utils.BIG {
			tmp, _ := src.SendDatumRequest(conn, Server.Adresse, nameFile, Value[0:32], Server.Key, true)
			fmt.Println("Type de noeud : ", tmp[39])
		} else {


		}

		fmt.Println("en dehird de la boucle")
	*/

}

func FindDirOfafile(filename string, root *utils.Node) (*utils.Node, bool) {
	if root.Type == utils.CHUNK || root.Type == utils.BIG {
		return nil, false
	} else if root.Type == utils.DIRECTORY {
		for i := 0; i < len(root.Content); i += 64 {
			if string(root.Content[i:i+32]) == filename {
				return root, true
			}
		}
		return nil, false

	} else {
		for _, children := range root.Childrens {
			parent, ok := FindDirOfafile(filename, children)
			if ok {
				return parent, true
			}
		}
		return nil, false
	}

}

func GetEntries(dataReply []byte, entries map[string]([]byte), Server *utils.Peer, root *utils.Node) {
	fmt.Println("datagram", len(dataReply))
	fmt.Println("value", len(dataReply[40:]))
	fmt.Println("root", root)
	if dataReply[39] == utils.DIRECTORY {
		fmt.Println("AJOUTER DANS LE MAP")
		for i := 40; i < len(dataReply); i += 64 {
			entryname := string(dataReply[i : i+32])
			entryname = strings.TrimRight(string(entryname), "\x00 ")
			hash := dataReply[i+32 : i+64]
			entries[entryname] = hash
		}

	} else if dataReply[39] == utils.BIGDIRECTORY {

		root.Childrens = make([]*utils.Node, (len(dataReply)-40)/32)

		j := 0
		for i := 40; i < len(dataReply); i += 32 {

			fmt.Println("start ", i, "end", i+32)
			fmt.Println(connCommu)
			rp, _ := src.SendDatumRequest(connCommu, Server.Adresse, dataReply[i:i+32], Server.Key)
			fmt.Println("apres SendDatum")
			if rp[4] == utils.DataReply {

				newnode := &utils.Node{
					Type:    utils.TypeNode(rp[39]),
					Content: rp[40:],
				}
				root.Childrens[j] = newnode
				j++
				GetEntries(rp, entries, Server, newnode)
			}

		}
	} else {
		fmt.Println("not dir nor BigDir")
	}
}

func GetFile(dataReply []byte, Server *utils.Peer) *utils.Node {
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
				rp, _ := src.SendDatumRequest(connCommu, Server.Adresse, dataReply[i:i+32], Server.Key)
				tabNode[j] = GetFile(rp, Server)
			}(j)
			j++
		}
		wg.Wait()
		node.Childrens = tabNode
		return node

	}
}
