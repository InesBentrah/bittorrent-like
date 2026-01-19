package main

import (
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"protocoles-internet/gui"
	"protocoles-internet/src"
	"protocoles-internet/utils"
	"strings"
	"sync"
	"time"
)

var fistAdd = true

var CurrPeerConnected *utils.Peer = nil
var CurrList map[string][]byte = nil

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

	if src.Subscribe(name, utils.PublicKey) {
		utils.Username = name

		conn, err := net.ListenUDP("udp", &net.UDPAddr{Port: 0})
		utils.ConnCommu = conn
		if err != nil {
			log.Fatal("After ListenUDP", err)
		}
		fmt.Println("localAddr", conn.LocalAddr(), "NAT addr", conn.RemoteAddr())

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
					time.Sleep(10 * time.Minute)
					if src.Subscribe(utils.Username, utils.PublicKey) {
						fmt.Println("Succeed to publish key")
						ok, _ := src.HandShake(utils.ServerName, conn)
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
		if utils.ConnCommu == nil {
			http.Error(w, "had to suscirbe  before use", http.StatusBadRequest)
			return
		} else {
			ok, _ := src.HandShake(peername, utils.ConnCommu)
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
	CurrPeerConnected = peer
	CurrList = make(map[string][]byte)
	//log.Println("before Send Root")
	root, n := src.SendRootRequest(utils.ConnCommu, peer.Adresse.String(), peer.Key)
	//log.Println("after Send Root")

	tmp, l := src.SendDatumRequest(utils.ConnCommu, peer.Adresse.String(), root[7:7+n], peer.Key)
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
		utils.Root = src.CreateTreeFromDir()
		src.InitArbreMap()
		gui.GuiTerminal()

		//node := src.CreateNode("./ressources/uploads/PeaceSign.mp4")
		//
		/*
			fmt.Println("nombre node ", src.GetNbrNode(node2))

			count := 0

			stack := []*utils.Node{node2}

			for len(stack) > 0 {
				curr := stack[0]
				stack = stack[1:]
				stack = append(stack, curr.Childrens...)
				for _, item := range curr.Childrens {
					if item.Type == utils.BIG {
						count++
					}
				}

			}



		fmt.Println("count of big", count)*/

		/*node2 := src.CreateNode("./ressources/uploads/nanosecond.webm")
		fmt.Println("nombre node ", src.GetNbrNode(node2))

		node := PrintTrace(append([]byte{byte(node2.Type)}, node2.Content...))

		src.NodeToFic(nil, node, "veide")
		log.Println("count ", count)
		//src.PrintArbre(utils.Root)
		/*node := src.SearchHash([]byte{76, 152,
			209, 68, 8, 94, 228, 84, 134, 161,
			231, 255, 82, 91, 237, 71, 126, 5, 44, 167, 50,
			32, 140, 194,
			90, 162,
			102, 76,
			227, 146, 21, 146})
		fmt.Println(node == utils.Root, "le type de ", node.Type)*/
		//testVitesseRecherche()

		//fmt.Println(utils.Root.Type)
		//fmt.Println("content ", utils.Root.Content)
		//hash := utils.GetHashOfNode(*utils.Root)
		//content := src.SearchHashFromMap(hash)
		//fmt.Println("hahs", hash)
		//fmt.Println("***********************")
		//fmt.Println(utils.GetDatum2(11, true, true, content, nil, nil))
		//testVitesseRecherchesurMap()
		//testVitesseRecherche() */
	}

}

var count int = 0
var mutex sync.Mutex

func PrintTrace(reply []byte) *utils.Node {

	if reply[0] == utils.CHUNK {
		return &utils.Node{
			Type:    utils.CHUNK,
			Content: reply[1:],
		}
	}
	var wg sync.WaitGroup
	//tabNode := make([]*utils.Node, (len(node2.Content) / 32))
	j := 0

	node := &utils.Node{
		Type:    utils.BIG,
		Content: reply[1:],
	}
	tabNode := make([]*utils.Node, (len(reply[1:]) / 32))

	for i := 1; i < len(reply); i += 32 {
		wg.Add(1)

		//log.Println("dans ", reply[i:i+32])
		go func(j int, hash []byte) {
			defer wg.Done()
			mutex.Lock()
			count++
			mutex.Unlock()
			log.Println("dans thread", hash)
			rp := src.SearchHashFromMap(hash)

			tabNode[j] = PrintTrace(rp)
		}(j, reply[i:i+32])
		j++
	}
	wg.Wait()

	node.Childrens = tabNode
	return node

}

func testVitesseRecherchesurMap() {

	node := src.CreateNode("./ressources/uploads/PeaceSign.mp4")
	node2 := src.CreateNode("./ressources/uploads/nanosecond.webm")

	fmt.Println("nombre node ", src.GetNbrNode(node))

	// teste sur le temps de recherche
	stack := []*utils.Node{node}
	log.Println("**********************Node1*********************")
	for len(stack) > 0 {
		curr := stack[0]
		stack = stack[1:]

		stack = append(stack, curr.Childrens...)

		start := time.Now()
		rs := src.SearchHashFromMap(utils.GetHashOfNode(*curr))

		end := time.Now()
		fmt.Println(rs == nil)

		log.Println(end.Sub(start).Seconds())
	}

	stack = []*utils.Node{node2}

	log.Println("**********************Node2*********************")
	for len(stack) > 0 {
		curr := stack[0]
		stack = stack[1:]

		for _, item := range curr.Childrens {
			stack = append(stack, item)
		}
		start := time.Now()
		rs := src.SearchHashFromMap(utils.GetHashOfNode(*curr))

		end := time.Now()
		fmt.Println(rs == nil)

		log.Println(end.Sub(start).Seconds())
	}

	utils.Root = src.CreateTreeFromDir()

}

func testVitesseRecherche() {
	node := src.CreateNode("./ressources/uploads/PeaceSign.mp4")
	node2 := src.CreateNode("./ressources/uploads/nanosecond.webm")
	fmt.Println("nombre node ", src.GetNbrNode(node))

	// teste sur le temps de recherche
	stack := []*utils.Node{node}
	log.Println("**********************Node1*********************")
	for len(stack) > 0 {
		curr := stack[0]
		stack = stack[1:]

		stack = append(stack, curr.Childrens...)

		start := time.Now()
		rs := src.SearchHash(utils.GetHashOfNode(*curr))

		end := time.Now()
		fmt.Println(rs == nil)

		log.Println(end.Sub(start).Seconds())
	}

	stack = []*utils.Node{node2}

	log.Println("**********************Node2*********************")
	for len(stack) > 0 {
		curr := stack[0]
		stack = stack[1:]

		for _, item := range curr.Childrens {
			stack = append(stack, item)
		}
		start := time.Now()
		rs := src.SearchHash(utils.GetHashOfNode(*curr))

		end := time.Now()
		fmt.Println(rs == nil)

		log.Println(end.Sub(start).Seconds())
	}

	utils.Root = src.CreateTreeFromDir()

}
