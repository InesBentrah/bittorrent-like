package gui

import (
	"fmt"
	"html"
	"log"
	"net/http"
	"protocoles-internet/src"
	"protocoles-internet/utils"
	"strings"
)

// *** On ne peut inviter que les gens avec qui ont a déjà fait un handshake ***
// *** Est ce que l'on force les gens d'un même channel à fair eun handshake avec les autres membres du channel ? ***

func NameGet(w http.ResponseWriter, r *http.Request) {
	msg := ""
	if NameUsed {
		msg = "Already used"
	}

	data := `<!DOCTYPE html>
		<html>
		<head>
		<meta charset="UTF-8">
		<title> Subscribe </title>
		<link rel="stylesheet" type="text/css" href="/css/formName.css">
		</head>
		<body>
		<div class="form-container">
			<h3>Enter a username </h3>
			<form action="/subcribe-name" method="post">
			<input type="text" name="name" color="red" placeholder="` + msg + `" required />
			<input type="submit" value="Registration"/>
			<br><br>
			<input type="checkbox" name="ask-intermediary" id="ask-intermediary"><label for="ask-intermediary"> I'm an intermediary</label><br>
			<input type="checkbox" name="ask-crypto" id="ask-crypto"><label for="ask-crypto"> I want to encrypt my files (and my messages)</label><br>
			<input type="checkbox" name="ask-messages" id="ask-messages"><label for="ask-messages"> I want to chat with others peers</label><br>
			<input type="checkbox" name="ask-channel" id="ask-channel"><label for="ask-channel"> I want to be invited in channels</label><br>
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

func UploadFiles(w http.ResponseWriter, r *http.Request) {
	if utils.Username == "" {
		http.Redirect(w, r, "/name-get", http.StatusSeeOther)
	}

	if r.Method == http.MethodGet {
		validation := ""
		errors := ""

		if ValidationFile {
			files := []string{}
			filesNotOk := []string{}

			for _, file := range FilesAdded {
				if FilesListState[file] {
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
					<form method="post" action="/check-files" enctype="multipart/form-data">
						<input type="file" id="files" name="files" multiple />
						<br><br>
						<h6>All files ready while be copied into the folder "uploads".</h6>
						<br>
						<input type="submit" value="Verify"/>
					</form>
				</div>
				<br><br>
				<div class="files-state">
					<div class="form-container-ok">
						<h3>Files ready</h3>
						<form action="/chooseCommunication" method="post" enctype="multipart/form-data">` + validation + `<input type="submit" value="Send"/></form>
					</div>
					<br><br>
					<div class="form-container-ko">
						<h3>Files with error encountered</h3>
						<form action="/share-files" method="post" enctype="multipart/form-data">` + errors + `<input type="submit" value="Retry"/></form>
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

	fmt.Println("ON VIENT DE LA FONCTION UPLOAD FILE ET ON REDIRECT")
	http.Redirect(w, r, "/check-files", http.StatusSeeOther)

}

func choosePersonneToExchange(w http.ResponseWriter, r *http.Request) {
	if utils.Root == nil {
		fmt.Println("*** PAS DE ROOT ***")
		http.Redirect(w, r, "/share-files", http.StatusSeeOther)
		return
	}

	// if !ValidationFile {
	// 	fmt.Println("Creation de rooot vide ")
	// 	utils.Root = src.CreateTree([]string{})
	// 	src.InitArbreMap()

	// 	fmt.Println("(choose) passage de validationfile a true")
	// }

	// fmt.Println("PRINT DE CHOOSE")
	// src.PrintArbre(utils.Root)

	ActualPeer = nil
	ActualPeerName = ""

	fmt.Println("*** choosePersonToExchange ***")
	if r.Method != "HEAD" && r.Method != "GET" && r.Method != "POST" {
		http.Error(w, "(choose personne to exchange) not allowed method", http.StatusMethodNotAllowed)
		return
	}

	msgPeer := ""
	if ErrorHandShake {
		msgPeer = fmt.Sprintf(`<div class="err"><p>Error during handshake with %s</p></div><br>`, ActualPeerName)
	}

	peers := src.GetPeersList()

	optionsPeers := ""
	for _, item := range peers {
		if item != "" && item != utils.Username {
			optionsPeers = optionsPeers + "<option value=\"" + item + "\">" + item + "</option>"
		}
	}

	CurrentDirectory = "./"

	channels := ""
	fmt.Println("Est ce que channel ?")

	if utils.OkChannel {
		ErrorChannel = false
		ActualChannel = nil
		ActualChannelName = ""

		fmt.Println("OKKKK, YA DES CHANNELS")
		optionsChannels := ""
		for _, channel := range utils.Channels {
			if channel.Name != "" {
				optionsChannels = optionsChannels + "<option value=\"" + channel.Name + "\">" + channel.Name + "</option>"
			}
		}

		msgChannel := ""
		if ActualChannel != nil {
			tmp := src.PeerIsInChannel(ActualChannel.Name, utils.Username, src.GetPeerAdresses(utils.Username))
			if tmp != -1 {
				msgChannel = fmt.Sprintf(`<div class="err"><p>You are not a member of this channel</p></div><br>`)
			}
		}

		channels =
			`
		<div class="form-container-channel">
			<h2> Choose a channel:</h2>
			<form action="/channel-action" method="post">
				<select name="channel" id="channel-select">
						<option value="">--Please choose an option--</option>
						%s
				</select>
				<br><br>
				<div class="info">
					%s
				</div>
				<input type="submit" name="enter-channel" value="Enter the channel"/>
				<input type="submit" name="create-channel" value="Create a channel"/>
			</form>
		</div>
		`

		channels = fmt.Sprintf(channels, optionsChannels, msgChannel)
	}

	const data = `<!DOCTYPE html>
					<html>
					<head>
						<meta charset="UTF-8">
						<title>Select a peer</title>
						<link rel="stylesheet" type="text/css" href="/css/peerList.css">
					</head>
					<body>
					<div class ="forms">
						<div class="form-container-peers">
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
						%s
					</div>
					</body>
					</html>`

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprintf(w, data, optionsPeers, msgPeer, channels)
}

func communicationPeer(w http.ResponseWriter, r *http.Request) {
	fmt.Println("*** communicationPeer ***")
	if ActualPeerName == "" || CurrentDirectory == "" {
		http.Redirect(w, r, "/chooseCommunication", http.StatusSeeOther)
		return
	}

	fmt.Println("current Hash : ", CurrentHashAsked)

	tree, tmp := communicationSetting()
	chat := ""
	fmt.Println("okmessage moi : ", utils.OkMessage)
	fmt.Println("okmessage peer : ", ActualPeer.OkMessage)

	if utils.OkMessage && ActualPeer.OkMessage {
		chat = `
				<div class="chat">
					<img src="/icons/messages.png" class="icon"><span>Chat with %s</span>
					<br><br><br>
					<div class="messages">
					%s
					</div>
					<form class="chat-form" action="/communication-handler" method="post">
						<input type="text" name="message" placeholder="Enter your message" required>
						<input type="submit" value="Send">
					</form>
				</div>
			`
		chat = fmt.Sprintf(chat, ActualPeer.Name, tmp)
	}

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
						<form action="/chooseCommunication" method="get" class="back-form">
							<input class="back" type="submit" value="Go back"/>
						</form>
						<br>
						<form action="/communication-handler" method="get" class="back-form">
							<input class="all" name="download-all" type="submit" value="Download all"/>
						</form>
					</div>
					<form class="tree" action="/communication-handler">
						<img src="/icons/folder.png" class="icon"><span>%s</span>
						<br><br>
						%s
						<br><br>
						<input type="submit" name="tree-back" value=".."/>
						<input type="submit" name="get" value="Get"/>
					</form>
					<br><br><br>
						%s
					<br><br>
				</div>
				</body>
				</html>`

	fmt.Fprintf(w, data, CurrentDirectory, tree, chat)
}

func communicationChannel(w http.ResponseWriter, r *http.Request) {
	fmt.Println("*** communicationChannel ***")
	if ActualChannel == nil {
		http.Redirect(w, r, "/chooseCommunication", http.StatusSeeOther)
		return
	}

	// revoir pour ces listes qui sont mélangé-mélangé
	isCreator := src.ContainsSlice(ActualChannel.Creator, src.GetPeerAdresses(utils.Username))

	chat := ""
	chat +=
		`
		<img src="/icons/messages.png" class="icon"><span>Chat</span>
			<form action="/channel-handler" method="post" enctype="multipart/form-data">
				<div class ="messages">
		`
	for i := 0; i < len(ActualChannel.Chat); i++ {
		chat += fmt.Sprintf(`<div class="chat">%s</div>`, html.EscapeString(ActualChannel.Chat[i]))
	}

	chat +=
		`
				</div>
				<br>
				<input type="text" name="message" placeholder="Enter your message">
				<br>
				<input type="file" name="file"><meta charset="UTF-8">
				<input type="submit" value="Send">
			</form>
		`

	addPeers := `<ul class="add-peers">`
	peersList := `<ul class="peer-list">`
	var peer *utils.Peer = nil
	ok := false
	for _, addr := range ActualChannel.Creator {
		// ça veut dire que l'on a bien eu un handshake avec ce createur (si pas nous)(sinon, il n'aurait pas pu nous inviter)
		peer, ok = utils.GetPeer(addr)
		if ok != false {
			continue
		}

		if isCreator {
			peersList += fmt.Sprintf(`<label>👑 ME 👑</label>`)
			break
		} else {
			peersList += fmt.Sprintf(`<label><input type="radio" name="peer-rm" value="%s">👑 %s 👑</label>`, html.EscapeString(peer.Name), html.EscapeString(peer.Name))
			break
		}
	}

	for i := 0; i < len(ActualChannel.Peers); i++ {
		peersList += `<li class="peer">`

		if isCreator {
			peersList += fmt.Sprintf(`%s`, html.EscapeString(ActualChannel.Peers[i].Name))
		} else {
			name := html.EscapeString(ActualChannel.Peers[i].Name)
			peersList += fmt.Sprintf(`<label><input type="checkbox" name="peer-rm" value="%s">%s</label>`, name, name)
		}
		peersList += `</li>`
	}

	actionsMembers := ""
	peersList += `</ul>`
	if isCreator {
		peersList +=
			`
			<div class="remove-peers">
				<input type="submit" name="action-rm" value="Exclude">
			</div>
			`

		peers := src.GetPeersList()

		fmt.Println("len de peers (nbr de peers connected) : ", len(peers))
		for i := 0; i < len(peers); i++ {
			fmt.Println("peers[i] : ", peers[i])
			peer := utils.FindPeerByName(peers[i])

			if peer != nil && src.PeerIsInChannel(ActualChannel.Name, peer.Name, []string{peer.Adresse.String()}) == -1 && peer.OkChannel {
				addPeers += fmt.Sprintf(`<label><input type="checkbox" name="peer-add" value="%s">%s</label>`, html.EscapeString(peer.Name), html.EscapeString(peer.Name))
			}
		}

		addPeers +=
			`
			<div class="add-peers">
				<input type="submit" name="action-add" value="Add to the channel">
			</div></ul>
			`

	} else {
		// Un capitaine ne quitte jamais son navire. Il coule avec... (donc seuls les membres pourront quitter le channel 0v0)
		actionsMembers =
			`
			<input class="back" type="submit" name="quit" value="Quit"/>
			`
	}

	data := `<!DOCTYPE html>
		<html>
		<head
		<meta http-equiv="refresh" content="15">
		<title> %s </title>
		<link rel="stylesheet" type="text/css" href="/css/channelPage.css">
		</head>
		<body>
		<div class="forms">
			<div class="buttons">
				<form action="/chooseCommunication" method="get" class="back-form">
					<input class="back" type="submit" value="Go back"/>
				</form>
				<form action="/channel-handler" method="get" class="back-form">
					%s
				</form>
				</div>
			<div class="chat">
				%s
			</div>
			<div class="peers">
				<h3>Peers</h3>
				<form action="/channel-handler">
					<div class="members">
					%s
					</div>
				</form>
				<form action="/channel-handler">
					<div class="register">
					%s
					</div>
				</form>
			</div>
		</div>
		</body>
		</html>`

	fmt.Fprintf(w, data, actionsMembers, ActualChannelName, chat, peersList, addPeers)
}

func createChannel(w http.ResponseWriter, r *http.Request) {
	if utils.Root == nil {
		http.Redirect(w, r, "/share-files", http.StatusSeeOther)
		return
	}
	fmt.Println("*** createChannel ***")

	msg := ""
	if ErrorChannel {
		msg = `Channel already exist`
	}

	data := `<!DOCTYPE html>
		<html>
		<head>
		<meta charset="UTF-8">
		<title> Creation </title>
		<link rel="stylesheet" type="text/css" href="/css/formName.css">
		</head>
		<body>
		<div class="forms">
			<div class="form-container">
				<h3>Create a channel </h3>
				<form action="/channel-action" method="post">
					<input type="text" name="channel-name" color="red" placeholder="` + msg + `" required />
					<br><br>
					<input type="submit" name="create-channel" value="Create">
				</form>
				<br>
				<form action="/chooseCommunication" method="get" class="back-form">
					<input class="back" type="submit" value="Go back"/>
				</form>
			</div>
		</body>
		</html>`

	fmt.Fprintf(w, data)
}

func GuiGraphic() {
	http.HandleFunc("/name-get", NameGet)
	http.HandleFunc("/subcribe-name", SubscribeName)
	http.HandleFunc("/share-files", UploadFiles)
	http.HandleFunc("/check-files", uploadHandler)
	http.HandleFunc("/chooseCommunication", choosePersonneToExchange)
	http.HandleFunc("/Handshake", handshakeHandler)
	http.HandleFunc("/communication", communicationPeer)
	http.HandleFunc("/communication-handler", communicationHandler)
	http.HandleFunc("/channel-action", createOrJoinChannel)
	http.HandleFunc("/channel", communicationChannel)
	http.HandleFunc("/create-channel", createChannel)
	http.HandleFunc("/channel-handler", channelHandler)

	http.Handle("/icons/", http.StripPrefix("/icons/", http.FileServer(http.Dir("gui/icons"))))
	http.Handle("/css/", http.StripPrefix("/css/", http.FileServer(http.Dir("gui/css"))))
	err := http.ListenAndServe(":8080", nil)
	log.Fatal("ListenAndServe: ", err)
}
