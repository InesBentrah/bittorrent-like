package main

import (
	"log"
	"net/http"
	"protocoles-internet/gui"
	"protocoles-internet/src"
	"protocoles-internet/utils"
)

var fistAdd = true

var CurrPeerConnected *utils.Peer = nil
var CurrList map[string][]byte = nil

func main() {
	if !utils.InteractionTerminal {
		// les handlefunc

		err := http.ListenAndServe(":8080", nil)
		log.Fatal("ListenAndServe: ", err)
	} else {
		utils.Root = src.CreateTreeFromDir()
		src.PrintArbre(utils.Root)
		src.SearchFromHash(utils.Root, utils.GetHashOfNode(*utils.Root), utils.Server)
		gui.GuiTerminal()

		// addr, _ := net.ResolveUDPAddr("udp", peer.Adresse)
		// if src.SendSecretRequest(conn, addr, privateKey) == -1 {
		// 	fmt.Println("Grosse erreur....")
		// 	return
		// }
		// src.SendChatMsg(conn, peer.Adresse, "youhouuuu", privateKey)
	}

}
