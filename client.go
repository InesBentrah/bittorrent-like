package main

import (
	"flag"
	"fmt"
	"protocoles-internet/gui"
	"protocoles-internet/src"
	"protocoles-internet/utils"
)

func main() {
	terminal := flag.Bool("terminal", false, "Lancer en mode terminal !!")
	graphique := flag.Bool("graphique", false, "Lancer en mode graphique !!")

	flag.Parse()

	if *terminal {
		utils.Root = src.CreateTreeFromDir()
		src.InitArbreMap()
		gui.GuiTerminal()

	} else if *graphique {
		gui.GuiGraphic()

	} else {
		fmt.Println("Pas de choix = terminal...")
		utils.Root = src.CreateTreeFromDir()
		src.InitArbreMap()
		gui.GuiTerminal()
	}
}
