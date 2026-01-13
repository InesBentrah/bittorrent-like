package main

import (
	"protocoles-internet/gui"
	"protocoles-internet/src"
	"protocoles-internet/utils"
)

func main() {
	if !utils.InteractionTerminal {
		gui.GuiGraphic()

	} else {
		utils.Root = src.CreateTreeFromDir()
		src.PrintArbre(utils.Root)
		src.SearchFromHash(utils.Root, utils.GetHashOfNode(*utils.Root), utils.Server)
		gui.GuiTerminal()

	}
}
