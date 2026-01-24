package main

import (
	"flag"
	"fmt"
	"protocoles-internet/gui"
	"protocoles-internet/src"
	"protocoles-internet/utils"
)

func main() {
	terminal := flag.Bool("terminal", false, "Launch terminal mode!!")
	graphic := flag.Bool("graphic", false, "Launch graphic mode!!")

	flag.Parse()

	fmt.Print("\033[2J\033[H")
	if *terminal {
		utils.Root = src.CreateTreeFromDir(false, "")
		src.InitArbreMap(false, "")
		gui.GuiTerminal()

	} else if *graphic {
		gui.GuiGraphic()

	} else {
		fmt.Println("Didn't make a choice ? Never mind, go for the terminal mode...")
		utils.Root = src.CreateTreeFromDir(false, "")
		src.InitArbreMap(false, "")
		gui.GuiTerminal()
	}
}
