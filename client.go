package main

import (
	"bufio"
	"fmt"
	"log"
	"os"
	"protocoles-internet/gui"
	"protocoles-internet/src"
	"protocoles-internet/utils"
	"strings"
	"sync"
	"time"
)

func main() {
	fmt.Println("enter (T) for terminal else is graphic")
	scan := bufio.NewScanner(os.Stdin)
	scan.Scan()
	rp := scan.Text()
	rp = strings.ToLower(rp)
	if strings.Compare(rp, "t") == 0 {
		utils.InteractionTerminal = true
	} else {
		utils.InteractionTerminal = false

	}

	if !utils.InteractionTerminal {
		gui.GuiGraphic()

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
		node := src.SearchHash([]byte{76, 152,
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
