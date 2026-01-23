package test

import (
	"fmt"
	"log"
	"protocoles-internet/src"
	"protocoles-internet/utils"
	"sync"
	"time"
)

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
