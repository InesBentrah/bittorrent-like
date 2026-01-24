package src

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"protocoles-internet/utils"
	"strings"
	"sync"
)

var tabhash map[[32]byte][]byte = make(map[[32]byte][]byte)
var tabhashChannel map[string]map[[32]byte][]byte = make(map[string]map[[32]byte][]byte)

func GetContentFile(file *os.File, index int64) []byte {
	data := make([]byte, 1024)

	size, err := file.ReadAt(data, index)
	if err != nil && err != io.EOF {
		fmt.Printf("Error while reading the file %s : %s", file.Name(), err)
		return nil
	}

	if utils.DebugTree || utils.DebugAll {
		fmt.Println("Size of chunk : ", size)
	}

	return data[:size]
}

func CreateChunk(file *os.File, index int64) *utils.Node {
	if utils.DebugTree || utils.DebugAll {
		fmt.Println("create chunk")
	}
	return &utils.Node{
		Type:      utils.CHUNK,
		Content:   GetContentFile(file, index),
		Childrens: make([]*utils.Node, 0),
	}
}

func CreateBig(file *os.File, size int64, startindex int64) *utils.Node {
	var hash []byte

	childrens := make([]*utils.Node, 0, size/1024)
	for treated := startindex; treated < startindex+size; treated += 1024 {
		chunk := CreateChunk(file, treated)

		chunkHash := utils.GetHashOfNode(*chunk)
		childrens = append(childrens, chunk)
		hash = append(hash, chunkHash[:]...)
	}

	if utils.DebugTree || utils.DebugAll {
		fmt.Println("CreateBig :", len(childrens))
	}

	return &utils.Node{
		Type:      utils.BIG,
		Content:   hash,
		Childrens: append([]*utils.Node{}, childrens...),
	}
}

func CreateDirectory(filesnames []string) *utils.Node {
	var sum []byte
	children := make([]*utils.Node, 0, len(filesnames))
	for i, filename := range filesnames {
		tmp := make([]byte, 64)
		// Nom du fichier sur 32 bits
		nameFormatted := make([]byte, 32)
		correctFilename := filepath.Base(filename)
		copy(nameFormatted, correctFilename)

		// Hache du noeud des fichiers
		node := CreateNode(filename)
		if node != nil {
			nodeHash := utils.GetHashOfNode(*node)

			children = append(children, node)

			if utils.DebugTree || utils.DebugAll {
				fmt.Println("Child n°", i, " : ", (children[i].Childrens[0]))
				fmt.Println("Nombre of childrens", i, " : ", len(children))
				fmt.Println("children n°", i, " : ", children[i])
				fmt.Println("Ajout de ", i, " noeuds au directory")
			}

			// Création de la suite de 64 bytes (32 bytes filename + 32 bytes hash)
			tmp = append(nameFormatted, nodeHash[:]...)
			sum = append(sum, tmp[:]...)
		}
	}

	if utils.DebugTree || utils.DebugAll {
		fmt.Println("Directory size : ", len(children))

	}
	for i, child := range children {
		if utils.DebugTree || utils.DebugAll || child == &(utils.Node{}) {
			fmt.Println("c'est la merde....")
			fmt.Println("Type of child : ", child.Type)
			fmt.Println("Child n°", i, " : ", child)
			fmt.Println("Number of childs : ", len(child.Childrens))
		}

	}

	return &utils.Node{
		Type:      utils.DIRECTORY,
		Content:   sum,
		Childrens: children,
	}
}

func CreateBigDirectory(filesnames []string) *utils.Node {
	var hash []byte
	count := 0

	childrens := []*utils.Node{}
	for count < len(filesnames) {
		x := 16
		if count+x > len(filesnames) {
			x = len(filesnames) - count
		}

		dir := CreateDirectory(filesnames[count : count+x])
		childrens = append(childrens, dir)
		tmp := utils.GetHashOfNode(*dir)
		count += x
		hash = append(hash, tmp[:]...)

	}

	return &utils.Node{
		Type:      utils.BIGDIRECTORY,
		Content:   hash,
		Childrens: append([]*utils.Node{}, childrens...),
	}
}

func CreateNodeAux(file *os.File, size int64, startindex int64) *utils.Node {
	if size <= 1024 {
		return CreateChunk(file, startindex)
	} else if size <= (1024 * 32) {
		return CreateBig(file, size, startindex)
	}
	return &utils.Node{}
}

func CreateNode(filename string) *utils.Node {
	file, err := os.Open(filename)

	if err == os.ErrNotExist {
		if utils.DebugTree || utils.DebugAll {
			fmt.Printf("Error while opening the non existing file %s", filename)
		}
		return nil
	}
	if err != nil {
		if utils.DebugTree || utils.DebugAll {

			fmt.Printf("Error while opening the file %s : %s", filename, err)
		}
		return nil
	}
	defer file.Close()

	info, _ := file.Stat()
	if info.Size() <= 1024 {
		if utils.DebugTree || utils.DebugAll {
			fmt.Println("Vamos a creer un chunk !!!")
		}
		return CreateChunk(file, 0)
	} else if info.Size() <= (1024 * 32) {
		if utils.DebugTree {

			fmt.Println("Vamos a creer un big !!!")
		}
		return CreateBig(file, info.Size(), 0)
		// >= 1 Big
	} else {

		var wg sync.WaitGroup
		var startindex int64 = 0
		chunkBig := int64(1024 * 32)
		size := int64(info.Size())
		totalBig := (size + chunkBig - 1) / chunkBig
		tabNode := make([]*utils.Node, totalBig)
		if utils.DebugTree || utils.DebugAll {
			fmt.Println("Totalbig ", totalBig)
		}

		sizenode := chunkBig

		for i := int64(0); i < totalBig; i++ {
			wg.Add(1)

			go func(z int64, index int64, sizeNode int64) {
				defer wg.Done()
				node := CreateNodeAux(file, sizeNode, index)
				tabNode[z] = node
				if utils.DebugTree || utils.DebugAll {
					fmt.Println("thread ", z, "startindex", index, "size ", sizeNode)

				}
			}(i, startindex, sizenode)
			startindex += chunkBig
			if startindex+chunkBig <= size {
				sizenode = chunkBig
			} else {
				sizenode = size - startindex
			}
		}
		wg.Wait()

		tabNode = TabToNode(tabNode)
		if len(tabNode) == 1 {
			return tabNode[0]
		}

		root := utils.Node{
			Type: utils.BIG,
		}

		for _, children := range tabNode {
			root.Childrens = append(root.Childrens, children)
			h := utils.GetHashOfNode(*children)
			root.Content = append(root.Content, h[:]...)
		}
		return &root
	}
}

func TabToNode(tabNode []*utils.Node) []*utils.Node {
	var wg sync.WaitGroup

	for len(tabNode) > 32 {
		size := (len(tabNode) + 32 - 1) / 32
		temp := make([]*utils.Node, size)
		for i := 0; i < size; i++ {
			n := (i + 1) * 32
			if n > len(tabNode) {
				n = len(tabNode)
			}
			tab := append([]*utils.Node{}, tabNode[i*32:n]...)

			wg.Add(1)
			go func(tabt []*utils.Node, index int) {
				defer wg.Done()
				if len(tabt) >= 2 {
					temp[index] = &utils.Node{
						Type: utils.BIG,
					}

					for _, children := range tabt {
						temp[index].Childrens = append(temp[index].Childrens, children)
						h := utils.GetHashOfNode(*children)
						temp[index].Content = append(temp[index].Content, h[:]...)

					}

				} else {
					temp[index] = tabt[0]
				}

			}(tab, i)
		}
		wg.Wait()

		tabNode = temp

	}
	return tabNode
}

func NodeToFic(nameComm string, root *utils.Node, filename string, single bool) {
	// test de creation du file downloads
	var file *os.File
	var err error
	if nameComm == "" {
		file, err = os.OpenFile("./"+filename, os.O_APPEND|os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0644)
		if err != nil {
			log.Fatal(err)
		}

	} else {
		if single {
			if _, err := os.Stat("Downloads/" + nameComm); os.IsNotExist(err) {
				os.Mkdir("Downloads/"+nameComm, 0755)
			}

			file, err = os.OpenFile("Downloads/"+nameComm+"/"+filename, os.O_APPEND|os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0644)
			if err != nil {
				log.Fatal(err)
			}
		} else {
			if _, err = os.Stat(filename); os.IsNotExist(err) {
				os.MkdirAll(filepath.Dir(filename), 0755)
			}
			file, err = os.OpenFile(filename, os.O_APPEND|os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0644)
		}
	}

	stack := []*utils.Node{root}
	var curr *utils.Node
	if root.Type == utils.CHUNK {
		file.Write(root.Content)
		return
	}
	for {
		if len(stack) <= 0 {
			break
		} else {
			curr = stack[0]
			stack = stack[1:]
		}
		for _, children := range curr.Childrens {
			if children != nil {
				if children.Type == utils.CHUNK {
					file.Write(children.Content)
				}
				stack = append(stack, children)
			}

		}
	}
}

func ChooseRoot(scanner *bufio.Scanner) *utils.Node {
	var files []string
	var file string
	var nbrFic int

	for {
		fmt.Print("Enter the path of the file to add it to your root : ")
		scanner.Scan()
		file = scanner.Text()

		if file != "" {
			files = append(files, file)
			nbrFic++
		}

		fmt.Println()

		if !utils.AskConfirmation("Do you want to add more files ?", scanner) {
			break
		}
	}

	fmt.Println("Vous avez la possibilité de retrouver vos fichiers plus facilement ^v^ !")

	if utils.AskConfirmation("En les copiant dans le dossier \"out\", est ce que cela vous convient o_o ?", scanner) {
		files = copieToOut(files)
	}
	fmt.Println("noms de tab : ", files)
	return CreateTree(files)
}

func copieToOut(files []string) []string {
	newFiles := make([]string, len(files))
	for _, file := range files {
		name := strings.Split(file, "/")

		s := "out/" + name[len(name)-1]
		newFiles = append(newFiles, s)
		utils.CopyFile(file, s)
	}

	return newFiles
}

func CreateTree(files []string) *utils.Node {
	if utils.DebugTree || utils.DebugAll {
		fmt.Println("*** CreateTree ***")
	}
	if len(files) <= 16 {
		if utils.DebugTree || utils.DebugAll {
			fmt.Println("*** entree dans createdirectory ***")
		}
		node := CreateDirectory(files)
		return node
	} else if len(files) <= (16 * 32) {
		node := CreateBigDirectory(files)
		return node
		//"Plus 1 bigD>1"
	} else {
		var wg sync.WaitGroup
		var startindex int64 = 0
		chunkBigDir := int64(16 * 32)
		size := int64(len(files))
		totalBigDir := (size + chunkBigDir - 1) / chunkBigDir
		tabDir := make([]*utils.Node, totalBigDir)
		if utils.DebugTree || utils.DebugAll {
			fmt.Println("Totalbig ", totalBigDir)
		}

		sizenode := chunkBigDir
		for i := int64(0); i < totalBigDir; i++ {
			wg.Add(1)
			go func(files []string) {
				defer wg.Done()
				tabDir[i] = CreateTree(files)
			}(files[startindex : startindex+sizenode])
			startindex += chunkBigDir
			if startindex+chunkBigDir <= size {
				sizenode = chunkBigDir
			} else {
				sizenode = size - startindex
			}
		}
		wg.Wait()

		tabDir = TabToDir(tabDir)
		if len(tabDir) == 1 {
			return tabDir[0]
		}

		root := &utils.Node{
			Type: utils.BIGDIRECTORY,
		}

		for _, children := range tabDir {
			root.Childrens = append(root.Childrens, children)
			h := utils.GetHashOfNode(*children)
			root.Content = append(root.Content, h[:]...)
		}
		return root

	}
}

func TabToDir(tabDir []*utils.Node) []*utils.Node {
	var wg sync.WaitGroup

	for len(tabDir) > 32 {
		size := (len(tabDir) + 32 - 1) / 32
		temp := make([]*utils.Node, size)
		for i := 0; i < size; i++ {
			n := (i + 1) * 32
			if n > len(tabDir) {
				n = len(tabDir)
			}
			tab := append([]*utils.Node{}, tabDir[i*32:n]...)
			wg.Add(1)
			go func(tabt []*utils.Node, i int) {
				defer wg.Done()
				if len(tabt) >= 2 {
					temp[i] = &utils.Node{
						Type: utils.BIGDIRECTORY,
					}

					for _, children := range tabt {
						temp[i].Childrens = append(temp[i].Childrens, children)
						h := utils.GetHashOfNode(*children)
						temp[i].Content = append(temp[i].Content, h[:]...)

					}

				} else {
					temp[i] = tabt[0]
				}

			}(tab, i)
		}
		wg.Wait()

		tabDir = temp

	}
	return tabDir
}

func CreateFileFromData(namePeer string, datagramReceived []byte, nameFile string) {
	if utils.DebugExecution || utils.DebugAll {
		fmt.Println("*** CreateFileFromData ***")
	}

	// infos de la data
	lenHashReceived := binary.BigEndian.Uint16(datagramReceived[5:7])
	valueReceived := datagramReceived[7+32+1 : 7+lenHashReceived] // contient la value
	if utils.DebugTree || utils.DebugAll {
		fmt.Println("FileName asked : ", nameFile)
	}
	utils.CreateFileFromContent(namePeer, nameFile, valueReceived)
}

func insererChunkAux(root *utils.Node, newnode *utils.Node) (*utils.Node, bool) {
	h2 := utils.GetHashOfNode(*newnode)

	if root.Type == utils.CHUNK {
		h1 := utils.GetHashOfNode(*root)
		return &utils.Node{
			Type:      utils.BIG,
			Content:   append(h1[:], h2[:]...),
			Childrens: []*utils.Node{root, newnode},
		}, true
	} else if root.Type == utils.BIG {
		if len(root.Childrens) >= 32 {
			return root, false
		} else {

			root.Content = append(root.Content, h2[:]...)
			root.Childrens = append(root.Childrens, newnode)
			return root, true
		}

	}
	return root, false
}

func AddChunkIntoBig(root *utils.Node, newnode *utils.Node) *utils.Node {
	if root.Type == utils.CHUNK {
		newRoot, _ := insererChunkAux(root, newnode)
		return newRoot
	} else {
		newRoot, ok := insererChunkAux(root, newnode)
		if ok {
			return newRoot
		} else {
			stack := []*utils.Node{root}
			var parent *utils.Node
			for {

				if len(stack) <= 0 {
					break
				} else {
					parent = stack[0]
					stack = stack[1:]
				}
				for i, children := range parent.Childrens {
					newChildren, ok := insererChunkAux(children, newnode)
					if ok {
						parent.Childrens[i] = newChildren
						return root
					}
					stack = append(stack, children)
				}
			}
			return root

		}

	}
}

func insererNodeToDir(root *utils.Node, newnode *utils.Node) (*utils.Node, bool) {
	h2 := utils.GetHashOfNode(*newnode)

	if root.Type == utils.CHUNK {
		h1 := utils.GetHashOfNode(*root)
		return &utils.Node{
			Type:      utils.BIG,
			Content:   append(h1[:], h2[:]...),
			Childrens: []*utils.Node{root, newnode},
		}, true
	} else if root.Type == utils.BIG {
		if len(root.Childrens) >= 32 {
			return root, false
		} else {

			root.Content = append(root.Content, h2[:]...)
			root.Childrens = append(root.Childrens, newnode)
			return root, true
		}

	}
	return root, false
}

func PrintArbre(root *utils.Node) {
	stack := []*utils.Node{root}
	stackS := []string{"."}

	for {
		if len(stack) <= 0 {
			break
		}
		curr := stack[0]
		stack = stack[1:]

		currp := stackS[0]
		stackS = stackS[1:]

		fmt.Println("dic ", currp, "typenode", curr.Type)
		if curr.Type == utils.DIRECTORY {
			entries := make(map[string][]byte)
			GetNameEntry(curr.Content, entries)
			for entry, _ := range entries {
				fmt.Print(entry, " ")
			}

			for i, node := range curr.Childrens {
				if node.Type == utils.DIRECTORY {
					stack = append(stack, node)
					name := string(curr.Content[i*64 : i*64+32])
					stackS = append(stackS, currp+"/"+name)
				} else if node.Type == utils.BIGDIRECTORY {
					stack = append(stack, node)
					name := string(curr.Content[i*64 : i*64+32])
					stackS = append(stackS, currp+"/"+name+"(big-dir)")
				}

				fmt.Println("same hash[i*64:] == gethashnode(node)?", bytes.Equal(curr.Content[i*64+32:(i+1)*64], utils.GetHashOfNode(*node)))

			}
		} else if curr.Type == utils.BIGDIRECTORY {
			for i, node := range curr.Childrens {
				stack = append(stack, node)
				stackS = append(stackS, currp)
				fmt.Println("same hash[i*32:] == gethashnode(node)?", bytes.Equal(curr.Content[i*32:(i+1)*32], utils.GetHashOfNode(*node)))

			}

		}
		fmt.Println()
	}
}

func SearchFromHash(root *utils.Node, hash []byte, peer *utils.Peer) (*utils.Node, int) {
	if root == nil {
		return &utils.Node{
			Type:    1,
			Content: []byte{},
		}, -1
	}

	if utils.DebugTree {
		fmt.Println("*** SearchFromHash ***")
		log.Println("Hash du node :", utils.GetHashOfNode(*root))
		log.Println("Hash rechercher :", hash)
		log.Println("Type du node :", root.Type)
		log.Println("Nombre d'enfants du node :", len(root.Childrens))
	}

	if bytes.Equal(utils.GetHashOfNode(*root), hash) {
		return root, int(root.Type)
	}

	for _, node := range root.Childrens {
		tmp, ty := SearchFromHash(node, hash, peer)
		if ty != -1 {
			return tmp, ty
		}
	}
	return &utils.Node{}, -1
}

func CreateTreeFromDir(channel bool, name string) *utils.Node {
	path := "ressources/uploads"
	os.MkdirAll(path, 0755)

	node := parcourirArborescence(path)
	data := append([]byte{byte(node.Type)}, node.Content...)
	if channel {
		if tabhashChannel[name] == nil {
			tabhashChannel[name] = make(map[[32]byte][]byte)
		}
		tabhashChannel[name][sha256.Sum256(data)] = data
	} else {
		tabhash[sha256.Sum256(data)] = data
	}
	return node

}

func parcourirArborescence(path string) *utils.Node {

	entries, err := os.ReadDir(path)
	if err != nil {
		log.Println(err)
		return nil
	}

	if len(entries) <= 16 {
		children := []*utils.Node{}
		hashTab := []byte{}

		for _, entry := range entries {
			var node *utils.Node
			if entry.IsDir() {
				node = parcourirArborescence(path + "/" + entry.Name())
			} else {
				node = CreateNode(path + "/" + entry.Name())
			}
			children = append(children, node)

			nameFormatted := make([]byte, 32)
			copy(nameFormatted, []byte(entry.Name()))
			hash := utils.GetHashOfNode(*node)
			entry := append(nameFormatted, hash...)
			hashTab = append(hashTab, entry...)

		}

		root := &utils.Node{
			Type:      utils.DIRECTORY,
			Content:   hashTab,
			Childrens: children,
		}

		return root

	} else {

		var wg sync.WaitGroup
		chunkDir := 16
		size := len(entries)
		totalDir := (size + chunkDir - 1) / chunkDir
		tabDir := make([]*utils.Node, totalDir)
		if utils.DebugTree {
			fmt.Println("Totalbig ", totalDir)
		}

		for i := 0; i < totalDir; i++ {
			wg.Add(1)
			n := (i + 1) * 16
			if n > len(entries) {
				n = len(entries)
			}
			go func(partEntries []os.DirEntry, j int) {
				defer wg.Done()

				childrent := []*utils.Node{}
				hashTabt := []byte{}
				for _, entry := range partEntries {
					var node *utils.Node
					if entry.IsDir() {
						node = parcourirArborescence(path + "/" + entry.Name())
					} else {
						node = CreateNode(path + "/" + entry.Name())
					}
					childrent = append(childrent, node)

					nameFormatted := make([]byte, 32)
					copy(nameFormatted, []byte(entry.Name()))
					hash := utils.GetHashOfNode(*node)
					entry := append(nameFormatted, hash...)
					hashTabt = append(hashTabt, entry...)

				}

				root := &utils.Node{
					Type:      utils.DIRECTORY,
					Content:   hashTabt,
					Childrens: childrent,
				}
				tabDir[j] = root

			}(entries[i*16:n], i)

		}
		wg.Wait()

		tabDir = TabToDir(tabDir)

		root := &utils.Node{
			Type: utils.BIGDIRECTORY,
		}
		for _, children := range tabDir {
			root.Childrens = append(root.Childrens, children)
			h := utils.GetHashOfNode(*children)
			root.Content = append(root.Content, h[:]...)
		}
		return root

	}

}

func GetNameEntry(value []byte, entries map[string]([]byte)) {
	for i := 0; i < len(value); i += 64 {
		entryname := string(value[i : i+32])
		entryname = strings.TrimRight(string(entryname), "\x00 ")
		hash := value[i+32 : i+64]
		entries[entryname] = hash
	}
}

func GetNbrNode(node *utils.Node) int {
	count := 0

	stack := []*utils.Node{node}

	for len(stack) > 0 {
		curr := stack[0]
		stack = stack[1:]
		stack = append(stack, curr.Childrens...)
		count += len(curr.Childrens)
	}
	return count

}

// comme si pwd ,il y a une forte de chances que
// les futures requetes demandent le meme node ou les enfants de ce node
var currNode *utils.Node

func SearchHashAux(hash []byte, root *utils.Node) *utils.Node {
	if root.Type == utils.BIG || root.Type == utils.BIGDIRECTORY {
		for i, node := range root.Childrens {
			if bytes.Equal(hash, root.Content[i*32:(i+1)*32]) {
				currNode = root
				if utils.DebugTree {
					log.Println("dans Big our bigDir")
					log.Println("found")
					log.Println("node est hash == same ? ", bytes.Equal(root.Content[i*32:(i+1)*32], utils.GetHashOfNode(*node)))
				}
				return node
			}
		}
	} else if root.Type == utils.DIRECTORY {
		for i, node := range root.Childrens {
			if bytes.Equal(hash, root.Content[i*64+32:(i+1)*64]) {
				currNode = root
				//log.Println("found")
				//log.Println("node est hash == same ? ", bytes.Equal(root.Content[i*64+32:(i+1)*64], utils.GetHashOfNode(*node)))
				return node
			}
		}
	} else {
		return nil
	}

	//fmt.Println(root)
	//fmt.Println(root.Content)

	var wg sync.WaitGroup
	rs := make([]*utils.Node, len(root.Childrens))
	for i := 0; i < len(root.Childrens); i++ {
		if root.Childrens[i].Type == utils.BIG || root.Childrens[i].Type == utils.BIGDIRECTORY ||
			root.Childrens[i].Type == utils.DIRECTORY {
			wg.Add(1)
			go func(j int, n *utils.Node) {
				defer wg.Done()
				rs[j] = SearchHashAux(hash, n)
			}(i, root.Childrens[i])
		}
	}
	wg.Wait()
	for _, r := range rs {
		if r != nil {
			return r
		}
	}
	return nil

}

func SearchHash(hash []byte) *utils.Node {
	if currNode == nil {
		currNode = utils.Root
	}

	hashroot := utils.GetHashOfNode(*utils.Root)

	if bytes.Equal(hashroot, hash) {
		return utils.Root
	}
	hashcurr := utils.GetHashOfNode(*currNode)
	if bytes.Equal(hash, hashcurr) {
		return currNode
	}

	r1 := SearchHashAux(hash, currNode)
	if r1 == nil {
		r2 := SearchHashAux(hash, utils.Root)
		return r2
	}
	return r1

}

func InitArbreMap(channel bool, name string) {

	stack := []*utils.Node{utils.Root}

	for len(stack) > 0 {
		curr := stack[0]
		stack = stack[1:]
		stack = append(stack, curr.Childrens...)
		data := append([]byte{byte(curr.Type)}, curr.Content...)
		if channel {
			if tabhashChannel[name] == nil {
				tabhashChannel[name] = make(map[[32]byte][]byte)
			}
			tabhashChannel[name][sha256.Sum256(data)] = data
		} else {
			tabhash[sha256.Sum256(data)] = data
		}
	}

}

func SearchHashFromMap(channel bool, name string, hash []byte) []byte {
	if channel {
		return tabhashChannel[name][[32]byte(hash)]
	} else {
		return tabhash[[32]byte(hash)]
	}
}
