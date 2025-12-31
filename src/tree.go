package src

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"protocoles-internet/utils"
)

func GetHashOfNode(node utils.Node) [32]byte {
	data := append([]byte{byte(node.Type)}, node.Content...)
	return sha256.Sum256(data)
}

func GetContentFile(file *os.File, index int64) []byte {
	data := make([]byte, 1024)

	size, err := file.ReadAt(data, index)
	if err != nil && err != io.EOF {
		fmt.Println("Error while reading the file %s : ", file.Name(), err)
		return nil
	}

	if utils.TestTree {
		fmt.Println("Size of chunk : ", size)
	}

	return data[:size]
}

func CreateChunk(file *os.File, index int64) utils.Node {
	return utils.Node{
		Type:    utils.CHUNK,
		Content: GetContentFile(file, index),
	}
}

func CreateBig(file *os.File, size int64) utils.Node {
	var hash []byte

	for treated := int64(0); treated < size; treated += 1024 {
		chunkHash := GetHashOfNode(CreateChunk(file, treated))
		hash = append(hash, chunkHash[:]...)
	}

	return utils.Node{
		Type:    utils.BIG,
		Content: hash,
	}
}

func CreateDirectory(filesnames []string) utils.Node {
	var sum []byte

	for _, filename := range filesnames {
		tmp := make([]byte, 64)
		// Nom du fichier sur 32 bits
		nameFormatted := make([]byte, 32)
		copy(nameFormatted, filename)

		// Hache du noeud des fichiers
		nodeHash := GetHashOfNode(CreateNode(filename))

		// Création de la suite de 64 bytes (32 bytes filename + 32 bytes hash)
		tmp = append(nameFormatted, nodeHash[:]...)
		sum = append(sum, tmp[:]...)
	}

	return utils.Node{
		Type:    utils.DIRECTORY,
		Content: sum,
	}
}

func CreateBigDirectory(filesnames []string) utils.Node {
	var hash []byte
	count := 0

	for count < len(filesnames) {
		x := 16
		if count+x > len(filesnames) {
			x = len(filesnames) - count
		}

		tmp := GetHashOfNode(CreateDirectory(filesnames[count : count+x]))
		count += x
		hash = append(hash, tmp[:]...)
	}

	return utils.Node{
		Type:    utils.BIGDIRECTORY,
		Content: hash,
	}
}

func CreateNode(filename string) utils.Node {
	file, err := os.Open(filename)

	if err == os.ErrNotExist {
		fmt.Println("Error while opening the non existing file %s", filename)
		return utils.Node{}
	}

	if err != nil {
		fmt.Println("Error while opening the file %s : ", filename, err)
		return utils.Node{}
	}
	defer file.Close()

	info, _ := file.Stat()
	if info.Size() <= 1024 {
		return CreateChunk(file, 0)
	} else {
		var root utils.Node
		var fistChunk bool = true
		for treated := int64(0); treated < info.Size(); treated += 1024 {
			chunk := CreateChunk(file, treated)
			if fistChunk {
				root = chunk
				fistChunk = false
			} else {
				root = insererChunk(root, chunk)
			}

		}
		return root

	}
}

func CreateTree(filesnames []string) utils.Node {
	if len(filesnames) <= 16 {
		return CreateDirectory(filesnames)

	} else if len(filesnames) > 16 && len(filesnames) <= (32*16) {
		return CreateBigDirectory(filesnames)

	} else {

		fmt.Println("Error : ", filesnames, " -> too many files !!!")
		return utils.Node{}
	}

}

func FindFic(node utils.Node, hash []byte) []string {
	var files []string = nil
	filesData := 64

	if node.Type == utils.DIRECTORY {
		for i := 0; i < len(node.Content); i += filesData {
			hashFile := node.Content[i+32 : i+64]
			nameFileBrut := node.Content[i : i+32]
			nameFile := string(bytes.Trim(nameFileBrut, "\x00"))

			if bytes.Equal(hash, hashFile) {
				files = append(files, string(nameFile))
			}
		}

	} else if node.Type == utils.BIGDIRECTORY {
		// *** TODO ***
	} else {
		fmt.Println("Euhhhh... Error while searching for this specific hash...")
	}
	return files
}

func ChooseRoot() utils.Node {
	scanner := bufio.NewScanner(os.Stdin)
	var files []string
	var file string
	var reponse string

	for {
		fmt.Print("Enter the path of the file to add it to your root : ")
		scanner.Scan()
		file = scanner.Text()

		if file != "" {
			files = append(files, file)
		}

		fmt.Println()

		for {
			fmt.Print("Do you want to add more files ? (y/n)")
			scanner.Scan()
			reponse = scanner.Text()

			if reponse == "y" || reponse == "n" {
				break
			}
		}

		if reponse == "n" {
			break
		}
	}

	return CreateTree(files)
}

func ContentFile(name string) []byte {
	file, err := os.ReadFile(name)
	if err == os.ErrNotExist {
		fmt.Println("Error while opening the non existing file %s", name)
		return nil
	}
	if err != nil {
		fmt.Println("Error while opening the file %s : ", name, err)
		return nil
	}

	return file
}

func insererChunkAux(root utils.Node, newnode utils.Node) (utils.Node, bool) {
	h2 := GetHashOfNode(newnode)

	if root.Type == utils.CHUNK {
		h1 := GetHashOfNode(root)
		return utils.Node{
			Type:      utils.BIG,
			Content:   append(h1[:], h2[:]...),
			Childrens: []utils.Node{root, newnode},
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

func insererChunk(root utils.Node, newnode utils.Node) utils.Node {
	if root.Type == utils.CHUNK {
		newRoot, _ := insererChunkAux(root, newnode)
		return newRoot
		//Type Big
	} else {

		// si c'est root
		newRoot, ok := insererChunkAux(root, newnode)
		if ok {
			return newRoot
		} else {
			stack := []utils.Node{root}
			var parent utils.Node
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

func PrintNode(deepth int, node utils.Node) {
	fmt.Println("deepth : ", deepth, ",", "type", node.Type)

}

func PrintArbre(root utils.Node) {
	stack := []utils.NodeWithDepth{utils.NodeWithDepth{
		Value: root,
		Depth: 0,
		Index: 0,
	},
	}

	for {
		if len(stack) <= 0 {
			break
		}
		curr := stack[0]
		stack = stack[1:]
		for i, children := range curr.Value.Childrens {
			fmt.Print("pere ", curr.Index, ": ")
			PrintNode(curr.Depth, children)
			stack = append(stack, utils.NodeWithDepth{Value: children, Depth: curr.Depth + 1, Index: i})
		}

	}

}
