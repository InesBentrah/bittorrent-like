package test

import (
	"bytes"
	"fmt"
	"os"
	"protocoles-internet/utils"
	"testing"
)

var files = []string{"res/fic1.bin", "res/fic2.bin", "res/fic3.bin", "res/text1.txt"}

func printNode(node utils.Node) []byte {
	fmt.Println("Type : ", node.Type)
	fmt.Println("Content : ", node.Content)
	fmt.Println("Size of content : ", len(node.Content))

	return node.Content
}

func Test1Chunk(t *testing.T) {
	file1, err := os.Open(files[0])
	if err != nil {
		fmt.Printf("Error while opening the file %s : %v\n", files[0], err)
		return
	}
	defer file1.Close()

	fmt.Println("--- Test 1 (fichier bin de 1024o) --- Chunk ---")
	node := utils.CreateNode(files[0])
	if utils.TestTree {
		printNode(node)
	}
	fmt.Println()

	if len(node.Content) != 1024 {
		t.Errorf("Le contenu obtenu n'est pas de la bonne taille...")
	}
}

func Test2Big(t *testing.T) {
	file2, err := os.Open(files[1])
	if err != nil {
		fmt.Printf("Error while opening the file %s : %v\n", files[1], err)
		return
	}
	defer file2.Close()

	fmt.Println("--- Test 2 (fichier bin de 1028o) --- Big ---")
	node := utils.CreateNode(files[1])
	if utils.TestTree {
		printNode(node)
	}
	fmt.Println()

	// Sachant que la taille est de 1028o et que chaque 1024 devient 32o après hachage...
	if len(node.Content) != 64 {
		t.Errorf("Le contenu obtenu n'est pas de la bonne taille...")
	}
}

func Test3Hash(t *testing.T) {
	tab1 := utils.CreateNode(files[1])
	if utils.TestTree {
		printNode(tab1)
	}
	tab2 := utils.CreateNode(files[1])
	if utils.TestTree {
		printNode(tab2)
	}

	fmt.Println("--- Test 3 bis --- est ce que le hachage d'un Big est correct \\*v*/ ??? ---")
	if !bytes.Equal(tab1.Content, tab2.Content) {
		t.Errorf("Le hachage n'est pas correct...")
	}
	fmt.Println()
}

func Test4Chunk(t *testing.T) {
	file3, err := os.Open(files[2])
	if err != nil {
		fmt.Printf("Error while opening the file %s : %v\n", files[2], err)
		return
	}
	defer file3.Close()

	fmt.Println("--- Test 4 (fichier bin de 1000o) --- Chunk ---")
	node := utils.CreateNode(files[2])
	if utils.TestTree {
		printNode(node)
	}
	fmt.Println()

	if len(node.Content) != 1000 {
		t.Errorf("Le contenu obtenu n'est pas de la bonne taille...")
	}
}

func Test5Directory(t *testing.T) {
	fmt.Println("--- Test 5 (dossier de 3 fichiers) --- Directory ---")
	tree := utils.CreateTree(files)
	if utils.TestTree {
		printNode(tree)
	}
	fmt.Println()

	var hashageContents = 32 * 4

	if len(tree.Content) != (hashageContents * 2) {
		t.Errorf("Le contenu obtenu n'est pas de la bonne taille...")
	}
}

func Test6HashDirectory(t *testing.T) {
	tab3 := utils.CreateTree(files)
	if utils.TestTree {
		printNode(tab3)
	}
	tab4 := utils.CreateTree(files)
	if utils.TestTree {
		printNode(tab4)
	}

	fmt.Println("--- Test 6 --- est ce que le hachage est correct \\*v*/ ??? ---")
	if !bytes.Equal(tab3.Content, tab4.Content) {
		t.Errorf("Le hachage n'est pas correct...")
	}
	fmt.Println()
}

func Test7Chunk(t *testing.T) {
	file, err := os.Open("text1.txt")
	if err != nil {
		fmt.Printf("Error while opening the file %s : %v\n", files[3], err)
		return
	}
	defer file.Close()

	node := utils.CreateNode(files[3])
	if utils.TestTree {
		printNode(node)
	}
	fmt.Println()

	if len(node.Content) != 894 {
		t.Errorf("Le contenu obtenu n'est pas de la bonne taille...")
	}
}
