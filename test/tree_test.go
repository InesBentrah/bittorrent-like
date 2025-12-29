package test

import (
	"bytes"
	"fmt"
	"os"
	"protocoles-internet/src"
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

	info, _ := file1.Stat()

	fmt.Println("--- Test 1 (binary file of 1024o) --- Chunk ---")
	node := src.CreateNode(files[0])
	if utils.TestTree {
		printNode(node)
	}

	if len(node.Content) != int(info.Size()) {
		t.Errorf("Wrong size of the content...")
	}
}

func Test2Big(t *testing.T) {
	file2, err := os.Open(files[1])
	if err != nil {
		fmt.Printf("Error while opening the file %s : %v\n", files[1], err)
		return
	}
	defer file2.Close()

	info, _ := file2.Stat()

	fmt.Println("--- Test 2 (binary file of 1028o) --- Big ---")
	node := src.CreateNode(files[1])
	if utils.TestTree {
		printNode(node)
	}

	// Sachant que la taille est de 1028o et que chaque 1024 devient 32o après hachage...
	if len(node.Content) != ((int(info.Size())+1024-1)/1024)*32 {
		t.Errorf("Wrong size of the content...")
	}
}

func Test3Hash(t *testing.T) {
	tab1 := src.CreateNode(files[1])
	if utils.TestTree {
		printNode(tab1)
	}
	tab2 := src.CreateNode(files[1])
	if utils.TestTree {
		printNode(tab2)
	}

	fmt.Println("--- Test 3 bis --- is the hash of a Big correct (*_*) ??? ---")
	if !bytes.Equal(tab1.Content, tab2.Content) {
		t.Errorf("Wrong hash...")
	}
}

func Test4Chunk(t *testing.T) {
	file3, err := os.Open(files[2])
	if err != nil {
		fmt.Printf("Error while opening the file %s : %v\n", files[2], err)
		return
	}
	defer file3.Close()

	info, _ := file3.Stat()

	fmt.Println("--- Test 4 (binary file of 1000o) --- Chunk ---")
	node := src.CreateNode(files[2])
	if utils.TestTree {
		printNode(node)
	}

	if len(node.Content) != int(info.Size()) {
		t.Errorf("Wrong size of content...")
	}
}

func Test5Directory(t *testing.T) {
	fmt.Println("--- Test 5 (directory of 3 files) --- Directory ---")
	tree := src.CreateTree(files)
	if utils.TestTree {
		printNode(tree)
	}

	var hashageContents = 32 * 4

	if len(tree.Content) != (hashageContents * 2) {
		t.Errorf("Wrong size of the content...")
	}
}

func Test6HashDirectory(t *testing.T) {
	tab3 := src.CreateTree(files)
	if utils.TestTree {
		printNode(tab3)
	}
	tab4 := src.CreateTree(files)
	if utils.TestTree {
		printNode(tab4)
	}

	fmt.Println("--- Test 6 --- is the hash correct (*_*) ??? ---")
	if !bytes.Equal(tab3.Content, tab4.Content) {
		t.Errorf("Wrong hash...")
	}
}

func Test7Chunk(t *testing.T) {
	file, err := os.Open(files[3])
	if err != nil {
		fmt.Printf("Error while opening the file %s : %v\n", files[3], err)
		return
	}
	defer file.Close()

	node := src.CreateNode(files[3])
	if utils.TestTree {
		printNode(node)
	}

	fmt.Println("--- Test 7 (file) --- Big ---")
	if len(node.Content) != (32 * 4 * 2) {
		t.Errorf("Wrong size of content...")
	}
}

func Test8FindFic(t *testing.T) {
	node := src.CreateTree(files)
	if utils.TestTree {
		printNode(node)
	}

	res := src.FindFic(node, node.Content)
	for i, s := range res {
		if s != files[i] {
			t.Error("Not the name expected... x_x")
		}
	}
}

// Bon... Pas testable avec ce truc de testing.T donc faut avoir confiance...
/*
func Test9ChooseRoot(t *testing.T) {
	node := utils.ChooseRoot()

	expected := utils.CreateTree(files)
	fmt.Println("--- Test 9 --- is the tree correct (*_*) ??? ---")

	if !bytes.Equal(node.Content, expected.Content) {
		t.Errorf("Wrong tree...")
	}
}
*/
