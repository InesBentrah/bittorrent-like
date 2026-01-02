package test

import (
	"fmt"
	"protocoles-internet/src"
	"protocoles-internet/utils"
	"testing"
)

var files = []string{"res/fic1.bin", "res/fic2.bin", "res/fic3.bin", "res/text1.txt"}

func PrintNode(node utils.Node) []byte {
	fmt.Println("Type : ", node.Type)
	fmt.Println("Content : ", node.Content)
	fmt.Println("Size of content : ", len(node.Content))

	return node.Content
}

/*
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
			PrintNode(node)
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
			PrintNode(node)
		}

		// Sachant que la taille est de 1028o et que chaque 1024 devient 32o après hachage...
		if len(node.Content) != ((int(info.Size())+1024-1)/1024)*32 {
			t.Errorf("Wrong size of the content...")
		}
	}

	func Test3Hash(t *testing.T) {
		tab1 := src.CreateNode(files[1])
		if utils.TestTree {
			PrintNode(tab1)
		}
		tab2 := src.CreateNode(files[1])
		if utils.TestTree {
			PrintNode(tab2)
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
			PrintNode(node)
		}

		if len(node.Content) != int(info.Size()) {
			t.Errorf("Wrong size of content...")
		}
	}
*/
func Test5Directory(t *testing.T) {
	fmt.Println("--- Test 5 (directory of 3 files) --- Directory ---")
	tree := src.CreateTree([]string{files[3]})
	// if utils.TestTree {
	PrintNode(*tree)
	// }

	// var hashageContents = 64 * len(files)
	//
	// for i := 0; i < hashageContents; i += 64 {
	// 	nameFile := string(bytes.Trim(tree.Content[i:i+32], "\x00"))
	//
	// 	correctFileName := filepath.Base(files[i/64])
	// 	if !strings.EqualFold(nameFile, correctFileName) {
	// 		t.Errorf("Wrong name of the file, found : %s, expected : %s", nameFile, correctFileName)
	// 	}
	// }
}

/*
func Test6HashDirectory(t *testing.T) {
	tab3 := src.CreateTree(files)
	if utils.TestTree {
		PrintNode(*tab3)
	}
	tab4 := src.CreateTree(files)
	if utils.TestTree {
		PrintNode(*tab4)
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
		PrintNode(node)
	}

	fmt.Println("--- Test 7 (file) --- Big ---")
	if len(node.Content) != (32 * 4 * 2) {
		t.Errorf("Wrong size of content...")
	}
}

/* a reecrire
func Test8FindFic(t *testing.T) {
	node := src.CreateTree(files)
	if utils.TestTree {
		PrintNode(node)
	}

	res := src.FindFic(node, node.Content)
		if res != files[i] {
			t.Error("Not the name expected... x_x")
		}
}
*/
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
/*
func Test10CreateCopyFromDatum(t *testing.T) {
	node := src.CreateNode(files[3])

	id := uint32(123456789)
	fic := utils.ContentFile(files[3])

	hash := utils.GetHashOfNode(node)

	hashPseudoReceived := utils.GetDatum(id, true, true, int(node.Type), hash, fic, nil)

	// ne marchera pas car le type du noeud n'est pas dans le hash
	src.CreateFileFromData("test", hashPseudoReceived, "text1.txt")

	if !bytes.Equal(fic, utils.ContentFile("Downloads/test/text1.txt")) {
		t.Errorf("Files should be equal, got different")
	}
}
*/
/*
func Test11CreateBig(t *testing.T) {
	fmt.Println("--- Test 11 (binary file of 100M) --- Big ---")

	cmd := exec.Command("bash", "-c", "head -c 100M /dev/urandom > res/randomfile")
	cmd.Run()
	node := src.CreateNode("res/randomfile")
	//src.PrintArbre(node)

	src.NodeToFic(&node, "test11")

	if !bytes.Equal(utils.ContentFile("res/randomfile"), utils.ContentFile("test11")) {
		t.Errorf("Files should be equal, got different")
	}

	os.Remove("res/randomfile")
	os.Remove("test11")
}
*/
