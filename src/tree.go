package src

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"protocoles-internet/utils"
	"strings"
)

func GetHashOfNode(node utils.Node) [32]byte {
	content := append([]byte{byte(node.Type)}, node.Content...)
	return sha256.Sum256(content)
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

func CreateChunk(file *os.File, index int) utils.Node {
	return utils.Node{
		Type:    utils.CHUNK,
		Content: GetContentFile(file, int64(index)),
	}
}

func CreateBig(file *os.File, size int) utils.Node {
	var hash []byte

	for treated := 0; treated < size; treated += 1024 {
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

		correctFilename := filepath.Base(filename)
		copy(nameFormatted, correctFilename)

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

	} else if info.Size() <= (1024 * 32) {
		return CreateBig(file, int(info.Size()))

	} else {
		fmt.Println("Error while opening the file %s : ", filename, " -> size too big !!!")
		return utils.Node{}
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

func ChooseRoot(scanner *bufio.Scanner) utils.Node {
	var files []string
	var file string
	var reponse string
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

	if utils.InteractionTerminal {
		fmt.Println("Vous avez la possibilité de retrouver vos fichiers plus facilement ^v^ !")
		fmt.Println("En les copiant dans le dossier \"out\", est ce que cela vous convient o_o ? (y/n) ")

		scanner.Scan()
		reponse = scanner.Text()
		ok := reponse == "y"

		if ok {
			files = copieToOut(files)
		}
	}
	return CreateTree(files[nbrFic:])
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

func CreateFileFromData(datagramReceived []byte, nameFile string) {
	fmt.Println("*** CreateFileFromData ***")

	// infos de la data
	lenHashReceived := binary.BigEndian.Uint16(datagramReceived[5:7])
	valueReceived := datagramReceived[7+32+1 : 7+lenHashReceived] // contient la value
	//valueReceived := datagramReceived[7+32-1 : 7+lenHashReceived] // pour le test

	fmt.Println("FileName asked : ", nameFile)
	utils.CreateFileFromContent(nameFile, valueReceived)
}
