package utils

import (
	"crypto/sha256"
	"fmt"
	"io"
	"os"
)

func GetHashOfNode(node Node) [32]byte {
	return sha256.Sum256(node.Content)
}

func GetContentFile(file *os.File, index int64) []byte {
	data := make([]byte, 1024)

	size, err := file.ReadAt(data, index)
	if err != nil && err != io.EOF {
		fmt.Println("Error while reading the file %s : ", file.Name(), err)
		return nil
	}

	if TestTree {
		fmt.Println("Size of chunk : ", size)
	}

	return data[:size]
}

func CreateChunk(file *os.File, index int) Node {
	return Node{
		Type:    CHUNK,
		Content: GetContentFile(file, int64(index)),
	}
}

func CreateBig(file *os.File, size int) Node {
	var hash []byte

	for treated := 0; treated < size; treated += 1024 {
		chunkHash := GetHashOfNode(CreateChunk(file, treated))
		hash = append(hash, chunkHash[:]...)
	}

	return Node{
		Type:    BIG,
		Content: hash,
	}
}

func CreateDirectory(filesnames []string) Node {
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

	return Node{
		Type:    DIRECTORY,
		Content: sum,
	}
}

func CreateBigDirectory(filesnames []string) Node {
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

	return Node{
		Type:    BIGDIRECTORY,
		Content: hash,
	}
}

func CreateNode(filename string) Node {
	file, err := os.Open(filename)
	if err != nil {
		fmt.Println("Error while opening the file %s : ", filename, err)
		return Node{}
	}
	defer file.Close()

	info, _ := file.Stat()
	if info.Size() <= 1024 {
		return CreateChunk(file, 0)

	} else if info.Size() <= (1024 * 32) {
		return CreateBig(file, int(info.Size()))

	} else {
		fmt.Println("Error while opening the file %s : ", filename, " -> size too big !!!")
		return Node{}
	}
}

func CreateTree(filesnames []string) Node {
	if len(filesnames) <= 16 {
		return CreateDirectory(filesnames)

	} else if len(filesnames) > 16 && len(filesnames) <= (32*16) {
		return CreateBigDirectory(filesnames)

	} else {

		fmt.Println("Error : ", filesnames, " -> too many files !!!")
		return Node{}
	}

}
