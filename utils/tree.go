package utils

import (
	"crypto/sha256"
	"fmt"
	"io"
	"os"
)

func getHashOfNode(node Node) [32]byte {
	buf := append([]byte{byte(node.Type)}, node.Content...)
	return sha256.Sum256(buf)
}

func getContentFile(file *os.File, index int64) []byte {
	data := make([]byte, 1024)

	size, err := file.ReadAt(data, index)
	if err != nil && err != io.EOF {
		fmt.Println("Error while reading the file %s : ", file.Name(), err)
		return nil
	}

	return data[:size]
}

func createChunk(file *os.File, index int) Node {
	return Node{
		Type:    CHUNK,
		Content: getContentFile(file, int64(index)),
	}
}

func createBig(file *os.File, size int) Node {
	var hash []byte

	for treated := 0; treated < size; treated += 1024 {
		chunkHash := getHashOfNode(createChunk(file, treated))
		hash = append(hash, chunkHash[:]...)
	}

	return Node{
		Type:    BIG,
		Content: hash,
	}
}

func createDirectory(filesnames []string) Node {
	var sum []byte

	for _, filename := range filesnames {
		tmp := make([]byte, 64)
		// Nom du fichier sur 32 bits
		nameFormatted := make([]byte, 32)
		copy(nameFormatted, filename)

		// Hache du noeud des fichiers
		nodeHash := getHashOfNode(createTree(false, []string{filename}))

		// Création de la suite de 64 bytes (32 bytes filename + 32 bytes hash)
		tmp = append(nameFormatted, nodeHash[:]...)

		sum = append(sum, tmp[:]...)
	}

	return Node{
		Type:    DIRECTORY,
		Content: sum,
	}
}

func createBigDirectory(filesnames []string) Node {
	var hash []byte
	count := 0

	for count < len(filesnames) {
		x := 16
		if count+x > len(filesnames) {
			x = len(filesnames) - count
		}

		tmp := getHashOfNode(createDirectory(filesnames[count : count+x]))
		count += x
		hash = append(hash, tmp[:]...)
	}

	return Node{
		Type:    BIGDIRECTORY,
		Content: hash,
	}
}

func createTree(folder bool, filesnames []string) Node {
	if !folder {
		file, err := os.Open(filesnames[0])
		if err != nil {
			fmt.Println("Error while opening the file %s : ", filesnames, err)
			return Node{}
		}
		defer file.Close()

		info, _ := file.Stat()
		if info.Size() <= 1024 {
			return createChunk(file, 0)

		} else if info.Size() <= (1024 * 32) {
			return createBig(file, int(info.Size()))

		} else {
			fmt.Println("Error while opening the file %s : ", filesnames[0], " -> size too big !!!")
			return Node{}
		}

	} else {
		if len(filesnames) <= 16 {
			return createDirectory(filesnames)

		} else if len(filesnames) > 16 && len(filesnames) <= (32*16) {
			return createBigDirectory(filesnames)

		} else {
			fmt.Println("Error : ", filesnames, " -> too many files !!!")
			return Node{}
		}
	}

	/*
		A essayer
		func addNode(node Node, filesnames []string) {

		}
	*/
}
