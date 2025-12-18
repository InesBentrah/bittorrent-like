package utils

import (
	"crypto/sha256"
	"encoding"
	"fmt"
	"os"
)

/*
	Arbre de Merkle :
		- chunk = 0 -> cette data suivra directement le champs type(1024 bytes)
		- Directory = 1 -> après le champs type, on aura un entier [0; 16] d'éléments X de 64 bytes
							X : 32 premier bytes = filename (VOIR SI BESOIN DU PADDING)
								32 derniers bytes = contenu du fichier contenu dans le hash du datum
		- Big = 2 -> concatenation de ses gosses, liste de [2; 32] hash (donc des chunk ou des big)
		- BigDirectory = 3 -> comme des Big mais les enfants sont soient des directory ou des bigdirectory
*/

/*

										BigDirectory 0
								(hash(Node1.hash,  Node2.hash))
								/   						\
							Directory 1				 	BigDirectory 2
			hash[("chunk3",chunk3.hashContent)] 	(hash(hash(Node4),  Node5.hash))
									|						/				\
								Chunk 3			 		Chunk 4	      		Big 5
																		(hash(Node6))
																			  |
																			Chunk 6
hash [("chunk3",chunk3.hashContent) + ("chunk4",chunk4.hashContent)]
*/

type ty int

const (
	CHUNK        = 0
	DIRECTORY    = 1
	BIG          = 2
	BIGDIRECTORY = 3
)

type Node struct {
	Type     ty
	Children int
	Content  [][]byte
}

/*
	Exemple :
		- Fichier toto: Node{
							Type: 0,
							Content: hash(toto)
						}
		- Dossier tata (fic1, fic2, fic3) : Node{
												Type: 1,
												elements: 3,
												Content:
												(hash(
													concatenate(32bytes("fic1")), 32bytes(fic1)),
													concatenate(32bytes("fic2")), 32bytes(fic2)),
													concatenate(32bytes("fic3")), 32bytes(fic3))
													)
												)
											}

*/

/* *** NE PAS OUBLIER DE FERMER LE FICHIER*** */

func getHashOfFile(file *os.File, filename string) []byte {
	f := sha256.New()
	data := make([]byte, 1024)
	_, err := file.Read(data)
	if err != nil {
		fmt.Println("Error while reading the file %s : ", filename, err)
		return nil
	}

	f.Write([]byte(data))
	m, _ := f.(encoding.BinaryMarshaler)

	c, err := m.MarshalBinary()
	if err != nil {
		fmt.Println("Error while marshaling the file %s : ", filename, err)
		return nil
	}

	return c
}

func createChunk(file *os.File, filename string) Node {
	c := getHashOfFile(file, filename)

	return Node{
		Type:     CHUNK,
		Children: 0,
		Content:  [][]byte{c},
	}
}

func createBig(file *os.File, filename string, size int) Node {
	var sizeLeft = size
	var c [][]byte
	for sizeLeft > 0 {
		tmp := getHashOfFile(file, filename)
		c = append(c, tmp)
		sizeLeft -= 1024
	}

	return Node{
		Type:     BIG,
		Children: 0,
		Content:  c,
	}
}

func createDirectory(filesnames []string, entries int) Node {
	var sum [][]byte
	for _, filename := range filesnames {
		file, err := os.Open(filename)
		if err != nil {
			fmt.Println("Error while opening the file %s : ", filename, err)
			break
		}

		c := getHashOfFile(file, filename)
		filenameFormatted := sha256.Sum256([]byte(filename))
		tmp := append(filenameFormatted[:], c...)

		sum = append(sum, tmp)
	}

	return Node{
		Type:     DIRECTORY,
		Children: entries,
		Content:  sum,
	}
}

/* voir si ça correspond vraiment à la description */
func createBigDirectory(filesnames []string, entries int) Node {
	var sum [][]byte

	for _, filename := range filesnames {
		file, err := os.Open(filename)
		if err != nil {
			fmt.Println("Error while opening the file %s : ", filename, err)
			break
		}

		c := getHashOfFile(file, filename)
		filenameFormatted := sha256.Sum256([]byte(filename))
		tmp := append(filenameFormatted[:], c...)

		sum = append(sum, tmp)
	}

	return Node{
		Type:     BIGDIRECTORY,
		Children: entries,
		Content:  sum,
	}
}

/* Quand on devras laisser la personne choisir, il faudra lui empecher de mettre plus de 16 fichiers */
func createNode(folder bool, entries int, filename []string) Node {
	if !folder {
		file, err := os.Open(filename[0])
		if err != nil {
			fmt.Println("Error while opening the file %s : ", filename, err)
			return Node{}
		}

		info, _ := file.Stat()
		if info.Size() >= (1024 * 32) {
			return createBig(file, filename[0], int(info.Size()))
		} else if info.Size() <= 1024 {
			return createChunk(file, filename[0])
		} else {
			fmt.Println("Error while opening the file %s : ", filename, " -> size too big !!!")
			return Node{}
		}

	} else {
		var count int
		for _, file := range filename {
			file, err := os.Open(file)
			if err != nil {
				fmt.Println("Error while opening the file %s : ", file, err)
				return Node{}
			}
			info, _ := file.Stat()

			count += int(info.Size())
		}

		if entries <= 16 && count <= (1024*16) {
			return createDirectory(filename, entries)
		} else if entries <= 16 && count <= (1024*32) {
			return createBigDirectory(filename, entries)
		} else {
			fmt.Println("Error while opening the file %s : ", filename, " -> size too big !!!")
			return Node{}
		}
	}
}
