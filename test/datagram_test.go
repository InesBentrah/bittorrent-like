package test

import (
	"bytes"
	"crypto/ecdsa"
	"encoding/binary"
	"fmt"
	"net"
	"protocoles-internet/src"
	"protocoles-internet/utils"
	"testing"
)

var TestPrivateKey *ecdsa.PrivateKey = utils.GeneratePrivateKey()
var TestConfidentialityKeys utils.ConfidentialityKeys = utils.SetUpCrypto()
var TestPeerConfidentialityKeys utils.ConfidentialityKeys = utils.SetUpCrypto()

// var TestSecret = getSecretKey_test(TestConfidentialityKeys.PrivateKeyCrypto, TestPeerConfidentialityKeys.PublicKeyCrypto)

/*
func Test1HelloRequest(t *testing.T) {
	name := "test"
	id := uint32(123456789)
	helloRequest := utils.GetHello(id, false, name, TestPrivateKey)

	if binary.BigEndian.Uint32(helloRequest[0:4]) != id {
		t.Errorf("HelloRequest id should be %d, got %d", 123456789, helloRequest[0:4])
	}

	if helloRequest[4] != utils.HelloRequest {
		t.Errorf("HelloRequest code should be %d, got %d", utils.HelloRequest, helloRequest[4])
	}
	if binary.BigEndian.Uint16(helloRequest[5:7]) != uint16(len(name)+4) {
		t.Errorf("HelloRequest length should be %d, got %d", len(name)+4, helloRequest[5:7])
	}

	if binary.BigEndian.Uint32(helloRequest[7:11]) != uint32(utils.Nbr_extensions) {
		t.Errorf("HelloRequest extension should be %d, got %d", utils.Nbr_extensions, helloRequest[7:11])
	}

	if string(helloRequest[11:11+len(name)]) != name {
		t.Errorf("HelloRequest name should be %s, got %s", name, helloRequest[11:11+len(name)])
	}
}

func Test2RootRequest(t *testing.T) {
	name := "test"
	id := uint32(123456789)
	rootRequest := utils.GetRoot(id, false, []byte("test"))

	if binary.BigEndian.Uint32(rootRequest[0:4]) != id {
		t.Errorf("RootRequest id should be %d, got %d", 123456789, rootRequest[0:4])
	}

	if rootRequest[4] != utils.RootRequest {
		t.Errorf("RootRequest code should be %d, got %d", utils.RootRequest, rootRequest[4])
	}

	if binary.BigEndian.Uint16(rootRequest[5:7]) != uint16(32) {
		t.Errorf("RootRequest length should be %d, got %d", len(name)+4, rootRequest[5:7])
	}
}

func Test3PingRequest(t *testing.T) {
	id := uint32(123456789)
	pingRequest := utils.GetPing(id, false)

	if binary.BigEndian.Uint32(pingRequest[0:4]) != id {
		t.Errorf("PingRequest id should be %d, got %d", 123456789, pingRequest[0:4])
	}

	if pingRequest[4] != utils.PingRequest {
		t.Errorf("PingRequest code should be %d, got %d", utils.PingRequest, pingRequest[4])
	}
}
*/
/*
func Test4DataRequest(t *testing.T) {
	hash := []byte("test")
	id := uint32(123456789)
<<<<<<< HEAD
	dataRequest := utils.GetDatum(id, false, false, -1, hash, nil, nil)
=======
	dataRequest := utils.GetDatum(id, false, false, hash, nil)
>>>>>>> c4c22a7 (Intermediaire, cleaanup du code, debut de confidentialité)

	if binary.BigEndian.Uint32(dataRequest[0:4]) != id {
		t.Errorf("DataRequest id should be %d, got %d", 123456789, dataRequest[0:4])
	}

	if dataRequest[4] != utils.DataRequest {
		t.Errorf("DataRequest code should be %d, got %d", utils.DataRequest, dataRequest[4])
	}

	if binary.BigEndian.Uint16(dataRequest[5:7]) != uint16(len(hash)) {
		t.Errorf("DataRequest length should be %d, got %d", len(hash), dataRequest[5:7])
	}
}
*/

func Test5DataResponse(t *testing.T) {
	//name := "test"
	id := uint32(123456789)
	node := src.CreateNode("res/text1.txt")

	dataRequest := utils.GetDatum(id, true, true, *node, nil, nil)
	/*
		/*if binary.BigEndian.Uint32(dataRequest[0:4]) != id {
			t.Errorf("DataRequest id should be %d, got %d", 123456789, dataRequest[0:4])
		}

		if dataRequest[4] != utils.DataReply {
			t.Errorf("DataRequest code should be %d, got %d", utils.DataRequest, dataRequest[4])
		}

		if binary.BigEndian.Uint16(dataRequest[5:7]) != uint16(len(name)+len(hashNode)) {
			t.Errorf("DataRequest length should be %d, got %d", len(name)+len(hashNode), dataRequest[5:7])
		}

		if !bytes.Equal(dataRequest[7:7+len(name)], []byte(name)) {
			t.Errorf("DataRequest hash should be %s, got %s", name, dataRequest[7:7+len(name)])
		}

		//if !bytes.Equal(utils.Decryption(dataRequest[7+len(name):], TestSecret), hashNode[:]) {
		//	t.Errorf("DataRequest value should be %x, got %x", utils.Decryption(dataRequest[7+len(name):], TestSecret), hashNode[:])
		//}

		if !bytes.Equal(dataRequest[7+len(name):], hashNode[:]) {
			t.Errorf("DataRequest value should be %x, got %x", dataRequest[7+len(name):], hashNode[:])
		}
	*/
	fmt.Println("Data id : ", binary.BigEndian.Uint32(dataRequest[0:4]))
	fmt.Println("code : ", dataRequest[4])
	fmt.Println("len : ", binary.BigEndian.Uint16(dataRequest[5:7]))
	fmt.Println("hash : ", dataRequest[7:39])
	fmt.Println("type de noeud : ", int(dataRequest[40]))
	fmt.Println("value: ", dataRequest[40:binary.BigEndian.Uint16(dataRequest[5:7])])
}

func Test6NatTraversal(t *testing.T) {
	id := uint32(123456789)
	ip := "203.0.113.73"
	natTraversalRequest := utils.GetNatTraversal(id, false, false, ip, uint16(49582))

	if binary.BigEndian.Uint32(natTraversalRequest[0:4]) != id {
		t.Errorf("NatTraversalRequest id should be %d, got %d", 123456789, natTraversalRequest[0:4])
	}

	if natTraversalRequest[4] != utils.NatTraversalRequest {
		t.Errorf("NatTraversalRequest code should be %d, got %d", utils.NatTraversalRequest, natTraversalRequest[4])
	}

	ipBytes := net.ParseIP(ip).To16()

	if binary.BigEndian.Uint16(natTraversalRequest[5:7]) != uint16(len(ipBytes)+2) {
		t.Errorf("NatTraversalRequest length should be %d, got %d", len(ipBytes)+2, natTraversalRequest[5:7])
	}

	if !bytes.Equal(natTraversalRequest[7:7+len(ipBytes)], ipBytes) {
		t.Errorf("NatTraversalRequest ip should be %s, got %s", ipBytes, natTraversalRequest[7:7+len(ip)])
	}

	if binary.BigEndian.Uint16(natTraversalRequest[7+len(ipBytes):7+len(ipBytes)+2]) != 49582 {
		t.Errorf("NatTraversalRequest port should be %d, got %d", 49582, binary.BigEndian.Uint16(natTraversalRequest[7+len(ipBytes):7+len(ipBytes)+2]))
	}
}

func PrintHelloMsg(msg []byte, n int) {
	fmt.Println("Data Codé")
	fmt.Println("id ", binary.BigEndian.Uint32(msg[0:4]))
	fmt.Println("code ", msg[4])
	length := binary.BigEndian.Uint16(msg[5:7])
	fmt.Println("length ", length, "taille msg", len(msg))
	fmt.Println("extension ", binary.BigEndian.Uint32(msg[7:11]))
	fmt.Println("name :" + string(msg[11:11+length-4]))
	fmt.Println("Signature : ", msg[11+length-4:n])
}
