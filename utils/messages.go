package utils

import (
	"crypto/ecdsa"
	"encoding/binary"
	"fmt"
	"net"
)

func GetHello(id uint32, reply bool, name string, privateKey *ecdsa.PrivateKey) []byte {
	lenBody := len(name) + 4 // 4 octet de bitmap+taille de nom

	msg := make([]byte, 7+lenBody) // les 32 octets de signatures sera ajouté à la fin

	binary.BigEndian.PutUint32(msg[0:4], id)
	if reply {
		msg[4] = uint8(HelloReply)
	} else {
		msg[4] = uint8(HelloRequest)
	}
	binary.BigEndian.PutUint16(msg[5:7], uint16(lenBody))
	binary.BigEndian.PutUint32(msg[7:11], Nbr_extensions)

	for i, item := range []byte(name) {
		msg[11+i] = item
	}

	return SignMessage(msg, privateKey)

}

func GetRoot(id uint32, reply bool, hash string) []byte {
	l := len(hash)
	msg := make([]byte, 4+1+2+l)

	binary.BigEndian.PutUint32(msg[0:4], id)
	if reply {
		msg[4] = uint8(RootReply)
	} else {
		msg[4] = uint8(RootRequest)
	}

	binary.BigEndian.PutUint16(msg[5:7], uint16(l))
	copy(msg[7:], hash)

	return msg
}

func GetPing(id uint32, reply bool) []byte {
	msg := make([]byte, 4+1+2)

	binary.BigEndian.PutUint32(msg[0:4], id)
	if reply {
		msg[4] = uint8(PingReply)
	} else {
		msg[4] = uint8(PingRequest)
	}

	return msg
}

func GetDatum(id uint32, reply bool, accept bool, hash string, value []byte) []byte {
	lHash := len(hash)

	if reply && accept {
		lValue := len(value)
		msg := make([]byte, 4+1+2+lHash+lValue)

		binary.BigEndian.PutUint32(msg[0:4], id)
		msg[4] = DataReply

		binary.BigEndian.PutUint16(msg[5:7], uint16(lHash+lValue))
		copy(msg[7:], hash)
		copy(msg[7+lHash:], value)

		return msg
	} else {
		msg := make([]byte, 4+1+2+lHash)

		binary.BigEndian.PutUint32(msg[0:4], id)
		if reply {
			msg[4] = uint8(NoDataReply)
		} else {
			msg[4] = uint8(DataRequest)
		}

		binary.BigEndian.PutUint16(msg[5:7], uint16(lHash))
		copy(msg[7:], hash)

		return msg
	}
}

func GetNatTraversalRequest(id uint32, reply bool, ipv4 bool, ip string, port uint16) []byte {
	var msg []byte
	var ipBytes []byte

	if ipv4 {
		msg = make([]byte, 4+1+2+4+2)
		ipBytes = net.ParseIP(ip).To4()
	} else {
		msg = make([]byte, 4+1+2+16+2)
		ipBytes = net.ParseIP(ip).To16()
	}

	if ipBytes == nil {
		return nil
	}

	binary.BigEndian.PutUint32(msg[0:4], id)
	if reply {
		msg[4] = uint8(NatTraversalReply)
	} else {
		msg[4] = uint8(NatTraversalRequest)
	}

	l := len(ipBytes)
	binary.BigEndian.PutUint16(msg[5:7], uint16(l+2))

	copy(msg[7:], ipBytes)
	binary.BigEndian.PutUint16(msg[7+l:7+l+2], port)

	return msg
}

func GetErrorReply(id uint32, messageError string) []byte {
	msg := make([]byte, 7+len(messageError))
	binary.BigEndian.PutUint32(msg[0:4], id)
	msg[4] = 129
	binary.BigEndian.PutUint16(msg[5:7], uint16(len(messageError)))
	for i, item := range []byte(messageError) {
		msg[7+i] = item
	}
	return msg

}

func SignMessage(msg []byte, privateKey *ecdsa.PrivateKey) []byte {
	signature := MessageSignature(privateKey, msg)
	//fmt.Println("signature", len(signature))
	return append(msg, signature...)
}

func PrintHelloMsg(msg []byte, n int) {

	fmt.Println("Data Codé")
	fmt.Println("id ", binary.BigEndian.Uint32(msg[0:4]))
	fmt.Println("code ", msg[4])
	length := binary.BigEndian.Uint16(msg[5:7])
	fmt.Println("length ", length, "taiile msg", len(msg))
	fmt.Println("extension ", binary.BigEndian.Uint32(msg[7:11]))
	fmt.Println("name :" + string(msg[11:11+length-4]))
	fmt.Println("Signature : ", msg[11+length-4:n])

}
