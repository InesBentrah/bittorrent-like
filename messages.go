package protocolesinternet

import (
	"encoding/binary"
	"net"
)

const nbr_extensions = 0

/* pas de conversion big endian */

func SendHello(id uint32, reply bool, signature uint32, name string) []byte {
	l := len(name)

	msg := make([]byte, 4+1+2+2+l+4)

	binary.BigEndian.PutUint32(msg[0:4], id)
	if reply {
		msg[4] = uint8(130)
	} else {
		msg[4] = uint8(1)
	}

	binary.BigEndian.PutUint16(msg[5:7], uint16(l+4+2))
	binary.BigEndian.PutUint32(msg[7:11], nbr_extensions)
	copy(msg[11:], name)
	binary.BigEndian.PutUint32(msg[11+l:11+l+4], signature)

	return msg
}

func SendRoot(id uint32, reply bool, hash string) []byte {
	l := len(hash)
	msg := make([]byte, 4+1+2+l)

	binary.BigEndian.PutUint32(msg[0:4], id)
	if reply {
		msg[4] = uint8(131)
	} else {
		msg[4] = uint8(2)
	}

	binary.BigEndian.PutUint16(msg[5:7], uint16(l))
	copy(msg[7:], hash)

	return msg
}

func SendPing(id uint32, reply bool, signature uint32) []byte {
	msg := make([]byte, 4+1+2)

	binary.BigEndian.PutUint32(msg[0:4], id)
	if reply {
		msg[4] = uint8(128)
	} else {
		msg[4] = uint8(0)
	}

	binary.BigEndian.PutUint16(msg[5:7], uint16(4))
	binary.BigEndian.PutUint32(msg[7:11], signature)

	return msg
}

func SendDatum(id uint32, reply bool, accept bool, hash string, value []byte, signature uint32) []byte {
	lHash := len(hash)

	if reply && accept {
		lValue := len(value)
		msg := make([]byte, 4+1+2+lHash+lValue+4)

		binary.BigEndian.PutUint32(msg[0:4], id)
		msg[4] = 132

		binary.BigEndian.PutUint16(msg[5:7], uint16(lHash+lValue+4))
		copy(msg[7:], hash)
		copy(msg[7+lHash:], value)
		binary.BigEndian.PutUint32(msg[7+lHash+lValue:7+lHash+lValue+4], signature)

		return msg
	} else {
		msg := make([]byte, 4+1+2+lHash)

		binary.BigEndian.PutUint32(msg[0:4], id)
		if reply {
			msg[4] = uint8(133)
		} else {
			msg[4] = uint8(3)
		}

		binary.BigEndian.PutUint16(msg[5:7], uint16(lHash))
		copy(msg[7:], hash)

		return msg
	}
}

func SendNatTraversalRequest(id uint32, reply bool, ipv4 bool, ip string, port uint16) []byte {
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
		msg[4] = uint8(5)
	} else {
		msg[4] = uint8(4)
	}

	l := len(ipBytes)
	binary.BigEndian.PutUint16(msg[5:7], uint16(l+2))

	copy(msg[7:], ipBytes)
	binary.BigEndian.PutUint16(msg[7+l:7+l+2], port)

	return msg
}
