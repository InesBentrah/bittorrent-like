package utils

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"log"
	"net"
	"strings"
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
	extensions := (BoolToInt(OkIntermediary) << 1) | (BoolToInt(OkConfi) << 2) | (BoolToInt(OkMessage) << 3) | (BoolToInt(OkChannel) << 4)

	intermediary, crypto, message, channel := GetExtensionsAutorized(uint32(extensions))
	fmt.Println("intermediary", intermediary, "crypto", crypto, "message", message, "channel", channel)

	binary.BigEndian.PutUint32(msg[7:11], uint32(extensions))

	for i, item := range []byte(name) {
		msg[11+i] = item
	}

	return SignMessage(msg, privateKey)

}

func GetRoot(id uint32, reply bool, data []byte) []byte {

	if reply {
		msg := make([]byte, 4+1+2+32)
		binary.BigEndian.PutUint32(msg[0:4], id)
		msg[4] = uint8(RootReply)
		binary.BigEndian.PutUint16(msg[5:7], 32)
		copy(msg[7:], data)
		return msg
	} else {
		msg := make([]byte, 4+1+2)
		binary.BigEndian.PutUint32(msg[0:4], id)
		msg[4] = uint8(RootRequest)
		return msg
	}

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

func GetDatum(id uint32, reply bool, accept bool, node *Node, hashforRq []byte, channelFile bool, key *ecdh.PublicKey) []byte {
	var msg []byte
	//fmt.Println("apel de getdATUM")
	if reply && accept {
		if key != nil {
			hashAndValue := make([]byte, 0, 32+1+len(node.Content))
			hashAndValue = append(hashAndValue, GetHashOfNode(*node)...)
			hashAndValue = append(hashAndValue, uint8(node.Type))
			hashAndValue = append(hashAndValue, node.Content...)

			encryption := Encryption(hashAndValue, key)
			lValue := len(hashAndValue)

			msg = make([]byte, 7+len(encryption))

			binary.BigEndian.PutUint32(msg[0:4], id)
			msg[4] = DataReply
			if channelFile {
				msg[4] = ChannelFile
			}

			binary.BigEndian.PutUint16(msg[5:7], uint16(lValue))

			copy(msg[7:], encryption)
			fmt.Println("hash non encrypté : ", GetHashOfNode(*node))
			fmt.Println("value non encrypté : ", node.Content)
		} else {
			if DebugGlobal {
				fmt.Println("node content :", node.Content)
			}
			lValue := len(node.Content)
			msg = make([]byte, 7+32+1+lValue)

			binary.BigEndian.PutUint32(msg[0:4], id)
			msg[4] = DataReply
			if channelFile {
				msg[4] = ChannelFile
			}

			binary.BigEndian.PutUint16(msg[5:7], uint16(32+1+lValue))

			msg[39] = uint8(node.Type)
			copy(msg[7:], GetHashOfNode(*node))
			copy(msg[40:], node.Content)
		}

		return msg
	} else {
		if key != nil && !reply {
			var encrypted []byte
			encrypted = Encryption(hashforRq, key)
			lHash := len(hashforRq)

			msg = make([]byte, 7+len(encrypted))

			binary.BigEndian.PutUint32(msg[0:4], id)
			binary.BigEndian.PutUint16(msg[5:7], uint16(lHash))

			fmt.Println("ENCRYPTABGE GETDATUM DATAREQ")
			copy(msg[7:], encrypted)
		} else {
			msg = make([]byte, 39)

			binary.BigEndian.PutUint32(msg[0:4], id)
			binary.BigEndian.PutUint16(msg[5:7], uint16(32))
			copy(msg[7:], hashforRq)
		}

		if reply {
			msg[4] = uint8(NoDataReply)
		} else if channelFile {
			msg[4] = ChannelFile
		} else {
			msg[4] = uint8(DataRequest)
		}

		return msg
	}
}

func GetDatum2(id uint32, reply bool, accept bool, replyContent []byte, hashforRq []byte, channelFile bool, key *ecdh.PublicKey) []byte {
	var msg []byte
	//fmt.Println("appel GetDatum2")
	if reply && accept {
		if key != nil {
			hash := sha256.Sum256(replyContent)
			hashAndValue := append(hash[:], replyContent...)

			fmt.Println("body avant encryption ", hashAndValue)

			encrypted := Encryption(hashAndValue[:], key)
			lValue := len(hashAndValue)

			msg = make([]byte, 7+len(encrypted))

			binary.BigEndian.PutUint32(msg[0:4], id)
			msg[4] = DataReply
			if channelFile {
				msg[4] = ChannelFile
			}
			binary.BigEndian.PutUint16(msg[5:7], uint16(lValue))
			//fmt.Println("len rplu", lValue+32)

			copy(msg[7:], encrypted)
			fmt.Println("len encryted body", len(encrypted))
			fmt.Println("body après encryption : ", msg[7:])

		} else {
			lValue := len(replyContent)
			msg = make([]byte, 7+32+lValue)

			binary.BigEndian.PutUint32(msg[0:4], id)
			msg[4] = DataReply
			if channelFile {
				msg[4] = ChannelFile
			}

			binary.BigEndian.PutUint16(msg[5:7], uint16(32+lValue))
			//fmt.Println("len rplu", lValue+32)

			hash := sha256.Sum256(replyContent)
			copy(msg[7:], hash[:])
			copy(msg[39:], replyContent)
		}
		//fmt.Println("taille msg ", len(msg))
		return msg
	} else {
		if key != nil && !reply {
			encrypted := Encryption(hashforRq, key)
			lValue := len(hashforRq)

			msg = make([]byte, 7+len(encrypted))

			fmt.Println("avant encrypte hash", hashforRq)

			fmt.Println("ENCRYPTABGE GETDATUM2 DATAREQ")
			binary.BigEndian.PutUint16(msg[5:7], uint16(lValue))

			copy(msg[7:], encrypted)
			fmt.Println("apre decrypte hash", msg[7:])
		} else {
			msg = make([]byte, 39)

			binary.BigEndian.PutUint16(msg[5:7], uint16(32))

			fmt.Println("avant encrypte hash", hashforRq)
			copy(msg[7:], hashforRq)
		}

		binary.BigEndian.PutUint32(msg[0:4], id)

		if reply {
			msg[4] = uint8(NoDataReply)
		} else if channelFile {
			msg[4] = ChannelFile
		} else {
			msg[4] = uint8(DataRequest)
		}
		//fmt.Println("taille msg ", len(msg))

		return msg
	}
}

func GetNatTraversal(id uint32, reply bool, ipv4 bool, ip string, port uint16) []byte {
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
		msg[4] = uint8(NatTraversalRequest2)
	} else {
		msg[4] = uint8(NatTraversalRequest)
	}

	l := len(ipBytes)
	binary.BigEndian.PutUint16(msg[5:7], uint16(l+2))

	copy(msg[7:], ipBytes)
	binary.BigEndian.PutUint16(msg[7+l:7+l+2], port)

	return msg
}

func GetError(id uint32, messageError string) []byte {
	msg := make([]byte, 7+len(messageError))
	binary.BigEndian.PutUint32(msg[0:4], id)
	msg[4] = 129
	binary.BigEndian.PutUint16(msg[5:7], uint16(len(messageError)))
	for i, item := range []byte(messageError) {
		msg[7+i] = item
	}
	return msg

}

func GetSecret(id uint32, reply bool, PublicKeyCrypto *ecdh.PublicKey) []byte {
	PublicKeyCryptoBytes := PublicKeyCrypto.Bytes()
	l := len(PublicKeyCryptoBytes)
	msg := make([]byte, 7+l)

	binary.BigEndian.PutUint32(msg[0:4], id)
	if reply {
		msg[4] = uint8(SecretReply)
	} else {
		msg[4] = uint8(SecretRequest)
	}

	binary.BigEndian.PutUint16(msg[5:7], uint16(l))
	copy(msg[7:], PublicKeyCryptoBytes)

	return SignMessage(msg, PrivateKey)
}

func GetChatMsg(id uint32, chatmsg []byte, cryptoKey *ecdh.PublicKey, privateKey *ecdsa.PrivateKey) []byte {
	sizemsg := 1024 - 64 // 64 pour la signature
	if cryptoKey != nil && len(chatmsg)+12+16 > sizemsg {
		log.Panic("msg too long need : len(msg)<=", sizemsg)
	} else if len(chatmsg) > sizemsg {
		log.Panic("msg too long need : len(msg)<=", sizemsg)
	}

	var msg []byte
	if len(chatmsg) <= sizemsg {
		if cryptoKey != nil {
			msgBytes := Encryption(chatmsg, cryptoKey)
			msg = make([]byte, 7+len(msgBytes))
			binary.BigEndian.PutUint32(msg[0:4], id)

			msg[4] = uint8(ChatRequest)

			binary.BigEndian.PutUint16(msg[5:7], uint16(len(msgBytes)))
			copy(msg[7:], msgBytes)
		} else {
			msg = make([]byte, 7+len(chatmsg))
			binary.BigEndian.PutUint32(msg[0:4], id)

			msg[4] = uint8(ChatRequest)
			binary.BigEndian.PutUint16(msg[5:7], uint16(len(chatmsg)))
			copy(msg[7:], chatmsg)
		}
		return SignMessage(msg, privateKey)
	}

	return nil
}

func GetChannel(id uint32, reply bool, join bool, channel *Channel, privateKey *ecdsa.PrivateKey) []byte {
	msg := make([]byte, 4+1+2+len(channel.Name))

	if reply {
		if join {
			x := 0
			tmp := []string{}
			for _, item := range channel.Peers {
				if item == nil {
					continue
				}
				tmp = append(tmp, item.String())
				x += len(item.String()) + 1
			}

			body := channel.Name
			if len(tmp) > 0 {
				body += "\n" + strings.Join(tmp, "\n")
			}

			msg = make([]byte, 7+len(body))
			binary.BigEndian.PutUint32(msg[0:4], id)

			msg[4] = uint8(ChannelMembers)
			binary.BigEndian.PutUint16(msg[5:7], uint16(len(body)))

			copy(msg[7:], body)
			return SignMessage(msg, privateKey)

		} else {
			binary.BigEndian.PutUint32(msg[0:4], id)
			msg[4] = uint8(ChannelLeave)
			binary.BigEndian.PutUint16(msg[5:7], uint16(len(channel.Name)))
			copy(msg[7:], channel.Name)

			return SignMessage(msg, privateKey)
		}
	} else {
		binary.BigEndian.PutUint32(msg[0:4], id)
		msg[4] = uint8(ChannelCreation)
		binary.BigEndian.PutUint16(msg[5:7], uint16(len(channel.Name)))
		copy(msg[7:], channel.Name)

		return SignMessage(msg, privateKey)
	}
}

func GetChannelMsg(id uint32, chatmsg []byte, channelName string, cryptoKey *ecdh.PublicKey, privateKey *ecdsa.PrivateKey) []byte {
	msgFinal := append([]byte(channelName+"\n"), chatmsg...)

	sizemsg := 1024 - 64 // 64 pour la signature
	if cryptoKey != nil && len(msgFinal)+12+16 > sizemsg {
		log.Panic("msg too long need : len(msg)<=", sizemsg)
	} else if len(msgFinal) > sizemsg {
		log.Panic("msg too long need : len(msg)<=", sizemsg)
	}

	var msg []byte
	if cryptoKey != nil {
		msgBytes := Encryption(msgFinal, cryptoKey)
		msg = make([]byte, 7+len(msgBytes))
		binary.BigEndian.PutUint32(msg[0:4], id)

		msg[4] = uint8(ChannelMessage)

		binary.BigEndian.PutUint16(msg[5:7], uint16(len(msgBytes)))
		copy(msg[7:], msgBytes)
	} else {
		msg = make([]byte, 7+len(msgFinal))
		binary.BigEndian.PutUint32(msg[0:4], id)

		msg[4] = uint8(ChannelMessage)

		binary.BigEndian.PutUint16(msg[5:7], uint16(len(msgFinal)))
		copy(msg[7:], msgFinal)
	}
	return SignMessage(msg, privateKey)
}

func GetChannelFile(id uint32, reply bool, accept bool, node *Node, hashforRq []byte, channelName string, key *ecdh.PublicKey) []byte {
	var body []byte
	var msg []byte

	if reply && accept {
		body = append(GetHashOfNode(*node), uint8(node.Type))
		body = append(body, node.Content...)
	} else {
		body = hashforRq
	}

	lValue := len(body)

	if key != nil {
		body = Encryption(body, key)
	}

	msg = make([]byte, 7+len(body))
	binary.BigEndian.PutUint32(msg[0:4], id)
	msg[4] = uint8(ChannelFile)
	binary.BigEndian.PutUint16(msg[5:7], uint16(lValue+len(channelName)+1))
	copy(msg[7:], (channelName + "\n"))
	copy(msg[7+len(channelName)+1:], body)
	return msg
}

func SignMessage(msg []byte, privateKey *ecdsa.PrivateKey) []byte {
	signature := MessageSignature(privateKey, msg)
	return append(msg, signature...)
}
