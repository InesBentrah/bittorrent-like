package utils

import (
	"crypto/ecdsa"
	"net"
	"sync"
	"time"
)

type ty int

const (
	CHUNK        = 0
	DIRECTORY    = 1
	BIG          = 2
	BIGDIRECTORY = 3
)

type typeMessage int

const (
	Request             = 128
	ReplyError          = 129
	PingRequest         = 0
	PingReply           = 128
	HelloRequest        = 1
	HelloReply          = 130
	RootRequest         = 2
	RootReply           = 131
	DataRequest         = 3
	DataReply           = 132
	NoDataReply         = 133
	NatTraversalRequest = 4
	NatTraversalReply   = 5
)

type Node struct {
	Type    ty
	Content []byte
}

type Peer struct {
	Name           string
	Key            *ecdsa.PublicKey
	Adresse        string
	ExpireTime     time.Time
	sendHelloRq    bool
	receiveHelloRq bool
}

type Datagramme struct {
	SenderAddr net.Addr
	Data       []byte
	Size       int
}

type PaquetWToC struct {
	Idrq     uint32
	DestAddr string
	Oksend   chan bool
}

const FenetreSize = 4

const Nbr_extensions = 0
const ServeurAddress = "https://jch.irif.fr:8443"
const ServerName = "jch.irif.fr"

const RTTi int = 2
const RTTseuil int = 30

var muPeerC sync.Mutex
var PeersConnected map[string]Peer = make(map[string]Peer)
var NameAddrConnect map[string]string = make(map[string]string)

const TestTree = false
const Debug = true
