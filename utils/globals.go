package utils

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"net"
	"sync"
	"time"
)

type TypeNode byte

const (
	CHUNK        = 0
	DIRECTORY    = 1
	BIG          = 2
	BIGDIRECTORY = 3
)

type typeMessage byte

const (
	Request              = 128
	ReplyError           = 129
	PingRequest          = 0
	PingReply            = 128
	HelloRequest         = 1
	HelloReply           = 130
	RootRequest          = 2
	RootReply            = 131
	DataRequest          = 3
	DataReply            = 132
	NoDataReply          = 133
	NatTraversalRequest  = 4
	NatTraversalRequest2 = 5
	SecretRequest        = 6
	SecretReply          = 134
	ChatRequest          = 7
)

type Node struct {
	Type      TypeNode
	Content   []byte
	Childrens []*Node
}

type NodeWithDepth struct {
	Value Node
	Depth int
	Index int
}

type Directory struct {
	name     []string
	Children []*Node
}

type Peer struct {
	Name         string
	Key          *ecdsa.PublicKey
	CryptoKey    *ecdh.PublicKey
	Adresse      net.Addr
	ExpireTime   time.Time
	Intermediary bool
	Root         *Node
	Chat         []string
	Slidingw     *SlidingW
}

type RequestS struct {
	GetRq  func() []byte
	Rq     []byte
	WaitRp chan *Reply
	Rp     *Reply
	RTT    int
}

type Reply struct {
	Data    []byte
	Timeout bool
	N       int
	Err     error
}

type SlidingW struct {
	BufferToSend  chan *RequestS
	BufferReceive chan *Datagramme
	BufferRp      chan *Datagramme
}

type Datagramme struct {
	Data       []byte
	Size       int
	SenderAddr net.Addr
}

type ConfidentialityKeys struct {
	PrivateKeyCrypto *ecdh.PrivateKey
	PublicKeyCrypto  *ecdh.PublicKey
}

// *** revoir si c'est la bonne manière de remplir le champs pour Hello
const Nbr_extensions = (1 << 1) | (1 << 2)
const ServeurAddress = "https://jch.irif.fr:8443"
const ServerName = "jch.irif.fr"

const RTTi int = 2
const RTTseuil int = 10

var Server *Peer = nil
var AddrServeur net.Addr = nil
var Username string
var Root *Node

var MuPeerC sync.Mutex
var PeersConnected map[string]*Peer = make(map[string]*Peer)
var NameAddrConnect map[string]string = make(map[string]string)

var OkHelloRequestServer chan bool = make(chan bool)
var ChanHelloRequest chan Datagramme = make(chan Datagramme, 1000)
var HelloRpMap map[string]chan *Datagramme = make(map[string]chan *Datagramme)
var MuFS sync.Mutex

//var FenetreSended map[string]chan Datagramme = make(map[string]chan Datagramme)

var CryptoKeys ConfidentialityKeys = SetUpCrypto()

const TestTree = false
const ThreadDebug = false
const DebugGlobal = false

const InteractionTerminal = true

var PrivateKey *ecdsa.PrivateKey = GeneratePrivateKey()
var PublicKey *ecdsa.PublicKey = GetPublicKey(PrivateKey)

var ConnCommu *net.UDPConn = nil

var MSS uint32 = 1      //
var Seuil uint32 = 2000 //
