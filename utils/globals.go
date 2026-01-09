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
	Adresse      string
	ExpireTime   time.Time
	Intermediary bool
	Root         *Node
	Chat         []string
	Slidingw     *SlidingW
}

type RequestS struct {
	Data   []byte
	WaitRp chan Reply
}

type Reply struct {
	Data    []byte
	Timeout bool
}

type SlidingW struct {
	CWND  uint32
	Seuil uint32
	// les messages à envoyer
	MsgTosend chan (*RequestS)
	MuFS      sync.Mutex
	// tab de requete qui attente la
	FenetreSended []*RequestS
	OkAcks        chan bool

	// fenetre de reception
	FenetreReceive chan ([]byte)
	MuR            sync.Mutex
	RWND           uint32
}

type Datagramme struct {
	Data []byte
	Size int
}

type ConfidentialityKeys struct {
	PrivateKeyCrypto *ecdh.PrivateKey
	PublicKeyCrypto  *ecdh.PublicKey
}

/*
Liste des extensions disponibles :
  - Mise en place de la confidentialité
  - Possibilité de faire l'intermédiaire de la traversé de NAT
*/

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

var MuFS sync.Mutex

//var FenetreSended map[string]chan Datagramme = make(map[string]chan Datagramme)

//var ChListenToWriteHandlerRequest chan Datagramme = make(chan Datagramme, FenetreSize)

var CryptoKeys ConfidentialityKeys = SetUpCrypto()

const TestTree = false
const ThreadDebug = false
const DebugGlobal = false

const InteractionTerminal = true

var PrivateKey *ecdsa.PrivateKey = GeneratePrivateKey()
var PublicKey *ecdsa.PublicKey = GetPublicKey(PrivateKey)

var ConnCommu *net.UDPConn = nil

var MSS uint32 = 1272    // 1272o(un diagramme udp)
var Seuil uint32 = 65536 // 65ko
