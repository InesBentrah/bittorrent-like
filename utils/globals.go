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
	ChannelCreation      = 8
	ChannelExpulsion     = 9
	ChannelMessage       = 10
	ChannelFile          = 11
	ChannelJoin          = 135
	ChannelLeave         = 136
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

type Channel struct {
	Name    string
	Creator []string
	Peers   []*Peer
	Chat    []string
}

type Peer struct {
	Name           string
	Key            *ecdsa.PublicKey
	CryptoKey      *ecdh.PublicKey
	OkCrypto       bool
	Adresse        string
	ExpireTime     time.Time
	Intermediary   bool
	sendHelloRq    bool
	receiveHelloRq bool
	Root           *Node
	Chat           []string
	OkMessage      bool
	OkChannel      bool
}

type Datagramme struct {
	SenderAddr net.Addr
	Data       []byte
	Size       int
}

type ConfidentialityKeys struct {
	PrivateKeyCrypto *ecdh.PrivateKey
	PublicKeyCrypto  *ecdh.PublicKey
}

const FenetreSize = 16

/*
Liste des extensions disponibles :
  - Mise en place de la confidentialité
  - Possibilité de faire l'intermédiaire de la traversé de NAT
  - Possibilité de parler par messages
  - Possibilité d'être inscrit dans un channel
*/

const ServeurAddress = "https://jch.irif.fr:8443"
const ServerName = "jch.irif.fr"

const RTTi int = 2
const RTTseuil int = 10

var Server *Peer = nil
var AddrServeur net.Addr = nil
var Username string
var Root *Node = nil

var OkIntermediary bool = false
var OkMessage bool = false
var OkConfi bool = false
var OkChannel bool = false

var MuPeerC sync.Mutex
var PeersConnected map[string]*Peer = make(map[string]*Peer)
var NameAddrConnect map[string]string = make(map[string]string)
var Channels []*Channel = nil

var OkHelloRequestServer chan bool = make(chan bool)

var MuFS sync.Mutex
var FenetreSended map[string]chan Datagramme = make(map[string]chan Datagramme)

var ChListenToWriteHandlerRequest chan Datagramme = make(chan Datagramme, FenetreSize)

var CryptoKeys ConfidentialityKeys = SetUpCrypto()

const TestTree = false
const ThreadDebug = false
const DebugGlobal = false

const InteractionTerminal = false

var PrivateKey *ecdsa.PrivateKey = GeneratePrivateKey()
var PublicKey *ecdsa.PublicKey = GetPublicKey(PrivateKey)

var ConnCommu *net.UDPConn = nil
