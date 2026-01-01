package utils

import (
	"crypto/ecdh"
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
	SecretReply          = 7
)

type Node struct {
	Type    ty
	Content []byte
}

type Peer struct {
	Name           string
	Key            *ecdsa.PublicKey
	CryptoKey      *ecdh.PublicKey
	Adresse        string
	ExpireTime     time.Time
	Intermediaire  bool
	sendHelloRq    bool
	receiveHelloRq bool
	Secret         []byte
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

type ConfidentialityKeys struct {
	PrivateKeyCrypto *ecdh.PrivateKey
	PublicKeyCrypto  *ecdh.PublicKey
}

const FenetreSize = 16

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
const RTTseuil int = 30

var Server *Peer = nil
var AddrServeur net.Addr = nil
var Username string
var Root Node

var PeersConnected map[string]Peer = make(map[string]Peer)
var NameAddrConnect map[string]string = make(map[string]string)

var MuPWC sync.Mutex
var MuPeerC sync.Mutex

var PeersWaitToConnect map[string]chan bool = make(map[string]chan bool)
var PeersMaintainConnection map[string]time.Time = make(map[string]time.Time)

var FenetreSended map[string]chan Datagramme = make(map[string]chan Datagramme)
var FenetreReceive chan Datagramme = make(chan Datagramme, FenetreSize)

var ChWriteToControl chan PaquetWToC = make(chan PaquetWToC, FenetreSize)
var ChListenToControl chan Datagramme = make(chan Datagramme, FenetreSize)
var ChListenToWriteHandlerRequest chan Datagramme = make(chan Datagramme, FenetreSize)
var ChDeleteRq chan string = make(chan string, 10)

var CryptoKeys ConfidentialityKeys = SetUpCrypto()

const TestTree = false
const ThreadDebug = false
const Debug = false

const InteractionTerminal = true
