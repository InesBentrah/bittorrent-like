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
	ChannelMessage       = 9
	ChannelFile          = 10
	ChannelFileReply     = 135
	DownloadFinished     = 11
	ChannelMembers       = 12
	ChannelLeave         = 13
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
	Peers   []net.Addr
	Chat    []string
}

type Peer struct {
	Name         string
	Key          *ecdsa.PublicKey
	CryptoKey    *ecdh.PublicKey
	OkCrypto     bool
	Adresse      net.Addr
	ExpireTime   time.Time
	Intermediary bool
	Root         *Node
	Chat         []string
	Slidingw     *SlidingW
	OkMessage    bool
	OkChannel    bool
}

type RequestS struct {
	GetRq func() []byte
	Rq    []byte
	Rp    *Reply
	RTT   int
}

type Reply struct {
	Data    []byte
	Timeout bool
	N       int
	Err     error
}

type SlidingW struct {
	Mu            sync.Mutex
	FenetreSended map[string]chan *Reply
	BufferToSend  chan *RequestS
	BufferReceive chan *Datagramme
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
var MyAddr string = nil
var Root *Node = nil
var ChannelTree map[string]*Node = make(map[string]*Node)

var OkIntermediary bool = false
var OkMessage bool = false
var OkConfi bool = false
var OkChannel bool = false

var MuPeerC sync.Mutex
var PeersConnected map[string]*Peer = make(map[string]*Peer)
var NameAddrConnect map[string]string = make(map[string]string)
var Channels []*Channel = nil
var FollowUpDownload map[string]int = make(map[string]int)
var DownloadFollowCount map[string]map[string]bool = make(map[string]map[string]bool)

var ChListenToWriteHandlerRequest chan *Datagramme = make(chan *Datagramme, 1000)

var OkHelloRequestServer chan bool = make(chan bool)
var MuFS sync.Mutex
var FenetreSendedGlobal map[string]chan *Datagramme = make(map[string]chan *Datagramme)

var CryptoKeys ConfidentialityKeys = SetUpCrypto()

const DebugTree = false
const DebugExecution = false
const DebugPeers = false
const DebugChannels = false
const DebugAll = false
const DebugData = false
const DebugThread = false

var PrivateKey *ecdsa.PrivateKey = GeneratePrivateKey()
var PublicKey *ecdsa.PublicKey = GetPublicKey(PrivateKey)

var ConnCommu *net.UDPConn = nil

const CloseBalise string = "\033[0m"             // Balise fin des couleurs
const balisePrintAttente string = "\033[1;4;37m" // Blanc souligné
const baliseError string = "\033[1;31m"          // Texte rouge en gras
const baliseSuccess string = "\033[1;32m"        // Texte vert en gras
const BaliseMyName string = "\033[1;32m"         // Vert en gras
const BalisePeerName string = "\033[1;35m"       // Magenta en gras

var MSS uint32 = 1      //
var Seuil uint32 = 1000 //
