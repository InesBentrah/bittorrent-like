package utils

import (
	"crypto/ecdsa"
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
	Name       string
	Key        *ecdsa.PublicKey
	Adresse    string
	ExpireTime time.Time
}

const FenetreSize = 4

type Fenetre struct {
	Rindex       int
	Windex       int
	IDWaitRepply []uint32
	chanels      [](chan int)
	mu           sync.Mutex
}

const Nbr_extensions = 0
const ServeurAddress = "https://jch.irif.fr:8443"

const TestTree = false
