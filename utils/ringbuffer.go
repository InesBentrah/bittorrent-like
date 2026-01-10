package utils

import "sync"

// un lecteur
// un ecrivain

type Ringbuffer struct {
	MuT    sync.Mutex
	Tab    []*RequestS
	IndexR int
	IndexW int
	MuC    sync.Mutex
	Count  int

	MuS    sync.Mutex
	SCount int

	Size int

	OkRead  chan bool
	OkWrite chan bool
}

func CreateRingBuffer(size int) *Ringbuffer {
	return &Ringbuffer{
		Tab:     make([]*RequestS, size),
		IndexR:  0,
		IndexW:  0,
		Count:   0,
		SCount:  size,
		Size:    size,
		OkRead:  make(chan bool),
		OkWrite: make(chan bool),
	}
}

func WaitForWrite(buffer *Ringbuffer) {
	buffer.MuS.Lock()
	if buffer.SCount == 0 {
		buffer.MuS.Unlock()
		<-buffer.OkWrite
	}
	buffer.SCount--
	buffer.MuS.Unlock()

}

func EndWrite(buffer *Ringbuffer) {
	buffer.MuC.Lock()
	buffer.Count++
	if buffer.Count == 1 {
		buffer.OkRead <- true
		return
	}
	buffer.MuC.Unlock()
}

func EndRead(buffer *Ringbuffer) {
	buffer.MuS.Lock()
	buffer.SCount++
	if buffer.SCount == 1 {
		buffer.OkWrite <- true
		return
	}
	buffer.MuS.Unlock()
}

func WaitForRead(buffer *Ringbuffer) {
	buffer.MuC.Lock()
	if buffer.Count == 0 {
		buffer.MuC.Unlock()
		<-buffer.OkRead
		// j'ai le cle MuC.Lock
	}
	buffer.Count--
	buffer.MuC.Unlock()
}
func WriteInRingBuffer(buffer *Ringbuffer, rq *RequestS) {
	WaitForWrite(buffer)
	buffer.MuT.Lock()
	buffer.Tab[buffer.IndexW] = rq
	buffer.IndexW = (buffer.IndexW + 1) % buffer.Size
	buffer.MuT.Unlock()
	EndWrite(buffer)

}

func ReadFromRingBuffer(buffer *Ringbuffer) *RequestS {
	WaitForRead(buffer)
	buffer.MuT.Lock()
	r := buffer.Tab[buffer.IndexR]
	if r.Rp != nil {
		buffer.Tab[buffer.IndexR] = nil
		buffer.IndexR = (buffer.IndexR + 1) % buffer.Size
		buffer.MuT.Unlock()
		EndRead(buffer)
		return r
	} else {
		buffer.MuT.Unlock()
		EndRead(buffer)
		return nil
	}
}

func PeekRangeRingBuffer(buffer *Ringbuffer, size int) (int, []*RequestS) {

	var r []*RequestS
	buffer.MuT.Lock()
	if buffer.IndexW-buffer.IndexR >= size {
		r = buffer.Tab[buffer.IndexR : buffer.IndexR+size]
	} else {
		r = buffer.Tab[buffer.IndexR:buffer.IndexW]
	}
	buffer.MuT.Unlock()
	return len(r), r
}
