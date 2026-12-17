package main

import (
	"encoding/binary"
	"errors"
	"sync"
)

const (
	LanePTY    byte = 0x01
	LaneCtrl   byte = 0x02
	LaneFS     byte = 0x03
	LaneTunnel byte = 0x04
	LaneStats  byte = 0x05

	FrameHeaderSize = 5
	DefaultCredit   = 64 * 1024
	RingBufferSize  = 2 * 1024 * 1024
	MaxFramePayload = 512 * 1024
)

type Frame struct {
	Lane    byte
	Session uint32
	Payload []byte
}

func EncodeFrame(f Frame) []byte {
	buf := make([]byte, FrameHeaderSize+len(f.Payload))
	buf[0] = f.Lane
	binary.BigEndian.PutUint32(buf[1:5], f.Session)
	copy(buf[5:], f.Payload)
	return buf
}

func DecodeFrame(raw []byte) (Frame, error) {
	if len(raw) < FrameHeaderSize || len(raw)-FrameHeaderSize > MaxFramePayload {
		return Frame{}, errors.New("invalid frame size")
	}
	return Frame{
		Lane:    raw[0],
		Session: binary.BigEndian.Uint32(raw[1:5]),
		Payload: raw[5:],
	}, nil
}

type PriorityQueue struct {
	vip    chan Frame
	bulk   chan Frame
	closed chan struct{}
	once   sync.Once
}

func NewPriorityQueue() *PriorityQueue {
	return &PriorityQueue{
		vip:    make(chan Frame, 256),
		bulk:   make(chan Frame, 128),
		closed: make(chan struct{}),
	}
}

func (q *PriorityQueue) Send(f Frame) bool {
	target := q.bulk
	if f.Lane == LanePTY || f.Lane == LaneCtrl {
		target = q.vip
	}
	select {
	case <-q.closed:
		return false
	case target <- f:
		return true
	}
}

// Next always drains VIP typing/control frames before bulk file or tunnel frames.
func (q *PriorityQueue) Next() (Frame, bool) {
	select {
	case f := <-q.vip:
		return f, true
	case <-q.closed:
		return Frame{}, false
	default:
	}
	select {
	case f := <-q.vip:
		return f, true
	case f := <-q.bulk:
		return f, true
	case <-q.closed:
		return Frame{}, false
	}
}

func (q *PriorityQueue) Close() {
	q.once.Do(func() { close(q.closed) })
}

type RingBuffer struct {
	mu    sync.Mutex
	buf   []byte
	write int
	full  bool
}

func NewRingBuffer(size int) *RingBuffer {
	return &RingBuffer{buf: make([]byte, size)}
}

func (r *RingBuffer) Write(p []byte) {
	if len(p) == 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	n := len(r.buf)
	if len(p) >= n {
		copy(r.buf, p[len(p)-n:])
		r.write = 0
		r.full = true
		return
	}
	first := copy(r.buf[r.write:], p)
	if first < len(p) {
		copy(r.buf, p[first:])
	}
	r.write = (r.write + len(p)) % n
	if !r.full && first < len(p) {
		r.full = true
	}
}

func (r *RingBuffer) Snapshot() []byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.full {
		out := make([]byte, r.write)
		copy(out, r.buf[:r.write])
		return out
	}
	n := len(r.buf)
	out := make([]byte, n)
	tail := copy(out, r.buf[r.write:])
	copy(out[tail:], r.buf[:r.write])
	return out
}
