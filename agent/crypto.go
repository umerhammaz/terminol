package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"

	"golang.org/x/crypto/hkdf"
)

const (
	dirClientToAgent uint32 = 1
	dirAgentToClient uint32 = 2
	nonceSize               = 12
	handshakeDomain         = "webterm-v1"
)

type HandshakeHello struct {
	Type       string `json:"type"`
	ClientPub  string `json:"clientPub"`
	Salt       string `json:"salt"`
}

type HandshakeAck struct {
	Type       string `json:"type"`
	AgentPub   string `json:"agentPub"`
	IdentityPub string `json:"identityPub"`
	Signature  string `json:"signature"`
}

type E2EESession struct {
	rxMu    sync.Mutex
	txMu    sync.Mutex
	rxAEAD  cipher.AEAD
	txAEAD  cipher.AEAD
	rxSeq   uint64
	txSeq   uint64
}

func LoadOrCreateIdentity(configDir string) (ed25519.PrivateKey, error) {
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		return nil, err
	}
	keyPath := filepath.Join(configDir, "device.ed25519")
	if raw, err := os.ReadFile(keyPath); err == nil && len(raw) == ed25519.SeedSize {
		return ed25519.NewKeyFromSeed(raw), nil
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(keyPath, priv.Seed(), 0o600); err != nil {
		return nil, err
	}
	return priv, nil
}

func CompleteHandshake(idPriv ed25519.PrivateKey, hello HandshakeHello) (*E2EESession, HandshakeAck, error) {
	clientPubBytes, err := base64.StdEncoding.DecodeString(hello.ClientPub)
	if err != nil {
		return nil, HandshakeAck{}, err
	}
	salt, err := base64.StdEncoding.DecodeString(hello.Salt)
	if err != nil || len(salt) != 32 {
		return nil, HandshakeAck{}, errors.New("invalid salt")
	}

	curve := ecdh.X25519()
	clientPub, err := curve.NewPublicKey(clientPubBytes)
	if err != nil {
		return nil, HandshakeAck{}, err
	}
	agentPriv, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, HandshakeAck{}, err
	}
	shared, err := agentPriv.ECDH(clientPub)
	if err != nil {
		return nil, HandshakeAck{}, err
	}

	c2aKey, err := deriveAESKey(shared, salt, "webterm-c2a")
	if err != nil {
		return nil, HandshakeAck{}, err
	}
	a2cKey, err := deriveAESKey(shared, salt, "webterm-a2c")
	if err != nil {
		return nil, HandshakeAck{}, err
	}
	rxAEAD, err := newGCM(c2aKey)
	if err != nil {
		return nil, HandshakeAck{}, err
	}
	txAEAD, err := newGCM(a2cKey)
	if err != nil {
		return nil, HandshakeAck{}, err
	}

	agentPubBytes := agentPriv.PublicKey().Bytes()
	transcript := make([]byte, 0, len(handshakeDomain)+len(clientPubBytes)+len(agentPubBytes)+len(salt))
	transcript = append(transcript, []byte(handshakeDomain)...)
	transcript = append(transcript, clientPubBytes...)
	transcript = append(transcript, agentPubBytes...)
	transcript = append(transcript, salt...)

	sig := ed25519.Sign(idPriv, transcript)
	idPub := idPriv.Public().(ed25519.PublicKey)

	return &E2EESession{rxAEAD: rxAEAD, txAEAD: txAEAD}, HandshakeAck{
		Type:        "e2ee_ack",
		AgentPub:    base64.StdEncoding.EncodeToString(agentPubBytes),
		IdentityPub: base64.StdEncoding.EncodeToString(idPub),
		Signature:   base64.StdEncoding.EncodeToString(sig),
	}, nil
}

func (s *E2EESession) Seal(plain []byte) []byte {
	s.txMu.Lock()
	s.txSeq++
	seq := s.txSeq
	s.txMu.Unlock()

	nonce := makeNonce(dirAgentToClient, seq)
	out := make([]byte, nonceSize, nonceSize+len(plain)+s.txAEAD.Overhead())
	copy(out, nonce)
	return s.txAEAD.Seal(out, nonce, plain, nil)
}

func (s *E2EESession) Open(sealed []byte) ([]byte, error) {
	if len(sealed) < nonceSize+s.rxAEAD.Overhead() {
		return nil, errors.New("ciphertext too short")
	}
	nonce := sealed[:nonceSize]
	dir := binary.BigEndian.Uint32(nonce[:4])
	seq := binary.BigEndian.Uint64(nonce[4:12])
	if dir != dirClientToAgent {
		return nil, errors.New("wrong nonce direction")
	}

	s.rxMu.Lock()
	defer s.rxMu.Unlock()
	if seq <= s.rxSeq {
		return nil, errors.New("replayed frame")
	}
	plain, err := s.rxAEAD.Open(nil, nonce, sealed[nonceSize:], nil)
	if err != nil {
		return nil, err
	}
	s.rxSeq = seq
	return plain, nil
}

func deriveAESKey(secret, salt []byte, info string) ([]byte, error) {
	r := hkdf.New(sha256.New, secret, salt, []byte(info))
	key := make([]byte, 32)
	_, err := io.ReadFull(r, key)
	return key, err
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func makeNonce(dir uint32, seq uint64) []byte {
	nonce := make([]byte, nonceSize)
	binary.BigEndian.PutUint32(nonce[:4], dir)
	binary.BigEndian.PutUint64(nonce[4:12], seq)
	return nonce
}
