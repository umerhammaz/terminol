package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/gorilla/websocket"
)

const pairAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"

func main() {
	port := flag.Int("port", 7681, "local 127.0.0.1 WebSocket port")
	allowedOrigin := flag.String("origin", "http://localhost:8080", "comma-separated allowed browser origins")
	relayURL := flag.String("relay", "", "optional wss:// Blind Edge Tower URL for remote teleport")
	flag.Parse()

	cfgDir, _ := os.UserConfigDir()
	idPriv, err := LoadOrCreateIdentity(filepath.Join(cfgDir, "webterm-spy"))
	if err != nil {
		log.Fatalf("identity init failed: %v", err)
	}

	bootToken := randomHex(32)
	pairCode := randomPairCode(6)
	origins := parseOrigins(*allowedOrigin)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	mgr := NewSessionManager(cancel)

	go serveLocalhost(ctx, *port, bootToken, origins, mgr)
	if *relayURL != "" {
		go connectRelayLoop(ctx, *relayURL, pairCode, idPriv, mgr)
	}

	fmt.Printf("Spy ready (Direct Localhost)\n")
	fmt.Printf("  URL:   ws://127.0.0.1:%d/ws\n", *port)
	fmt.Printf("  Token: %s\n", bootToken)
	if *relayURL != "" {
		fmt.Printf("  Relay: %s\n", *relayURL)
		fmt.Printf("  Pair:  %s\n", pairCode)
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	select {
	case <-sigCh:
	case <-ctx.Done():
	}
	mgr.CloseAll()
}

// serveLocalhost enforces the 3-Lock Bouncer: Host, Origin, and per-boot 256-bit token.
func serveLocalhost(ctx context.Context, port int, token string, origins map[string]bool, mgr *SessionManager) {
	expectedHost := fmt.Sprintf("127.0.0.1:%d", port)
	altHost := fmt.Sprintf("localhost:%d", port)

	upgrader := websocket.Upgrader{
		CheckOrigin: func(r *http.Request) bool {
			return origins[r.Header.Get("Origin")]
		},
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/ws", func(w http.ResponseWriter, r *http.Request) {
		if r.Host != expectedHost && r.Host != altHost {
			http.Error(w, "forbidden host", http.StatusForbidden)
			return
		}
		got := r.URL.Query().Get("token")
		if subtle.ConstantTimeCompare([]byte(got), []byte(token)) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		serveConn(conn, nil, mgr)
	})

	srv := &http.Server{Addr: expectedHost, Handler: mux}
	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("localhost listener failed: %v", err)
	}
}

func connectRelayLoop(ctx context.Context, baseURL, pairCode string, idPriv ed25519.PrivateKey, mgr *SessionManager) {
	backoff := 500 * time.Millisecond
	for {
		if ctx.Err() != nil {
			return
		}
		u, err := url.Parse(baseURL)
		if err != nil {
			log.Printf("invalid relay URL: %v", err)
			return
		}
		q := u.Query()
		q.Set("role", "agent")
		q.Set("code", pairCode)
		u.RawQuery = q.Encode()

		conn, _, err := websocket.DefaultDialer.DialContext(ctx, u.String(), nil)
		if err != nil {
			sleepWithJitter(ctx, backoff)
			backoff = min(backoff*2, 30*time.Second)
			continue
		}
		backoff = 500 * time.Millisecond
		handleRelaySession(conn, idPriv, mgr)
	}
}

func handleRelaySession(conn *websocket.Conn, idPriv ed25519.PrivateKey, mgr *SessionManager) {
	defer conn.Close()
	for {
		msgType, raw, err := conn.ReadMessage()
		if err != nil {
			return
		}
		if msgType != websocket.TextMessage {
			continue
		}
		var hello HandshakeHello
		if err := json.Unmarshal(raw, &hello); err != nil || hello.Type != "e2ee_hello" {
			continue
		}
		e2ee, ack, err := CompleteHandshake(idPriv, hello)
		if err != nil {
			return
		}
		ackBytes, _ := json.Marshal(ack)
		if err := conn.WriteMessage(websocket.TextMessage, ackBytes); err != nil {
			return
		}
		serveConn(conn, e2ee, mgr)
		return
	}
}

func serveConn(conn *websocket.Conn, e2ee *E2EESession, mgr *SessionManager) {
	defer conn.Close()
	pq := NewPriorityQueue()
	mgr.Attach(pq)
	defer func() {
		mgr.Detach(pq)
		pq.Close()
	}()

	go func() {
		for {
			f, ok := pq.Next()
			if !ok {
				return
			}
			payload := EncodeFrame(f)
			if e2ee != nil {
				payload = e2ee.Seal(payload)
			}
			if err := conn.WriteMessage(websocket.BinaryMessage, payload); err != nil {
				pq.Close()
				return
			}
		}
	}()

	for {
		msgType, raw, err := conn.ReadMessage()
		if err != nil {
			return
		}
		if msgType != websocket.BinaryMessage {
			continue
		}
		if e2ee != nil {
			raw, err = e2ee.Open(raw)
			if err != nil {
				return
			}
		}
		f, err := DecodeFrame(raw)
		if err != nil {
			continue
		}
		mgr.HandleFrame(f, pq)
	}
}

func parseOrigins(csv string) map[string]bool {
	out := make(map[string]bool)
	for _, part := range strings.Split(csv, ",") {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			out[trimmed] = true
		}
	}
	return out
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func randomPairCode(length int) string {
	out := make([]byte, length)
	maxIdx := big.NewInt(int64(len(pairAlphabet)))
	for i := range out {
		n, _ := rand.Int(rand.Reader, maxIdx)
		out[i] = pairAlphabet[n.Int64()]
	}
	return string(out)
}

func sleepWithJitter(ctx context.Context, d time.Duration) {
	n, _ := rand.Int(rand.Reader, big.NewInt(250))
	t := time.NewTimer(d + time.Duration(n.Int64())*time.Millisecond)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}
