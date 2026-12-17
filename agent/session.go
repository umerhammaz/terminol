package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type ManagedSession struct {
	ID      uint32
	Profile string
	Shell   Shell
	Ring    *RingBuffer

	creditMu   sync.Mutex
	creditCond *sync.Cond
	credit     int64

	closed atomic.Bool
}

type SessionManager struct {
	mu       sync.RWMutex
	sessions map[uint32]*ManagedSession
	nextID   atomic.Uint32

	sinkMu sync.RWMutex
	sink   *PriorityQueue
	onKill func()
}

func NewSessionManager(onKill func()) *SessionManager {
	return &SessionManager{
		sessions: make(map[uint32]*ManagedSession),
		onKill:   onKill,
	}
}

func (m *SessionManager) Attach(q *PriorityQueue) {
	m.sinkMu.Lock()
	m.sink = q
	m.sinkMu.Unlock()

	m.sendStats(q)
	m.mu.RLock()
	defer m.mu.RUnlock()
	for id, s := range m.sessions {
		if snap := s.Ring.Snapshot(); len(snap) > 0 {
			q.Send(Frame{Lane: LanePTY, Session: id, Payload: snap})
		}
	}
}

func (m *SessionManager) Detach(q *PriorityQueue) {
	m.sinkMu.Lock()
	if m.sink == q {
		m.sink = nil
	}
	m.sinkMu.Unlock()
}

func (m *SessionManager) currentSink() *PriorityQueue {
	m.sinkMu.RLock()
	defer m.sinkMu.RUnlock()
	return m.sink
}

func (m *SessionManager) HandleFrame(f Frame, q *PriorityQueue) {
	switch f.Lane {
	case LanePTY:
		m.mu.RLock()
		s := m.sessions[f.Session]
		m.mu.RUnlock()
		if s != nil {
			_, _ = s.Shell.Write(f.Payload)
		}
	case LaneCtrl:
		m.handleCtrl(f.Session, f.Payload, q)
	case LaneFS:
		go m.handleFS(f.Session, f.Payload, q)
	case LaneTunnel:
		go m.handleTunnel(f.Session, f.Payload, q)
	case LaneStats:
		m.sendStats(q)
	}
}

func (m *SessionManager) handleCtrl(sessionID uint32, raw []byte, q *PriorityQueue) {
	var msg struct {
		Op      string `json:"op"`
		Profile string `json:"profile"`
		Cwd     string `json:"cwd"`
		Cols    int    `json:"cols"`
		Rows    int    `json:"rows"`
		Bytes   int64  `json:"bytes"`
	}
	if err := json.Unmarshal(raw, &msg); err != nil {
		return
	}

	switch msg.Op {
	case "spawn":
		cwd := msg.Cwd
		if cwd == "" {
			cwd, _ = os.UserHomeDir()
		}
		sh, err := SpawnShell(msg.Profile, cwd, msg.Cols, msg.Rows)
		if err != nil {
			sendJSON(q, LaneCtrl, sessionID, map[string]any{"op": "error", "error": err.Error()})
			return
		}
		id := m.nextID.Add(1)
		ms := &ManagedSession{
			ID:      id,
			Profile: msg.Profile,
			Shell:   sh,
			Ring:    NewRingBuffer(RingBufferSize),
			credit:  DefaultCredit,
		}
		ms.creditCond = sync.NewCond(&ms.creditMu)
		m.mu.Lock()
		m.sessions[id] = ms
		m.mu.Unlock()

		sendJSON(q, LaneCtrl, id, map[string]any{
			"op":      "spawned",
			"id":      id,
			"pid":     sh.PID(),
			"profile": msg.Profile,
			"cwd":     cwd,
		})
		go m.pumpPTY(ms)

	case "resize":
		m.mu.RLock()
		s := m.sessions[sessionID]
		m.mu.RUnlock()
		if s != nil {
			_ = s.Shell.Resize(msg.Cols, msg.Rows)
		}

	case "credit":
		m.mu.RLock()
		s := m.sessions[sessionID]
		m.mu.RUnlock()
		if s != nil && msg.Bytes > 0 {
			s.creditMu.Lock()
			s.credit += msg.Bytes
			s.creditCond.Signal()
			s.creditMu.Unlock()
		}

	case "close":
		m.CloseSession(sessionID)

	case "kill_agent":
		m.CloseAll()
		if m.onKill != nil {
			m.onKill()
		}
	}
}

func (m *SessionManager) pumpPTY(s *ManagedSession) {
	buf := make([]byte, 16*1024)
	for {
		n, err := s.Shell.Read(buf)
		if n > 0 {
			chunk := make([]byte, n)
			copy(chunk, buf[:n])
			s.Ring.Write(chunk)

			// Credit backpressure pauses PTY reads if the browser falls behind on massive logs.
			if q := m.currentSink(); q != nil {
				s.creditMu.Lock()
				for s.credit <= 0 && !s.closed.Load() && m.currentSink() != nil {
					s.creditCond.Wait()
				}
				s.credit -= int64(n)
				s.creditMu.Unlock()
				if q = m.currentSink(); q != nil {
					q.Send(Frame{Lane: LanePTY, Session: s.ID, Payload: chunk})
				}
			}
		}
		if err != nil {
			break
		}
	}
	m.CloseSession(s.ID)
	if q := m.currentSink(); q != nil {
		sendJSON(q, LaneCtrl, s.ID, map[string]any{"op": "exit", "id": s.ID})
	}
}

func (m *SessionManager) CloseSession(id uint32) {
	m.mu.Lock()
	s := m.sessions[id]
	delete(m.sessions, id)
	m.mu.Unlock()
	if s == nil {
		return
	}
	s.closed.Store(true)
	s.creditMu.Lock()
	s.creditCond.Broadcast()
	s.creditMu.Unlock()
	_ = s.Shell.Close()
}

func (m *SessionManager) CloseAll() {
	m.mu.Lock()
	ids := make([]uint32, 0, len(m.sessions))
	for id := range m.sessions {
		ids = append(ids, id)
	}
	m.mu.Unlock()
	for _, id := range ids {
		m.CloseSession(id)
	}
}

func (m *SessionManager) handleFS(reqID uint32, raw []byte, q *PriorityQueue) {
	var req struct {
		Op      string `json:"op"`
		Path    string `json:"path"`
		Content string `json:"content"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		return
	}
	target := req.Path
	if target == "" {
		target, _ = os.UserHomeDir()
	}
	target = filepath.Clean(target)

	switch req.Op {
	case "list":
		entries, err := os.ReadDir(target)
		if err != nil {
			sendJSON(q, LaneFS, reqID, map[string]any{"op": "error", "error": err.Error()})
			return
		}
		type item struct {
			Name  string `json:"name"`
			IsDir bool   `json:"isDir"`
			Size  int64  `json:"size"`
		}
		items := make([]item, 0, len(entries))
		for _, e := range entries {
			var sz int64
			if info, err := e.Info(); err == nil {
				sz = info.Size()
			}
			items = append(items, item{Name: e.Name(), IsDir: e.IsDir(), Size: sz})
		}
		sendJSON(q, LaneFS, reqID, map[string]any{"op": "list", "path": target, "entries": items})

	case "read":
		data, err := os.ReadFile(target)
		if err != nil {
			sendJSON(q, LaneFS, reqID, map[string]any{"op": "error", "error": err.Error()})
			return
		}
		if len(data) > MaxFramePayload-1024 {
			sendJSON(q, LaneFS, reqID, map[string]any{"op": "error", "error": "file exceeds inline limit"})
			return
		}
		sendJSON(q, LaneFS, reqID, map[string]any{
			"op":      "read",
			"path":    target,
			"content": base64.StdEncoding.EncodeToString(data),
		})

	case "write":
		data, err := base64.StdEncoding.DecodeString(req.Content)
		if err != nil {
			sendJSON(q, LaneFS, reqID, map[string]any{"op": "error", "error": err.Error()})
			return
		}
		if err := os.WriteFile(target, data, 0o644); err != nil {
			sendJSON(q, LaneFS, reqID, map[string]any{"op": "error", "error": err.Error()})
			return
		}
		sendJSON(q, LaneFS, reqID, map[string]any{"op": "written", "path": target, "size": len(data)})
	}
}

// handleTunnel proxies HTTP strictly to 127.0.0.1 to prevent internal-network SSRF.
func (m *SessionManager) handleTunnel(reqID uint32, raw []byte, q *PriorityQueue) {
	var req struct {
		Port    int               `json:"port"`
		Method  string            `json:"method"`
		Path    string            `json:"path"`
		Headers map[string]string `json:"headers"`
		Body    string            `json:"body"`
	}
	if err := json.Unmarshal(raw, &req); err != nil || req.Port < 1 || req.Port > 65535 {
		sendJSON(q, LaneTunnel, reqID, map[string]any{"error": "invalid localhost port"})
		return
	}
	if req.Method == "" {
		req.Method = http.MethodGet
	}
	if !strings.HasPrefix(req.Path, "/") {
		req.Path = "/" + req.Path
	}
	var body io.Reader
	if req.Body != "" {
		if decoded, err := base64.StdEncoding.DecodeString(req.Body); err == nil {
			body = bytes.NewReader(decoded)
		}
	}
	httpReq, err := http.NewRequest(req.Method, fmt.Sprintf("http://127.0.0.1:%d%s", req.Port, req.Path), body)
	if err != nil {
		sendJSON(q, LaneTunnel, reqID, map[string]any{"error": err.Error()})
		return
	}
	for k, v := range req.Headers {
		httpReq.Header.Set(k, v)
	}
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(httpReq)
	if err != nil {
		sendJSON(q, LaneTunnel, reqID, map[string]any{"error": err.Error()})
		return
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, MaxFramePayload-2048))
	sendJSON(q, LaneTunnel, reqID, map[string]any{
		"status":      resp.StatusCode,
		"contentType": resp.Header.Get("Content-Type"),
		"body":        base64.StdEncoding.EncodeToString(respBody),
	})
}

func (m *SessionManager) sendStats(q *PriorityQueue) {
	host, _ := os.Hostname()
	home, _ := os.UserHomeDir()
	m.mu.RLock()
	active := make([]uint32, 0, len(m.sessions))
	for id := range m.sessions {
		active = append(active, id)
	}
	m.mu.RUnlock()

	sendJSON(q, LaneStats, 0, map[string]any{
		"hostname": host,
		"os":       runtime.GOOS,
		"arch":     runtime.GOARCH,
		"home":     home,
		"profiles": AvailableProfiles(),
		"sessions": active,
	})
}

func sendJSON(q *PriorityQueue, lane byte, session uint32, v any) {
	raw, err := json.Marshal(v)
	if err == nil {
		q.Send(Frame{Lane: lane, Session: session, Payload: raw})
	}
}
