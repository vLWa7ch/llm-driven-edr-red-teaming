// Package pipeline buffers events to disk and batches them to the backend.
package pipeline

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/x-edr/agent/agent/internal/collect"
)

const (
	bufferFile   = "/var/lib/x-edr/buffer.jsonl"
	maxBufEvents = 4000
	batchSize    = 200
	flushInterval = 5 * time.Second
)

// Pipeline reads events from the collector channel, appends them to a local
// buffer file, and periodically flushes batches to the backend ingest API.
type Pipeline struct {
	token   string
	baseURL string
	client  *http.Client

	mu      sync.Mutex
	buf     []collect.Event
	evCh    <-chan collect.Event

	wg     sync.WaitGroup
}

// New creates a Pipeline. token is the Bearer token; baseURL is the X-EDR
// brain URL (e.g. "https://brain.x-edr.internal").
func New(evCh <-chan collect.Event, token, baseURL string) *Pipeline {
	return &Pipeline{
		token:   token,
		baseURL: baseURL,
		client:  &http.Client{Timeout: 15 * time.Second},
		evCh:    evCh,
	}
}

// Start begins consuming from evCh and flushing on a timer. Blocks until ctx
// is cancelled, then drains and flushes the remaining buffer.
func (p *Pipeline) Start(ctx context.Context) {
	// Load any events left from the previous session.
	p.loadBuffer()

	ticker := time.NewTicker(flushInterval)
	defer ticker.Stop()

	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		for {
			select {
			case ev, ok := <-p.evCh:
				if !ok {
					return
				}
				p.enqueue(ev)
			case <-ticker.C:
				p.flush(ctx)
			case <-ctx.Done():
				p.flush(context.Background())
				return
			}
		}
	}()
}

// Wait blocks until the pipeline goroutine exits.
func (p *Pipeline) Wait() { p.wg.Wait() }

func (p *Pipeline) enqueue(ev collect.Event) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.buf) >= maxBufEvents {
		// Drop oldest to protect memory — same semantics as Aven's offline queue.
		p.buf = p.buf[1:]
	}
	p.buf = append(p.buf, ev)
	p.persistTail(ev)
}

func (p *Pipeline) flush(ctx context.Context) {
	p.mu.Lock()
	if len(p.buf) == 0 {
		p.mu.Unlock()
		return
	}
	batch := make([]collect.Event, len(p.buf))
	copy(batch, p.buf)
	p.mu.Unlock()

	sent := 0
	for sent < len(batch) {
		end := sent + batchSize
		if end > len(batch) {
			end = len(batch)
		}
		if err := p.post(ctx, batch[sent:end]); err != nil {
			log.Printf("pipeline: flush: %v", err)
			break
		}
		sent = end
	}

	if sent > 0 {
		p.mu.Lock()
		if sent >= len(p.buf) {
			p.buf = p.buf[:0]
			os.WriteFile(bufferFile, nil, 0600)
		} else {
			p.buf = p.buf[sent:]
			p.rewriteBuffer()
		}
		p.mu.Unlock()
	}
}

func (p *Pipeline) post(ctx context.Context, events []collect.Event) error {
	body, err := json.Marshal(map[string]any{"events": events})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, "POST",
		p.baseURL+"/v1/ingest", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+p.token)

	resp, err := p.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return fmt.Errorf("ingest returned %d", resp.StatusCode)
	}
	return nil
}

// persistTail appends one event to the buffer file (best-effort).
func (p *Pipeline) persistTail(ev collect.Event) {
	b, err := json.Marshal(ev)
	if err != nil {
		return
	}
	b = append(b, '\n')
	f, err := os.OpenFile(bufferFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return
	}
	defer f.Close()
	f.Write(b)
}

// loadBuffer reads leftover events from the buffer file into memory.
func (p *Pipeline) loadBuffer() {
	data, err := os.ReadFile(bufferFile)
	if err != nil {
		return
	}
	for _, line := range bytes.Split(data, []byte{'\n'}) {
		if len(line) == 0 {
			continue
		}
		var ev collect.Event
		if err := json.Unmarshal(line, &ev); err == nil {
			p.buf = append(p.buf, ev)
		}
	}
	if len(p.buf) > 0 {
		log.Printf("pipeline: loaded %d buffered events from disk", len(p.buf))
	}
}

// rewriteBuffer overwrites the buffer file with current in-memory events.
func (p *Pipeline) rewriteBuffer() {
	var out bytes.Buffer
	for _, ev := range p.buf {
		b, err := json.Marshal(ev)
		if err != nil {
			continue
		}
		out.Write(b)
		out.WriteByte('\n')
	}
	os.WriteFile(bufferFile, out.Bytes(), 0600)
}
