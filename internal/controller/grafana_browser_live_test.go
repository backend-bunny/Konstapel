//go:build live

package controller

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/websocket"
)

// cdpPage drives one page of a headless Chromium through the Chrome DevTools
// Protocol. It implements only what the dashboard smoke check needs: navigate,
// evaluate an expression and capture a screenshot.
type cdpPage struct {
	conn *websocket.Conn
	mu   sync.Mutex
	next int
	// requests are the page's network requests seen while Network is enabled.
	requests []cdpRequest
}

type cdpRequest struct{ URL, Body string }

// newCDPPage opens a blank page of the browser whose DevTools endpoint is addr.
func newCDPPage(addr string, width, height int) (*cdpPage, error) {
	req, _ := http.NewRequest(http.MethodPut, "http://"+addr+"/json/new?about:blank", nil)
	resp, err := (&http.Client{Timeout: 20 * time.Second}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	var target struct {
		WS string `json:"webSocketDebuggerUrl"`
	}
	if err := json.Unmarshal(b, &target); err != nil || target.WS == "" {
		return nil, fmt.Errorf("DevTools target: %v %s", err, b)
	}
	// Chromium names the endpoint by the address it listens on; use the one the
	// caller reached.
	wsURL := "ws://" + addr + target.WS[strings.Index(target.WS[len("ws://"):], "/")+len("ws://"):]
	conn, err := websocket.Dial(wsURL, "", "http://"+addr)
	if err != nil {
		return nil, err
	}
	conn.MaxPayloadBytes = 64 << 20
	p := &cdpPage{conn: conn}
	if _, err := p.call("Network.enable", map[string]any{}); err != nil {
		return nil, err
	}
	if _, err := p.call("Emulation.setDeviceMetricsOverride", map[string]any{"width": width, "height": height, "deviceScaleFactor": 1, "mobile": false}); err != nil {
		return nil, err
	}
	return p, nil
}

// sleep waits d in the page, so that events keep arriving.
func (p *cdpPage) sleep(d time.Duration) {
	_, _ = p.eval(fmt.Sprintf("new Promise(r => setTimeout(r, %d))", d.Milliseconds()))
}

func (p *cdpPage) close() { _ = p.conn.Close() }

// call sends one command and waits for its response; events are skipped.
func (p *cdpPage) call(method string, params map[string]any) (json.RawMessage, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.next++
	id := p.next
	if err := websocket.JSON.Send(p.conn, map[string]any{"id": id, "method": method, "params": params}); err != nil {
		return nil, err
	}
	for {
		_ = p.conn.SetReadDeadline(time.Now().Add(60 * time.Second))
		var msg struct {
			ID     int    `json:"id"`
			Method string `json:"method"`
			Params struct {
				Request struct {
					URL      string `json:"url"`
					PostData string `json:"postData"`
				} `json:"request"`
			} `json:"params"`
			Result json.RawMessage `json:"result"`
			Error  *struct {
				Message string `json:"message"`
			} `json:"error"`
		}
		if err := websocket.JSON.Receive(p.conn, &msg); err != nil {
			return nil, err
		}
		if msg.Method == "Network.requestWillBeSent" {
			p.requests = append(p.requests, cdpRequest{URL: msg.Params.Request.URL, Body: msg.Params.Request.PostData})
		}
		if msg.ID != id {
			continue
		}
		if msg.Error != nil {
			return nil, fmt.Errorf("%s: %s", method, msg.Error.Message)
		}
		return msg.Result, nil
	}
}

func (p *cdpPage) navigate(url string) error {
	res, err := p.call("Page.navigate", map[string]any{"url": url})
	if err != nil {
		return err
	}
	var r struct {
		ErrorText string `json:"errorText"`
	}
	if json.Unmarshal(res, &r) == nil && r.ErrorText != "" {
		return fmt.Errorf("navigate %s: %s", url, r.ErrorText)
	}
	return nil
}

// eval returns the JSON value of a JavaScript expression.
func (p *cdpPage) eval(expr string) (json.RawMessage, error) {
	res, err := p.call("Runtime.evaluate", map[string]any{"expression": expr, "returnByValue": true, "awaitPromise": true})
	if err != nil {
		return nil, err
	}
	var r struct {
		Result    struct{ Value json.RawMessage } `json:"result"`
		Exception *struct {
			Text string `json:"text"`
		} `json:"exceptionDetails"`
	}
	if err := json.Unmarshal(res, &r); err != nil {
		return nil, err
	}
	if r.Exception != nil {
		return nil, fmt.Errorf("evaluate: %s", r.Exception.Text)
	}
	return r.Result.Value, nil
}

func (p *cdpPage) screenshot() ([]byte, error) {
	res, err := p.call("Page.captureScreenshot", map[string]any{"format": "png", "captureBeyondViewport": true})
	if err != nil {
		return nil, err
	}
	var r struct {
		Data string `json:"data"`
	}
	if err := json.Unmarshal(res, &r); err != nil {
		return nil, err
	}
	return base64.StdEncoding.DecodeString(r.Data)
}
