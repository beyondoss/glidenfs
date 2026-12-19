// Isolated one-writer MinIO test adapter. Never run on a real bucket.
// The scratch store has no other writer. Keep HEAD and DELETE under the
// same lock as all changes, including multipart uploads.
package main

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

func main() {
	if len(os.Args) != 2 {
		log.Fatal("expected local fixture port")
	}
	port, err := strconv.Atoi(os.Args[1])
	if err != nil || port < 30000 || port > 60000 {
		log.Fatal("invalid fixture port")
	}
	origin := &url.URL{Scheme: "http", Host: fmt.Sprintf("127.0.0.1:%d", port)}
	secret := os.Getenv("FIXTURE_SECRET")
	if len(secret) != 48 || strings.Trim(secret, "0123456789abcdef") != "" {
		log.Fatal("missing synthetic fixture identity")
	}
	proxy := httputil.NewSingleHostReverseProxy(origin)
	transport := &http.Transport{ResponseHeaderTimeout: 30 * time.Second}
	proxy.Transport = transport
	addr, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		log.Fatal(err)
	}
	guest := os.Getenv("FIXTURE_GUEST") == "remount"
	if guest {
		// Isolate each test request to MinIO. Guest-side HTTP reuse remains
		// independent, as do all conditional checks and response statuses.
		transport.DisableKeepAlives = true
		proxy.ModifyResponse = func(r *http.Response) error {
			if r.StatusCode >= 500 {
				log.Printf("upstream failure HTTP %d", r.StatusCode)
			}
			if r.Request.Method == http.MethodPut {
				log.Printf("PUT upstream HTTP %d", r.StatusCode)
			}
			return nil
		}
	}
	var serial sync.Mutex
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// QEMU forwards only this synthetic S3 endpoint. Keep Host intact for SigV4.
		validHost := r.Host == addr.Addr().String() || (guest && r.Host == "10.0.2.100:9000")
		if !validHost || (r.URL.Path != "/fixture" && !strings.HasPrefix(r.URL.Path, "/fixture/")) {
			w.WriteHeader(400)
			return
		}
		if guest && r.Method == http.MethodPut {
			log.Print("PUT arrived")
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			serial.Lock()
			defer serial.Unlock()
			if guest {
				log.Printf("mutation %s", r.Method)
			}
		}
		if r.Method == http.MethodDelete && len(r.Header.Values("If-Match")) != 0 {
			match := r.Header.Get("If-Match")
			if len(r.Header.Values("If-Match")) != 1 || match == "" || strings.Contains(r.URL.Path+"/", "/./") || strings.Contains(r.URL.Path+"/", "/../") || r.URL.RawQuery != "" {
				w.WriteHeader(400)
				return
			}
			// The synthetic identity travels through stdin. Do not reuse the
			// caller's signature for a different operation.
			fetch := exec.CommandContext(r.Context(), "/usr/bin/curl", "-q", "--noproxy", "*", "--max-time", "5", "--silent", "--show-error", "--head", "--globoff",
				"--aws-sigv4", "aws:amz:us-east-1:s3", "--config", "-", "--output", "/dev/null", "--write-out", "%{http_code} %header{etag}", origin.String()+r.URL.EscapedPath())
			fetch.Stdin = strings.NewReader("user = \"fixture:" + secret + "\"\n")
			fetch.Env = []string{"PATH=/usr/bin:/bin"}
			fetch.Stderr = os.Stderr
			answer, err := fetch.Output()
			status, etag, ok := strings.Cut(string(answer), " ")
			if err == nil && ok && status == "404" {
				// While the lock excludes writers a repeated DELETE of a
				// missing object cannot affect a newly created object.
				log.Print("absent forwarded")
				proxy.ServeHTTP(w, r)
				return
			}
			if err != nil || !ok || status != "200" || len(etag) < 3 || !strings.HasPrefix(etag, "\"") || !strings.HasSuffix(etag, "\"") || strings.Contains(etag, ",") {
				log.Printf("conditional check failed, HEAD status=%q, ETag length=%d, error=%v", status, len(etag), err)
				w.WriteHeader(502)
				return
			}
			if match != etag {
				log.Print("stale rejected")
				w.Header().Set("Content-Type", "application/xml")
				w.WriteHeader(412)
				fmt.Fprint(w, "<Error><Code>PreconditionFailed</Code><Message>ETag changed</Message></Error>")
				return
			}
			log.Print("matching forwarded")
		}
		proxy.ServeHTTP(w, r)
	})
	fmt.Println("http://" + addr.Addr().String())
	srv := http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 45 * time.Second, WriteTimeout: 45 * time.Second}
	if guest {
		// The guestfwd relay can delay EOF. Let the client retire an idle
		// socket first. The storage guest itself lives at most eight minutes.
		srv.IdleTimeout = 9 * time.Minute
	}
	if guest && os.Getenv("FIXTURE_CLOSE") == "1" {
		log.Print("Diagnostic: guest HTTP keep-alive disabled")
		srv.SetKeepAlivesEnabled(false)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- srv.Serve(addr) }()
	select {
	case err := <-done:
		log.Fatal(err)
	case <-ctx.Done():
	}
	stop, release := context.WithTimeout(context.Background(), 10*time.Second)
	defer release()
	if err := srv.Shutdown(stop); err != nil {
		log.Fatal(err)
	}
	if err := <-done; err != http.ErrServerClosed {
		log.Fatal(err)
	}
	transport.CloseIdleConnections()
	log.Print("adapter stopped")
}
