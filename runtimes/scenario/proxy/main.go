// Command proxy is a minimal forward HTTP proxy for the proxy target in ../../run.sh: the
// scenario runs with HTTP_PROXY pointing here, and every request it forwards is printed as
// one "PROXIED <method> <url>" line, so the script can tell the SDK honoured the variable.
//
//	go run ./proxy 127.0.0.1:3128
package main

import (
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
)

func main() {
	addr := "127.0.0.1:3128"
	if len(os.Args) > 1 {
		addr = os.Args[1]
	}
	transport := &http.Transport{Proxy: nil}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !r.URL.IsAbs() {
			http.Error(w, "not a proxy request", http.StatusBadRequest)
			return
		}
		fmt.Printf("PROXIED %s %s\n", r.Method, r.URL.String())
		out := r.Clone(r.Context())
		out.RequestURI = ""
		res, err := transport.RoundTrip(out)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer res.Body.Close()
		for k, vs := range res.Header {
			for _, v := range vs {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(res.StatusCode)
		_, _ = io.Copy(w, res.Body)
	})
	log.Fatal(http.ListenAndServe(addr, handler))
}
