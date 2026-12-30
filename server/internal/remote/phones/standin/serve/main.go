//go:build softkey && lab

// serve is the stand-in for ProIdentity as a program, for test machines, with phones made of
// software. A server built with the tag lab asks it instead of ProIdentity if the file that serve
// writes lies in Control's state folder as "proidentity-standin". For signing in, codes and alerts it also needs
// PROIDENTITY_PUSH_BASE_URL (https, or an address of the same machine) and PROIDENTITY_PUSH_STANDIN, the name of that file.
//
//	go run -tags lab,softkey ./internal/remote/phones/standin/serve -listen :9898 -url http://ADDRESS:9898 -file standin.json
//
// Then, as the hands of the people:
//
//	curl -X POST 'ADDRESS:9898/hand/phone?email=anna@example.com'                 gives her a phone, or one more, and says its code
//	curl 'ADDRESS:9898/hand/open?email=anna@example.com'                          what stands on her phone
//	curl -X POST 'ADDRESS:9898/hand/answer?email=anna@example.com&say=approved'   or say=denied, with phone=1 on her second one
//	curl -X POST 'ADDRESS:9898/hand/revoke?email=anna@example.com'                the phone is gone at ProIdentity
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"strconv"
	"sync"

	"proidentity/internal/remote/phones/standin"
)

func main() {
	listen, url, file := flag.String("listen", "127.0.0.1:9898", ""), flag.String("url", "http://127.0.0.1:9898", "how the server reaches it"), flag.String("file", "standin.json", "for the server")
	flag.Parse()
	s := standin.Make()
	s.URL, s.Rights = *url, append(s.Rights, "notifications")
	b, err := json.Marshal(standin.File{URL: s.URL, Roots: s.Roots})
	if err == nil {
		err = os.WriteFile(*file, b, 0o600)
	}
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("API key for the panel:", s.Key)
	var mu sync.Mutex
	phones := map[string][]*standin.Phone{}
	http.Handle("/api/", s)
	http.HandleFunc("/hand/{do}", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		email, do := r.FormValue("email"), r.PathValue("do")
		user := "user-of-" + email
		if do == "phone" {
			s.Person(user, email)
			p := s.Phone(user)
			phones[email] = append(phones[email], p)
			fmt.Fprintln(w, p.Code())
			return
		}
		id, title, fields := s.Open(user)
		if do == "open" {
			fmt.Fprintln(w, title)
			for _, f := range fields {
				fmt.Fprintf(w, "  %-14s %s\n", f.Label, f.Value)
			}
			return
		}
		n, _ := strconv.Atoi(r.FormValue("phone"))
		say := r.FormValue("say")
		switch {
		case n < 0 || n >= len(phones[email]):
			http.Error(w, "no such phone", http.StatusNotFound)
		case do == "revoke":
			s.Revoke(phones[email][n])
		case do == "answer" && id != "" && (say == "approved" || say == "denied"):
			s.Answer(id, phones[email][n], say)
		default:
			http.Error(w, "nothing is open on this phone, or say=approved or denied is missing", http.StatusNotFound)
		}
	})
	log.Fatal(http.ListenAndServe(*listen, nil))
}
