package waytest

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"sync"

	"proidentity/remote/internal/vectors"
	"proidentity/remote/link"
	"proidentity/remote/lock"
	"proidentity/remote/papers"
	"proidentity/remote/recording"
	"proidentity/remote/text"
	"proidentity/remote/way"
)

// Recordings is Control's part for recordings, in memory and as small as it can be. The calls and
// their answers are those of first-terminal.md, stage 2.
type Recordings struct {
	s        *Server
	mu       sync.Mutex
	Sessions map[text.ID]text.Signed // each device's own list
	no       int                     // status with which pieces are refused. 0: they aren't
	code     string                  // and why
	pieces   map[text.ID][][]byte
	halves   map[text.ID]text.Random
}

func (s *Server) Recordings() *Recordings {
	return &Recordings{s: s, Sessions: map[text.ID]text.Signed{}, pieces: map[text.ID][][]byte{}, halves: map[text.ID]text.Random{}}
}

// SetFull makes the disk full.
func (r *Recordings) SetFull(full bool) {
	if full {
		r.Refuse(http.StatusInsufficientStorage, papers.CodeFull)
	} else {
		r.Refuse(0, "")
	}
}

// Refuse answers every piece with this. 0: not any more.
func (r *Recordings) Refuse(status int, code string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.no, r.code = status, code
}

// Stored gives the pieces of a recording, to spoil them.
func (r *Recordings) Stored(id text.ID) [][]byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.pieces[id]
}

// Half is the server's half of a recording's key.
func (r *Recordings) Half(id text.ID) text.Random {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.halves[id]
}

// SessionsOf is a device's own signed list.
func (r *Recordings) SessionsOf(device text.ID) text.Signed {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.Sessions[device]
}

// Device adds one that the test has let in itself.
func (r *Recordings) Device(id text.ID, keys text.Pair) {
	r.s.mu.Lock()
	defer r.s.mu.Unlock()
	r.s.keys[id] = keys
}

func refuse(w http.ResponseWriter, status int, code string) {
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(papers.Error{Error: code, Code: code})
}

// Calls adds the calls of a device.
func (r *Recordings) Calls(m *http.ServeMux, who link.Identity) {
	call := func(pattern string, f func(http.ResponseWriter, *http.Request)) {
		m.HandleFunc(pattern, func(w http.ResponseWriter, q *http.Request) {
			r.mu.Lock()
			defer r.mu.Unlock()
			f(w, q)
		})
	}
	read := func(w http.ResponseWriter, q *http.Request, v any) bool {
		err := json.NewDecoder(io.LimitReader(q.Body, 2<<20)).Decode(v)
		if err != nil {
			refuse(w, http.StatusBadRequest, papers.CodeInvalid)
		}
		return err == nil
	}
	r.s.mu.Lock()
	device := r.s.keys[who.ID]
	r.s.mu.Unlock()
	call("POST /v1/agent/recordings", func(w http.ResponseWriter, q *http.Request) {
		var b papers.BeginRecording
		if !read(w, q, &b) {
			return
		}
		h, err := recording.Head(device, b.Piece)
		if err != nil || h.Start == nil || len(b.Half) != 32 {
			refuse(w, http.StatusBadRequest, papers.CodeInvalid)
			return
		}
		if r.no != 0 {
			refuse(w, r.no, r.code)
			return
		}
		if r.pieces[h.Session] == nil {
			r.pieces[h.Session], r.halves[h.Session] = [][]byte{b.Piece}, text.Random(b.Half)
		}
		_ = json.NewEncoder(w).Encode(papers.NextPiece{Next: uint64(len(r.pieces[h.Session]))})
	})
	call("POST /v1/agent/recordings/{session}/{number}", func(w http.ResponseWriter, q *http.Request) {
		id, _ := text.ParseID(q.PathValue("session"))
		b, _ := recording.ReadPiece(q.Body)
		h, err := recording.Head(device, b)
		switch {
		case err != nil || h.Session != id || strconv.FormatUint(h.Number, 10) != q.PathValue("number"):
			refuse(w, http.StatusBadRequest, papers.CodeInvalid)
		case uint64(len(r.pieces[id])) != h.Number:
			refuse(w, http.StatusConflict, papers.CodeOtherPiece)
		case r.no != 0:
			refuse(w, r.no, r.code)
		default:
			r.pieces[id] = append(r.pieces[id], b)
			w.WriteHeader(http.StatusNoContent)
		}
	})
	call("POST /v1/agent/sessions", func(w http.ResponseWriter, q *http.Request) {
		var s text.Signed
		if read(w, q, &s) {
			r.Sessions[who.ID] = s
			w.WriteHeader(http.StatusNoContent)
		}
	})
}

// Recorder is for a device in a test that doesn't look at the recording.
func (s *Server) Recorder(device way.Way, t papers.Ticket) *recording.Writer {
	list := text.RecordingViewers{MainKey: t.MainKey, Server: papers.NewID(), Key: lock.Public(vectors.Must(lock.NewKey()))}
	return vectors.Must(recording.NewWriter(nowhere{}, device.Key, list, t.Signed))
}

type nowhere struct{}

func (nowhere) Begin([]byte, text.Random) error { return nil }
func (nowhere) Piece(uint64, []byte) error      { return nil }

// Direct is a device without a disk: it sends each piece to Control at once.
type Direct struct {
	Control *http.Client
	Session text.ID
}

func (d Direct) Begin(piece []byte, half text.Random) error {
	return Post(d.Control, "/v1/agent/recordings", papers.BeginRecording{Piece: piece, Half: half[:]}, &papers.NextPiece{})
}

func (d Direct) Piece(number uint64, piece []byte) error {
	return Post(d.Control, "/v1/agent/recordings/"+d.Session.String()+"/"+strconv.FormatUint(number, 10), piece, nil)
}

// Post sends a call with JSON, or with the bytes themselves. The error is the code of a no.
func Post(control *http.Client, path string, body, answer any) error {
	in, out := io.Pipe()
	go func() {
		if b, ok := body.([]byte); ok {
			_, _ = out.Write(b)
		} else {
			_ = json.NewEncoder(out).Encode(body)
		}
		out.Close()
	}()
	return result(answer)(control.Post("http://control"+path, "application/json", in))
}

func Get(control *http.Client, path string, answer any) error {
	return result(answer)(control.Get("http://control" + path))
}

func result(answer any) func(*http.Response, error) error {
	return func(r *http.Response, err error) error {
		if err != nil {
			return err
		}
		defer r.Body.Close()
		if r.StatusCode >= 300 {
			var e papers.Error
			_ = json.NewDecoder(r.Body).Decode(&e)
			return errors.New(e.Code)
		}
		if answer == nil {
			return nil
		}
		return json.NewDecoder(r.Body).Decode(answer)
	}
}
