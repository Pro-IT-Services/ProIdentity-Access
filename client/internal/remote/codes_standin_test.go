package remote

import (
	"net/http"
	"slices"
	"strings"

	"proidentity/remote/access"
	"proidentity/remote/papers"
	"proidentity/remote/text"
)

// What the stand-in knows of the 6-digit codes: those of the right phone begin with a 9 and count once.
type codes struct {
	used    map[string]bool
	looked  int
	changed bool // the person has another phone, and nobody has confirmed that
	pause   bool
	invites map[string]papers.Bytes // by user ID
}

// codeCounts is the last check of whatever a computer has signed.
func (s *standIn) codeCounts(w http.ResponseWriter, r *http.Request, yes *papers.Approval) bool {
	if yes == nil || yes.Computer == nil {
		return true
	}
	code := r.Header.Get(papers.CodeHeader)
	no := ""
	switch {
	case s.codes.changed:
		no = papers.CodeNewPhone
	case code == "":
		no = papers.CodeNeeded
	case s.codes.pause:
		no = papers.CodePause
	case !strings.HasPrefix(code, "9"):
		no = papers.CodeWrong
	case s.codes.used[code]:
		no = papers.CodeUsed
	}
	if s.codes.looked++; no != "" {
		refuse(w, 409, no)
		return false
	}
	if s.codes.used == nil {
		s.codes.used = map[string]bool{}
	}
	s.codes.used[code] = true
	return true
}

func (s *standIn) codeCalls(call func(string, func(http.ResponseWriter, *http.Request, appOf))) {
	call("POST /v1/app/computers", func(w http.ResponseWriter, r *http.Request, a appOf) {
		i, _ := got[papers.Invitation](w, r)
		s.codes.invites = map[string]papers.Bytes{a.ID: i.Proof}
		w.WriteHeader(204)
	})
	call("POST /v1/app/codes/ask", func(w http.ResponseWriter, r *http.Request, a appOf) {
		q, _ := got[papers.AskCodes](w, r)
		p, _ := s.list.Person(q.Person)
		answer(w, papers.Asked{Text: must(text.Bytes(must(s.oneTime.Open(func(v text.OneTimeValue) text.ApprovalCodes {
			return text.ApprovalCodes{MainKey: s.list.MainKey, Person: p.ID, Username: p.Username, Codes: text.Hash{5}, OneTimeValue: v}
		}))))})
	})
	call("POST /v1/app/codes", func(w http.ResponseWriter, r *http.Request, a appOf) {
		q, _ := got[papers.ApprovedCodes](w, r)
		v := must(text.Read[text.ApprovalCodes](q.Text))
		p, _ := s.list.Person(a.ID)
		if _, err := s.list.Approved(s.policy, p, v, q.Approval); err != nil || v.Person == a.ID && q.Approval.Computer != nil {
			refuse(w, 403, papers.CodeOnlyKey)
			return
		}
		s.codes.changed = false
		w.WriteHeader(204)
	})
}

func (s *standIn) isComputer(w papers.WaitingKey, c text.AccessComputer) bool {
	if w.New == nil {
		return false
	}
	waits, err := w.New.Access()
	return err == nil && waits == c
}

// computersCame keeps what is locked for a new computer, which must have asked before.
func (s *standIn) computersCame(old, p text.AccessPerson, n papers.NewStep) {
	for i, c := range p.Computers {
		if slices.Contains(old.Computers, c) {
			continue
		}
		id := must(access.Computers(p)[i].ID())
		if !slices.ContainsFunc(s.asks, func(w papers.WaitingKey) bool { return w.Person == p.ID && s.isComputer(w, c) }) {
			s.t.Error("a step with a computer that doesn't wait")
		}
		if old.HPKE == nil || *old.HPKE != *p.HPKE {
			s.locked[p.ID] = nil
		}
		boxes := []papers.Locked{s.proven[string(id[:])]}
		for _, l := range n.Locked {
			if string(l.Key) == string(id[:]) {
				boxes = []papers.Locked{l}
			}
		}
		if len(boxes[0].Box) == 0 {
			s.t.Error("a new computer opens nothing")
		}
		s.locked[p.ID] = append(s.locked[p.ID], boxes...)
	}
	if len(p.Computers) < len(old.Computers) && *p.HPKE != *old.HPKE && len(n.Locked) > 0 { // a new own key
		s.locked[p.ID] = n.Locked
	}
	s.asks = slices.DeleteFunc(s.asks, func(w papers.WaitingKey) bool {
		return slices.ContainsFunc(p.Computers, func(c text.AccessComputer) bool { return w.Person == p.ID && s.isComputer(w, c) })
	})
}

// withoutCode: computers that came with an installer of the app that signs the step.
func (s *standIn) withoutCode(n papers.NewStep) bool {
	c, err := text.Read[text.ApprovalAccess](n.Text)
	return err == nil && s.list.WithoutCode(c, n)
}
