package remote

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"

	"proidentity/remote/access"
	"proidentity/remote/papers"
	"proidentity/remote/text"
)

// Connections to which others have to agree: with a critical device (first-terminal.md, stage 10), or by a rule on one machine. The person says
// why, and others read that in their app or on their phone and sign the very same connection. The device counts them itself.

const (
	codeWhy        = "why-line"      // it is missing, too long, or has something in it that others can't see
	codeCritical   = "critical-kind" // not possible with a critical device
	codeOthersNo   = "others-no"     // one of them has said no. Detail: the username
	codeNotAgain   = "not-again"     // somebody has just said no to this. Detail: until when nobody is asked again
	codeOthersLate = "others-late"   // not enough of them have answered in time
)

var othersAsk = 2 * time.Second // so often the app asks how far the others are. Shorter in tests

// shows is what stands in a connection that somebody approves, and nothing else.
func shows(v text.ApprovalConnection) Approve {
	a := Approve{Device: v.Device, Username: v.Username, Computer: v.Computer, Kind: v.Kind, Until: int64(v.Until),
		CopyTo: slices.Contains(v.Abilities, text.AbilityCopyTo), CopyFrom: slices.Contains(v.Abilities, text.AbilityCopyFrom)}
	if v.Target != nil {
		a.Device, a.Through = v.Target.Name, v.Device
	}
	if v.Why != nil {
		a.Why = *v.Why
	}
	return a
}

// othersAgree sends the approval, which counts once, and waits for the others if there have to be some. Without yes the own phone has been asked:
// then it waits for that one first.
func (s *Service) othersAgree(ctx context.Context, x *session, r *rights, asks access.Asks, path string, show Approve, yes *papers.Approval) (granted papers.Granted, err error) {
	var missing papers.Missing
	answer := later{out: &granted, meanwhile: &missing}
	if yes != nil {
		_, err = s.askOnce(ctx, "POST", path, *yes, &answer)
	}
	who := r.asked(asks)
	for _, p := range r.list.People {
		if asks.Critical > 0 && p.Manages && len(p.Keys) > 0 && p.ID != r.me.ID && !slices.Contains(who, p.Username) {
			who = append(who, p.Username)
		}
	}
	told := -1 // so many yes the page knows of
	for err == nil && !answer.over {
		if missing.Others > 0 && (len(missing.Agreed) != told || missing.Others != show.Others) {
			told, show.Others = len(missing.Agreed), missing.Others
			now := show
			now.Phone, now.Waits = nil, &Agreeing{Agreed: append([]string{}, missing.Agreed...), Until: missing.Until,
				Who: slices.DeleteFunc(slices.Clone(who), func(n string) bool { return slices.Contains(missing.Agreed, n) })}
			x.step(Step{Do: doApprove, Approve: &now})
		}
		select {
		case <-x.ended.Done(): // so that nobody goes on being asked
			_, _ = s.ask(context.WithoutCancel(x.ended), "POST", strings.TrimSuffix(path, "/approval")+"/end", nil, nil)
			if told < 0 {
				return granted, problem(codePhoneCancelled, nil)
			}
			return granted, problem(codeOthersLate, context.Cause(x.ended))
		case <-time.After(min(othersAsk, phoneAsk)):
		}
		missing = papers.Missing{}
		_, err = s.ask(context.WithoutCancel(x.ended), "GET", path, nil, &answer)
	}
	if told < 0 && yes == nil { // it is about the own phone
		return granted, phoneProblem(err)
	}
	if p, ok := errors.AsType[*Problem](err); ok {
		switch p.Code {
		case papers.CodeRefused:
			who, _ := strings.CutSuffix(p.Detail, " has said no")
			if name, err := strconv.Unquote(who); err == nil {
				who = name
			}
			err = &Problem{codeOthersNo, who}
		case papers.CodeGone, papers.CodeNoAnswer, papers.CodeNotFound:
			err = &Problem{codeOthersLate, p.Detail}
		}
	}
	return granted, err
}

// notAgain is for questions to others: after a no the server takes the same one only some minutes later.
func notAgain(err error, otherwise string) error {
	p, ok := errors.AsType[*Problem](err)
	if !ok || p.Code != papers.CodeLimit {
		return err
	}
	if _, err := strconv.ParseInt(p.Detail, 10, 64); err == nil {
		return &Problem{codeNotAgain, p.Detail}
	}
	return &Problem{otherwise, p.Detail}
}
