package api

import (
	"context"
	"log"
	"net/http"
	"strings"
	"time"

	"proidentity/internal/model"
	"proidentity/internal/notify"
)

// This file turns what happens in the server into alert events. Whether an
// event reaches anyone is decided by the notify package.

const (
	failureWindow = 10 * time.Minute
	// Wrong password, code or passkey for one account within the window.
	repeatedFailureThreshold = 3
	// Sign-ins for names that aren't accounts, from one address.
	unknownNameThreshold = 10
	pushFailureThreshold = 5
)

// signInSucceeded records a completed sign-in. how is this server's own words.
func (s *Server) signInSucceeded(r *http.Request, user model.User, how, deviceID string) {
	device := s.deviceName(deviceID)
	s.notify.Emit(notify.Event{Kind: notify.SignedIn, UserID: user.ID, IP: remoteAddr(r), Device: device, Note: how})
	if user.IsAdmin {
		s.noteAdminAddress(user.ID, remoteAddr(r), how, device)
	}
}

// noteAdminAddress alerts when a full admin signs in from an address not seen
// before. The first address is only remembered. Addresses are kept whether or
// not alerts are on, so switching them on doesn't make every address new.
func (s *Server) noteAdminAddress(userID, ip, how, device string) {
	if ip == "" {
		return
	}
	res, err := s.db.Exec("INSERT IGNORE INTO user_signin_ips (user_id, ip, first_seen) VALUES (?, ?, ?)", userID, ip, time.Now().UTC())
	if err != nil {
		log.Printf("warn: sign-in address: %v", err)
		return
	}
	if added, _ := res.RowsAffected(); added == 0 {
		return
	}
	var known int
	if err := s.db.Get(&known, "SELECT COUNT(*) FROM user_signin_ips WHERE user_id=?", userID); err != nil || known < 2 {
		return
	}
	s.notify.Emit(notify.Event{Kind: notify.AdminNewAddress, UserID: userID, IP: ip, Device: device, Note: how})
}

// secondStepFailed is a wrong password, code, approval or passkey for a real
// account. lockKey is the limit it counted against.
func (s *Server) secondStepFailed(r *http.Request, userID, lockKey, what string) {
	if _, locked := loginLocked(lockKey); locked {
		s.notify.Emit(notify.Event{Kind: notify.AccountLocked, UserID: userID, IP: remoteAddr(r),
			Note: "Too many failed attempts. The last one: " + what + "."})
		return
	}
	if s.notify.Burst("fail|"+userID, repeatedFailureThreshold, failureWindow) {
		s.notify.Emit(notify.Event{Kind: notify.RepeatedFailures, UserID: userID, IP: remoteAddr(r),
			Note: "Several failed attempts in a few minutes. The last one: " + what + "."})
	}
}

// unknownNameFailed counts sign-ins for names that aren't accounts. The name
// is never repeated: people type passwords into that box.
func (s *Server) unknownNameFailed(r *http.Request) {
	ip := remoteAddr(r)
	if s.notify.Burst(notify.AddressCounter+"unknown|"+ip, unknownNameThreshold, failureWindow) {
		s.notify.Emit(notify.Event{Kind: notify.UnknownNames, IP: ip,
			Note: "At least 10 sign-ins for names that aren't accounts within 10 minutes."})
	}
}

func (s *Server) alertPushOutcome(action, userID, ip, detail string) {
	switch action {
	case "auth.push.denied":
		s.notify.Emit(notify.Event{Kind: notify.PushDenied, UserID: userID, IP: ip,
			Note: "The approval request was denied on the phone (" + detail + "). If the person didn't deny a sign-in of their own, someone else has their password."})
	case "auth.push.create_failed":
		if s.notify.Burst("pushfail", pushFailureThreshold, failureWindow) {
			s.notify.Emit(notify.Event{Kind: notify.PushFailing, Note: "Several approval requests could not be sent. Last reason: " + strings.TrimSuffix(detail, ".") + "."})
		}
	}
}

// credentialChanged is a change a person made to their own sign-in.
func (s *Server) credentialChanged(r *http.Request, userID string, kind notify.Kind, what string) {
	s.notify.Emit(notify.Event{Kind: kind, UserID: userID, IP: remoteAddr(r), Note: what})
}

// deviceLinked alerts when a person signs in on a device they haven't before.
func (s *Server) deviceLinked(r *http.Request, userID, deviceID string) {
	s.notify.Emit(notify.Event{Kind: notify.NewDevice, UserID: userID, IP: remoteAddr(r), Device: s.deviceName(deviceID),
		Note: "Signed in on a device not used by this account before."})
}

func (s *Server) revokedDeviceSeen(r *http.Request, userID, deviceName string) {
	s.notify.Emit(notify.Event{Kind: notify.RevokedDevice, UserID: userID, IP: remoteAddr(r), Device: deviceName})
}

// vpnEvent is told about VPN sessions starting and ending.
func (s *Server) vpnEvent(eventType, reason, userID, serverName, deviceName, sourceIP string) {
	kind := notify.Connected
	note := ""
	if eventType == "disconnected" {
		// A reconnect replacing its own session, or this server restarting, is
		// not the person leaving.
		if reason == "replaced" || reason == "shutdown" {
			return
		}
		kind, note = notify.Disconnected, disconnectReason(reason)
	}
	s.notify.Emit(notify.Event{Kind: kind, UserID: userID, IP: sourceIP, Device: deviceName, Server: serverName, Note: note})
}

func disconnectReason(reason string) string {
	switch reason {
	case "requested":
		return "Disconnected by the person or an admin."
	case "user_terminated", "access_removed":
		return "Ended because access changed."
	case "device_revoked":
		return "Ended because the device was revoked."
	case "expired", "dead_peer", "peer_missing":
		return "The connection was lost or timed out."
	}
	return ""
}

// Tell is for a part of this server whose messages no single admin may switch off. See notify.Important.
func (s *Server) Tell(title string, lines, people []string) error { return s.notify.Important(title, lines, people) }

// StartBackground starts the work that outlives requests.
func (s *Server) StartBackground(ctx context.Context) {
	s.notify.Start(ctx)
	go s.watchProIdentity(ctx)
}
