package main

import (
	"context"
	"time"

	"github.com/wailsapp/wails/v2/pkg/runtime"

	"wg-client/internal/ipc"
	"wg-client/internal/localnet"
	"wg-client/internal/managed"
)

// "Disable VPN on local network": a VPN server can tell the app when the
// device is already on that server's own network; Connect then warns first
// and dashboard tiles that need the server open directly. See
// docs/local-network-api.md in the server repository.
//
// The checks run here (interfaces, TCP, ICMP), never while a tunnel of this
// app is up or connecting. Nothing about the device's networks is logged or
// sent to the server.

const (
	localNetEvery   = 3 * time.Minute  // background check while the app runs
	localNetMaxAge  = 30 * time.Second // older than this: check again before acting
	localNetMaxWait = 3 * time.Second  // the busy state before acting lasts at most this
	localNetChanged = "localnetwork.changed"
)

func (a *App) newLocalNetChecker() *localnet.Checker {
	return &localnet.Checker{
		Fetch:        a.fetchLocalNetRules,
		TunnelActive: a.anyTunnelActive,
		Env:          localnet.SystemEnv(),
		OnChange: func(r localnet.Result) {
			if a.ctx != nil {
				runtime.EventsEmit(a.ctx, localNetChanged, r)
			}
		},
	}
}

// fetchLocalNetRules asks the server for the checks. Nobody signed in: no
// rules (not an error, so nothing old is reused).
func (a *App) fetchLocalNetRules(context.Context) ([]localnet.Rule, error) {
	a.mMu.Lock()
	mc := a.mClient
	signedIn := a.mSettings.Token != "" && !a.mSetupPending && a.mSettings.Username != ""
	a.mMu.Unlock()
	if mc == nil || !signedIn {
		return nil, nil
	}
	reply, err := mc.GetLocalNetwork()
	if err != nil {
		return nil, err
	}
	return localNetRules(reply), nil
}

func localNetRules(reply *managed.LocalNetworkReply) []localnet.Rule {
	rules := make([]localnet.Rule, 0, len(reply.Servers))
	for _, s := range reply.Servers {
		rules = append(rules, localnet.Rule{ServerID: s.ServerID, PublicIP: s.PublicIP, Subnets: s.Subnets, Probe: s.Probe})
	}
	return rules
}

// anyTunnelActive: a tunnel of this app (managed server, assigned or
// imported WireGuard, OpenVPN) is up or connecting.
func (a *App) anyTunnelActive() bool {
	a.mMu.Lock()
	busy := len(a.mSessions) > 0 || len(a.mConnecting) > 0 || len(a.mWGP) > 0 || len(a.mUserConfigTunnels) > 0
	a.mMu.Unlock()
	if busy {
		return true
	}
	if !a.client.IsConnected() {
		return false // no service: nothing can be up
	}
	if tunnels, err := a.client.ListTunnels(); err == nil {
		for _, t := range tunnels {
			if t.Status == ipc.StatusConnected || t.Status == ipc.StatusConnecting {
				return true
			}
		}
	}
	if sessions, err := a.client.ListOpenVPN(); err == nil {
		for _, s := range sessions {
			if s.Status == ipc.StatusConnected || s.Status == ipc.StatusConnecting {
				return true
			}
		}
	}
	return false
}

// localNetLoop checks every few minutes while the app runs, and when kicked
// (sign-in, app start, a tunnel went down).
func (a *App) localNetLoop() {
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-timer.C:
		case <-a.localNetKick:
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		a.localNet.Check(ctx)
		cancel()
		timer.Stop()
		timer.Reset(localNetEvery)
	}
}

// kickLocalNet asks for a check now (it is skipped while a tunnel is up).
func (a *App) kickLocalNet() {
	select {
	case a.localNetKick <- struct{}{}:
	default:
	}
}

// ManagedLocalNetwork returns, per VPN server that has "Disable VPN on local
// network" on, whether this device is on its network. fresh: when the last
// verdict is older than 30 s, check now (waiting at most ~3 s, then the last
// verdict comes back and the check finishes in the background). While a
// tunnel of this app is up or connecting, no server is local.
func (a *App) ManagedLocalNetwork(fresh bool) localnet.Result {
	a.mMu.Lock()
	signedIn := a.mSettings.Token != "" && !a.mSetupPending
	a.mMu.Unlock()
	if !signedIn {
		return localnet.Result{Servers: map[string]localnet.ServerResult{}}
	}
	if fresh {
		return a.localNet.Fresh(localNetMaxAge, localNetMaxWait)
	}
	return a.localNet.Current()
}
