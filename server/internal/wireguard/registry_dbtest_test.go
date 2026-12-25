//go:build dbtest

package wireguard

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jmoiron/sqlx"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"proidentity/internal/db"
	"proidentity/internal/model"
	"proidentity/internal/storagekey"
)

// fakeWG is one WireGuard interface.
type fakeWG struct {
	peers     int
	err       error // reading the interface fails
	configErr error // changing it fails
	closed    bool
}

func (f *fakeWG) Device(string) (*wgtypes.Device, error) { return &wgtypes.Device{}, f.err }
func (f *fakeWG) Close() error                           { f.closed = true; return nil }
func (f *fakeWG) ConfigureDevice(_ string, cfg wgtypes.Config) error {
	if f.closed {
		return errors.New("closed")
	}
	if f.configErr != nil {
		return f.configErr
	}
	if cfg.ReplacePeers {
		f.peers = len(cfg.Peers)
	}
	return nil
}

// fakeRules notes what it is asked to do.
type fakeRules struct {
	calls []string
	err   error
	// onRemoveClient is called when a client's rules are removed.
	onRemoveClient func()
}

func (f *fakeRules) EnsureSubnet(string) error { return nil }
func (f *fakeRules) RemoveSubnet(string) error { return nil }
func (f *fakeRules) EnsureInterface(iface string) error {
	f.calls = append(f.calls, "filter "+iface)
	return f.err
}
func (f *fakeRules) RemoveInterface(iface string) error {
	f.calls = append(f.calls, "unfilter "+iface)
	return nil
}
func (f *fakeRules) RemoveClient(iface, ip string) error {
	f.calls = append(f.calls, "remove "+iface+" "+ip)
	if f.onRemoveClient != nil {
		f.onRemoveClient()
	}
	return nil
}

func testDB(t *testing.T) *sqlx.DB {
	t.Helper()
	dsn := os.Getenv("PROIDENTITY_TEST_DSN")
	if dsn == "" {
		t.Skip("PROIDENTITY_TEST_DSN not set")
	}
	d, err := db.OpenForMigration(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	if err := db.MigrateDir(d, os.Getenv("PROIDENTITY_TEST_MIGRATIONS")); err != nil {
		t.Fatal(err)
	}
	return d
}

// externalServer adds a server on an interface that someone else manages.
func externalServer(d *sqlx.DB, iface string) model.WGServer {
	srv := model.WGServer{ID: uuid.New().String(), InterfaceName: iface, Subnet: "10.78.0.0/24", External: true}
	d.MustExec("INSERT INTO wg_servers (id, name, endpoint, interface_name, private_key, public_key, subnet, external) VALUES (?, 'old', '192.0.2.1', ?, '', 'pub', ?, 1)", srv.ID, iface, srv.Subnet)
	return srv
}

// The interface of an external server stays when the server is deleted. Its
// clients must not stay connected to it.
func TestDeletingAnExternalServerRemovesItsPeers(t *testing.T) {
	d := testDB(t)
	user := uuid.New().String()
	d.MustExec("INSERT INTO users (id, username, email, password_hash, is_active) VALUES (?, ?, ?, 'x', 1)", user, "u"+user[:8], user[:8]+"@example.test")
	defer d.MustExec("DELETE FROM users WHERE id=?", user)
	srv := externalServer(d, "office")
	d.MustExec("INSERT INTO sessions (id, user_id, server_id, client_public_key, assigned_ip) VALUES (?, ?, ?, 'key', '10.78.0.2')", uuid.New().String(), user, srv.ID)

	wg, rules := &fakeWG{peers: 1}, &fakeRules{}
	rules.onRemoveClient = func() {
		var n int
		if err := d.Get(&n, "SELECT COUNT(*) FROM sessions WHERE server_id=?", srv.ID); err != nil || n != 0 {
			t.Errorf("rules removed while %d sessions could still get new ones (%v)", n, err)
		}
	}
	r := NewRegistry(d, nil, nil)
	r.fw = rules
	r.servers[srv.ID] = &ServerInstance{Server: srv, Manager: &Manager{iface: "office", client: wg}}
	if err := r.Delete(srv.ID); err != nil {
		t.Fatal(err)
	}
	if wg.peers != 0 || !wg.closed {
		t.Errorf("%d peers left on the interface, closed: %v", wg.peers, wg.closed)
	}
	if want := []string{"remove office 10.78.0.2", "unfilter office"}; !slices.Equal(rules.calls, want) {
		t.Errorf("firewall: %q, want %q", rules.calls, want)
	}
}

// Peers that can't be removed are still connected. Without the filter they would
// reach everything, so it stays.
func TestFilterStaysWhileClientsMayBeConnected(t *testing.T) {
	d := testDB(t)
	for _, c := range []struct {
		name, iface string
		running     bool
		configErr   error
		filtered    bool
	}{
		// lo stands for an interface that exists.
		{name: "peers removed", iface: "lo", running: true},
		{name: "peers not removed", iface: "lo", running: true, configErr: errors.New("netlink failed"), filtered: true},
		{name: "not running", iface: "lo", filtered: true},
		{name: "interface gone", iface: "office"},
	} {
		srv, rules := externalServer(d, c.iface), &fakeRules{}
		r := NewRegistry(d, nil, nil)
		r.fw = rules
		if c.running {
			r.servers[srv.ID] = &ServerInstance{Server: srv, Manager: &Manager{iface: c.iface, client: &fakeWG{peers: 3, configErr: c.configErr}}}
		}
		if err := r.Delete(srv.ID); err != nil {
			t.Fatal(err)
		}
		if removed := slices.Contains(rules.calls, "unfilter "+c.iface); removed == c.filtered {
			t.Errorf("%s: filter removed: %v", c.name, removed)
		}
	}
}

// R5: an external interface can come up after us. The server runs, and is
// filtered from the first moment.
func TestExternalServerStartsBeforeItsInterface(t *testing.T) {
	d := testDB(t)
	for _, iface := range []string{"office", "wg77"} {
		srv, rules := externalServer(d, iface), &fakeRules{}
		r := NewRegistry(d, nil, nil)
		r.fw = rules
		if err := r.startServer(&srv); err != nil {
			t.Errorf("%s: %v", iface, err)
		} else if _, err := r.Get(srv.ID); err != nil {
			t.Error(err)
		}
		if want := []string{"filter " + iface}; !slices.Equal(rules.calls, want) {
			t.Errorf("firewall: %q, want %q", rules.calls, want)
		}
		if err := r.Delete(srv.ID); err != nil {
			t.Fatal(err)
		}
	}
}

// A new server is filtered too, and nothing stays behind if it can't be saved.
func TestNewExternalServerIsFiltered(t *testing.T) {
	d := testDB(t)
	rules := &fakeRules{}
	r := NewRegistry(d, nil, nil)
	r.fw = rules
	srv, err := r.CreateExternal("new", "192.0.2.1", 51820, "wg78", "pub", "10.79.0.0/24", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Delete(srv.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := r.CreateExternal(strings.Repeat("x", 5000), "192.0.2.1", 51820, "wg79", "pub", "10.80.0.0/24", ""); err == nil {
		t.Fatal("the test needs a server that can't be saved")
	}
	if want := []string{"filter wg78", "unfilter wg78", "filter wg79", "unfilter wg79"}; !slices.Equal(rules.calls, want) {
		t.Errorf("firewall: %q, want %q", rules.calls, want)
	}
}

// A server runs only when the firewall filters its interface (N12: also one that
// isn't named wg*).
func TestInterfaceWithAnotherNameMustBeFiltered(t *testing.T) {
	refused, gone := errors.New("iptables failed"), errors.New("no such device")
	for _, c := range []struct {
		name, iface string
		device, fw  error
		want        error
		calls       []string
	}{
		{name: "named wg", iface: "wg0", calls: []string{"filter wg0"}},
		{name: "named wg, not filtered", iface: "wg0", fw: refused, want: refused, calls: []string{"filter wg0"}},
		{name: "filtered", iface: "office", calls: []string{"filter office"}},
		{name: "not filtered", iface: "office", fw: refused, want: refused, calls: []string{"filter office"}},
		{name: "not there yet", iface: "office", device: gone, calls: []string{"filter office"}},
		{name: "a network card", iface: "lo", device: gone, want: gone},
	} {
		rules := &fakeRules{err: c.fw}
		r := &Registry{fw: rules}
		err := r.filterInterface(&model.WGServer{InterfaceName: c.iface}, &Manager{iface: c.iface, client: &fakeWG{err: c.device}})
		if !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, err, c.want)
		}
		if !slices.Equal(rules.calls, c.calls) {
			t.Errorf("%s: firewall %q, want %q", c.name, rules.calls, c.calls)
		}
	}
}

// The private key of a server is encrypted in the database. Only the one that
// belongs to a server is ever put on its interface.
func TestPrivateKeyOfAServer(t *testing.T) {
	d := testDB(t)
	// Other tests in this database had a storage key of their own.
	var tables []string
	if err := d.Select(&tables, "SHOW TABLES"); err != nil {
		t.Fatal(err)
	}
	d.MustExec("SET FOREIGN_KEY_CHECKS=0; DROP TABLE `" + strings.Join(tables, "`, `") + "`; SET FOREIGN_KEY_CHECKS=1")
	d = testDB(t)
	id := uuid.New().String()
	private, public, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	// From a version that stored it readable.
	d.MustExec("INSERT INTO wg_servers (id, name, endpoint, interface_name, private_key, public_key, subnet) VALUES (?, 'main', '192.0.2.1', 'wg7', ?, ?, '10.79.0.0/24')", id, private, public)
	defer d.MustExec("DELETE FROM wg_servers WHERE id=?", id)
	path := filepath.Join(t.TempDir(), "storage.key")
	defer d.MustExec("DELETE FROM settings WHERE `key`='storage_key_check'")
	key, err := storagekey.Start(context.Background(), d, path)
	if err != nil {
		t.Fatal(err)
	}
	defer key.Close()

	r := NewRegistry(d, nil, key)
	load := func() *model.WGServer {
		t.Helper()
		var srv model.WGServer
		if err := d.Get(&srv, "SELECT * FROM wg_servers WHERE id=?", id); err != nil {
			t.Fatal(err)
		}
		return &srv
	}
	if srv := load(); srv.PrivateKey == private {
		t.Error("it is still readable")
	} else if got, err := r.privateKey(srv); err != nil || got != private {
		t.Errorf("the server doesn't get its key back: %v", err)
	}

	d.MustExec("UPDATE wg_servers SET private_key=? WHERE id=?", private, id)
	if err := r.startServer(load()); !errors.Is(err, storagekey.ErrReadable) {
		t.Errorf("started with a readable key: %v", err)
	}
	other, err := key.Seal(storagekey.ServerKey, uuid.New().String(), []byte(private))
	if err != nil {
		t.Fatal(err)
	}
	d.MustExec("UPDATE wg_servers SET private_key=? WHERE id=?", other, id)
	if err := r.startServer(load()); !errors.Is(err, storagekey.ErrDamaged) {
		t.Errorf("started with the key of another server: %v", err)
	}

	if got, err := r.privateKey(&model.WGServer{ID: "x", External: true}); got != "" || err != nil {
		t.Errorf("an external server has no key here: %q %v", got, err)
	}
}
