package proidentity

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// shell runs a script with these variables beside the usual ones.
func shell(t *testing.T, folder, script string, env ...string) string {
	t.Helper()
	c := exec.Command("sh", "-c", script, filepath.Join(folder, "script.sh"))
	c.Env = append([]string{"PATH=" + folder + ":" + os.Getenv("PATH")}, env...)
	b, err := c.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, b)
	}
	return strings.TrimSpace(string(b))
}

// function takes one out of a script.
func function(t *testing.T, script, name string) string {
	t.Helper()
	f := regexp.MustCompile(`(?ms)^` + name + `\(\) \{$.*?^\}$`).FindString(read(t, script))
	if f == "" {
		t.Fatalf("%s has no function %s", script, name)
	}
	return f + "\n"
}

// Installer and up.sh ask the kernel whether another program has the port.
func TestListens(t *testing.T) {
	for _, address := range []string{"127.0.0.1:0", "[::1]:0"} {
		l, err := net.Listen("tcp", address)
		if err != nil && address != "127.0.0.1:0" {
			continue // no IPv6 here
		} else if err != nil {
			t.Fatal(err)
		}
		_, port, _ := net.SplitHostPort(l.Addr().String())
		for _, script := range []string{"install-release.sh", "docker/common.sh"} {
			say := function(t, script, "listens") + "listens " + port + " && echo yes || echo no"
			if got := shell(t, t.TempDir(), say); got != "yes" {
				t.Errorf("%s: %s is taken: %s", script, l.Addr(), got)
			}
		}
		l.Close()
		if got := shell(t, t.TempDir(), function(t, "install-release.sh", "listens")+"listens "+port+" && echo yes || echo no"); got != "no" {
			t.Errorf("%s is free: %s", l.Addr(), got)
		}
	}
}

// A new server has HTTPS of its own at port 443, unless somebody else has it or a web proxy is named.
func TestOwnHTTPSOfANewServer(t *testing.T) {
	for _, c := range []struct {
		env   []string
		taken bool
		want  string
	}{
		{nil, false, "443"},
		{nil, true, "0"},
		{[]string{"PROIDENTITY_TRUSTED_PROXIES=192.0.2.10"}, false, "0"},
		{[]string{"PROIDENTITY_TRUST_LOOPBACK_PROXY=1"}, false, "0"},
		{[]string{"PROIDENTITY_TRUST_LOOPBACK_PROXY="}, false, "443"},
		{[]string{"PROIDENTITY_HTTPS_PORT=8443"}, true, "8443"},
		{[]string{"PROIDENTITY_HTTPS_PORT="}, false, "0"},
	} {
		taken := map[bool]string{true: "true", false: "false"}[c.taken]
		if got := shell(t, t.TempDir(), function(t, "install-release.sh", "own_https")+"listens() { "+taken+"; }\nown_https", c.env...); got != c.want {
			t.Errorf("%v, taken: %v: %q, want %s", c.env, c.taken, got, c.want)
		}
	}
	// An existing server keeps its settings: only a new file with them gets the port.
	script := read(t, "install-release.sh")
	fresh, asks, writes := strings.Index(script, `if [ ! -f "$config_dir/proidentity.env" ]; then`), strings.Index(script, `https_port="$(own_https)"`), strings.Index(script, "\nPROIDENTITY_HTTPS_PORT=$https_port\n")
	if fresh < 0 || asks < fresh || writes < asks || strings.Count(script, "own_https)") != 1 || strings.Contains(read(t, "update-release.sh"), "HTTPS_PORT") {
		t.Error("not only a new server gets the port")
	}
}

// The same with Docker: up.sh makes .env from the example, and one line there says which port is opened.
func TestOwnHTTPSWithDocker(t *testing.T) {
	try := func(before, port string, taken bool) (env, asked string) {
		t.Helper()
		d := t.TempDir()
		for _, name := range []string{".env.example", "common.sh", "docker-compose.https.yml"} {
			if err := os.WriteFile(filepath.Join(d, name), []byte(strings.ReplaceAll(read(t, "docker/"+name), "\r\n", "\n")), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(d, "docker"), []byte("#!/bin/sh\necho \"$@\"\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		if before != "" {
			if err := os.WriteFile(filepath.Join(d, ".env"), []byte(before), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		say := ". " + d + "/common.sh\nlistens() { " + map[bool]string{true: "true", false: "false"}[taken] + "; }\nensure_env >/dev/null\nhttps_port\ncompose up"
		said := strings.Split(shell(t, d, say), "\n")
		if got := strings.Join(said[:len(said)-1], ""); got != port {
			t.Errorf("before %q, taken %v: port %q, want %q", before, taken, got, port)
		}
		b, _ := os.ReadFile(filepath.Join(d, ".env"))
		return string(b), said[len(said)-1]
	}
	for _, c := range []struct {
		before, port string
		taken        bool
	}{
		{"", "443", false},
		{"", "", true},
		{"PROIDENTITY_HTTP_PORT=8080\n", "", false}, // from before
		{"PROIDENTITY_HTTPS_PORT=\n", "", false},
		{"PROIDENTITY_HTTPS_PORT=0\n", "", false},
		{"PROIDENTITY_HTTPS_PORT=8443\n", "8443", false},
	} {
		env, asked := try(c.before, c.port, c.taken)
		if opens := strings.Contains(asked, "docker-compose.https.yml"); opens != (c.port != "") {
			t.Errorf("%+v: Docker is asked for %s", c, asked)
		}
		if c.before != "" && env != c.before {
			t.Errorf("an existing .env was changed: %s", env)
		}
	}
}

// The last Compose file counts most. That is the one of whoever runs the server, whatever else runs there.
func TestAnOwnComposeFileCountsMost(t *testing.T) {
	d := t.TempDir()
	write := func(name, text string, mode os.FileMode) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(d, name), []byte(strings.ReplaceAll(text, "\r\n", "\n")), mode); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"common.sh", "docker-compose.https.yml", "docker-compose.remote.yml", "docker-compose.outside.yml", "docker-compose.beside.yml"} {
		write(name, read(t, "docker/"+name), 0o600)
	}
	write("docker", "#!/bin/sh\n[ \"$1\" = volume ] || echo \"$@\"\n", 0o700)
	write("docker-compose.own.yml", "services: {}\n", 0o600)
	settings := []string{"PROIDENTITY_HTTPS_PORT=443\n", "PROIDENTITY_REMOTE_BIND=192.168.1.10\n", "PROIDENTITY_TUNNEL_PORT=51850\n", "PROIDENTITY_SCANNER=1\n"}
	for which := range 1 << len(settings) {
		env := ""
		for i, line := range settings {
			if which&(1<<i) != 0 {
				env += line
			}
		}
		write(".env", env, 0o600)
		asked := shell(t, d, ". "+d+"/common.sh\ncompose up -d")
		if !strings.HasSuffix(asked, "-f "+d+"/docker-compose.own.yml up -d") {
			t.Errorf("%q: %s", env, asked)
		}
		// Whoever has switched remote management off with remote.sh has nothing of it in any later start.
		write(".env", env+"PROIDENTITY_REMOTE_PARTS=0\n", 0o600)
		off := shell(t, d, ". "+d+"/common.sh\ncompose up -d")
		if on := strings.Contains(asked, "--profile remote"); on != strings.Contains(env, "REMOTE_BIND") || strings.Contains(off, "--profile") {
			t.Errorf("%q: %s, and switched off: %s", env, asked, off)
		}
	}
}

// Backup and restore ask a database on another machine for its certificate if the server itself does.
func TestWhichDatabaseHasToProveItself(t *testing.T) {
	check := " --ssl --ssl-verify-server-cert --ssl-ca=/etc/ssl/certs/ca-certificates.crt "
	for dsn, want := range map[string]string{
		"anna:a@b:c@tcp(127.0.0.1:3306)/access":                " --skip-ssl-verify-server-cert -h 127.0.0.1 -P 3306 -u anna access a@b:c",
		"anna:x@tcp([::1]:3307)/access?tls=true":               " --skip-ssl-verify-server-cert -h ::1 -P 3307 -u anna access x",
		"anna:x@tcp(db.example.com:3306)/access":               " --skip-ssl-verify-server-cert -h db.example.com -P 3306 -u anna access x",
		"anna:x@tcp(db.example.com:3306)/access?tls=true":      check + "-h db.example.com -P 3306 -u anna access x",
		"anna:x@tcp(192.0.2.20:3306)/a?parseTime=1&tls=true&x": check + "-h 192.0.2.20 -P 3306 -u anna a x",
		// As the server's own driver reads them.
		"anna:x@tcp(192.0.2.20:3306)/a?tls=1":                      check + "-h 192.0.2.20 -P 3306 -u anna a x",
		"anna:x@tcp(192.0.2.20:3306)/a?tls=TRUE":                   check + "-h 192.0.2.20 -P 3306 -u anna a x",
		"anna:x@tcp(192.0.2.20:3306)/a?tls=our-own":                check + "-h 192.0.2.20 -P 3306 -u anna a x",
		"anna:x@tcp(192.0.2.20:3306)/a?tls=false&tls=True":         check + "-h 192.0.2.20 -P 3306 -u anna a x",
		"anna:x@tcp(db.example.com:3306)/access?tls=0":             " --skip-ssl-verify-server-cert -h db.example.com -P 3306 -u anna access x",
		"anna:x@tcp(db.example.com:3306)/access?tls=False":         " --skip-ssl-verify-server-cert -h db.example.com -P 3306 -u anna access x",
		"anna:x@tcp(db.example.com:3306)/access?tls=skip-verify":   " --skip-ssl-verify-server-cert -h db.example.com -P 3306 -u anna access x",
		"anna:x@tcp(db.example.com:3306)/access?a=1&tls=Preferred": " --skip-ssl-verify-server-cert -h db.example.com -P 3306 -u anna access x",
	} {
		d := t.TempDir()
		for name, text := range map[string]string{"proidentity.env": "PROIDENTITY_DATABASE_DSN=" + dsn + "\n", "config.yaml": "", "tool": "#!/bin/sh\necho \"\" \"$@\" \"$MYSQL_PWD\"\n"} {
			if err := os.WriteFile(filepath.Join(d, name), []byte(text), 0o700); err != nil {
				t.Fatal(err)
			}
		}
		say := "config_dir=" + d + " program=" + d + "/tool\n"
		for _, name := range []string{"here", "setting_of", "refuse", "knows_places", "db_check", "db"} {
			say += function(t, "install-release.sh", name)
		}
		got := shell(t, d, say+"knows_places 2>"+d+"/said\ndb tool \"$db_name\"\ncat "+d+"/said")
		said := strings.Contains(got, "The server doesn't check who its database at")
		if line, _, _ := strings.Cut(got, "\n"); " "+line != want {
			t.Errorf("%s:\n%s\nwant\n%s", dsn, line, want)
		}
		if plain := strings.Contains(want, "--skip") && strings.Contains(dsn, "example.com"); said != plain {
			t.Errorf("%s: said %v", dsn, said)
		}
	}
}
