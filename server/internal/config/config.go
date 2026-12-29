package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Default session lifetimes. TokenTTL doubles as the inactivity window: a
// client that is closed for longer than this must sign in again. SessionMaxAge
// caps how long a continuously-refreshed session may live before a full
// re-authentication is required.
const (
	defaultTokenTTL      = 720 * time.Hour  // 30 days
	defaultSessionMaxAge = 2160 * time.Hour // 90 days
)

type Config struct {
	Server   ServerConfig   `yaml:"server"`
	Database DatabaseConfig `yaml:"database"`
	Auth     AuthConfig     `yaml:"auth"`
}

type ServerConfig struct {
	Host        string   `yaml:"host"`
	Port        int      `yaml:"port"`
	HTTPSPort   int      `yaml:"https_port"` // without a web proxy: HTTPS with the server's own certificate (package owncert). 0: none
	CORSOrigins []string `yaml:"cors_origins"`
}

type DatabaseConfig struct {
	DSN string `yaml:"dsn"`
	// StorageKeyFile holds the key that encrypts the secrets in the database.
	// Default: storage.key next to the config file.
	StorageKeyFile string `yaml:"storage_key_file"`
}

type AuthConfig struct {
	JWTSecret string `yaml:"jwt_secret"`
	// TokenTTL is how long an issued login token stays valid. It is also the
	// inactivity window — a client that has been closed longer than this is
	// signed out. Accepts a Go duration string (e.g. "720h"). Default 30 days.
	TokenTTL string `yaml:"token_ttl"`
	// SessionMaxAge caps the total lifetime of a session that keeps refreshing
	// while in use, after which a full re-authentication is required. Accepts a
	// Go duration string (e.g. "2160h"). Default 90 days.
	SessionMaxAge string `yaml:"session_max_age"`

	// Parsed forms, populated by Load. Not read from YAML directly.
	TokenTTLDur      time.Duration `yaml:"-"`
	SessionMaxAgeDur time.Duration `yaml:"-"`
}

func Load(path string) (*Config, error) {
	cfg, err := read(path)
	if err != nil {
		return nil, err
	}
	cfg.Database, _, err = cfg.Database.inEffect(path)
	if err != nil {
		return nil, err
	}
	if v := os.Getenv("PROIDENTITY_SERVER_HOST"); v != "" {
		cfg.Server.Host = v
	}
	if v := os.Getenv("PROIDENTITY_SERVER_PORT"); v != "" {
		port, err := strconv.Atoi(v)
		if err != nil {
			return nil, fmt.Errorf("PROIDENTITY_SERVER_PORT must be an integer")
		}
		cfg.Server.Port = port
	}
	if v := os.Getenv("PROIDENTITY_HTTPS_PORT"); v != "" {
		port, err := strconv.ParseUint(v, 10, 16)
		if err != nil {
			return nil, fmt.Errorf("PROIDENTITY_HTTPS_PORT must be a port, such as 443")
		}
		cfg.Server.HTTPSPort = int(port)
	}
	if v := os.Getenv("PROIDENTITY_JWT_SECRET"); v != "" {
		cfg.Auth.JWTSecret = v
	}
	if v := os.Getenv("PROIDENTITY_TOKEN_TTL"); v != "" {
		cfg.Auth.TokenTTL = v
	}
	if v := os.Getenv("PROIDENTITY_SESSION_MAX_AGE"); v != "" {
		cfg.Auth.SessionMaxAge = v
	}
	if cfg.Auth.TokenTTLDur, err = parseDurationDefault(cfg.Auth.TokenTTL, defaultTokenTTL); err != nil {
		return nil, fmt.Errorf("auth.token_ttl: %w", err)
	}
	if cfg.Auth.SessionMaxAgeDur, err = parseDurationDefault(cfg.Auth.SessionMaxAge, defaultSessionMaxAge); err != nil {
		return nil, fmt.Errorf("auth.session_max_age: %w", err)
	}
	// A session can never live shorter than a single token.
	if cfg.Auth.SessionMaxAgeDur < cfg.Auth.TokenTTLDur {
		cfg.Auth.SessionMaxAgeDur = cfg.Auth.TokenTTLDur
	}
	if cfg.Server.Port == 0 {
		cfg.Server.Port = 8080
	}
	if cfg.Server.Host == "" {
		cfg.Server.Host = "0.0.0.0"
	}
	if cfg.Auth.JWTSecret == "" {
		return nil, fmt.Errorf("auth.jwt_secret must be set")
	}
	if os.Getenv("PROIDENTITY_ALLOW_INSECURE_DEFAULTS") != "1" {
		if isPlaceholderSecret(cfg.Auth.JWTSecret) || len(cfg.Auth.JWTSecret) < 32 {
			return nil, fmt.Errorf("auth.jwt_secret must be at least 32 characters and not use the default placeholder")
		}
		// The DSN is checked as text: the password sits in the middle of it.
		if isPlaceholderSecret(cfg.Database.DSN) {
			return nil, fmt.Errorf("database.dsn still uses a placeholder password from the example configuration")
		}
	}
	return cfg, nil
}

func read(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %q: %w", path, err)
	}
	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	return &cfg, nil
}

// LoadDatabase reads only the database settings. The storage-key commands have to
// work also where an admin can't see the rest, or it is wrong. otherKeyFiles are
// paths of the storage key that a setting names but another one overrides, and the
// default one.
func LoadDatabase(path string) (cfg DatabaseConfig, otherKeyFiles []string, err error) {
	all, err := read(path)
	if err != nil {
		return DatabaseConfig{}, nil, err
	}
	return all.Database.inEffect(path)
}

// inEffect puts the environment on top of what the config file says.
func (d DatabaseConfig) inEffect(path string) (DatabaseConfig, []string, error) {
	if v := os.Getenv("PROIDENTITY_DATABASE_DSN"); v != "" {
		d.DSN = v
	}
	var files []string
	for _, file := range []string{os.Getenv("PROIDENTITY_STORAGE_KEY_FILE"), d.StorageKeyFile, defaultStorageKey} {
		if file == "" {
			continue
		}
		file, err := StorageKeyFile(path, file)
		if err != nil {
			return DatabaseConfig{}, nil, fmt.Errorf("database.storage_key_file: %w", err)
		}
		files = append(files, file)
	}
	d.StorageKeyFile = files[0]
	return d, files[1:], nil
}

const defaultStorageKey = "storage.key"

// StorageKeyFile is the full path of a storage key: a relative one lies next to the
// config file, wherever the server is started from.
func StorageKeyFile(config, file string) (string, error) {
	if !filepath.IsAbs(file) {
		file = filepath.Join(filepath.Dir(config), file)
	}
	return filepath.Abs(file)
}

// placeholderSecrets are the values shipped in config.example.yaml and
// docker/.env.example. They are public, so running with one means no secret.
var placeholderSecrets = []string{
	"change-this-to-a-random-secret-in-production",
	"replace-with-random-secret-at-least-32-characters",
	"set-with-PROIDENTITY_JWT_SECRET",
	"change-this-db-password",
	"replace-with-random-db-password",
	"replace-with-random-root-password",
	"replace-with-random-admin-password",
}

// isPlaceholderSecret reports whether s is, or contains, a published placeholder.
func isPlaceholderSecret(s string) bool {
	for _, p := range placeholderSecrets {
		if strings.Contains(s, p) {
			return true
		}
	}
	return false
}

// IsPlaceholderSecret is isPlaceholderSecret for secrets read elsewhere (the
// first admin's password comes from the environment).
func IsPlaceholderSecret(s string) bool { return isPlaceholderSecret(s) }

// parseDurationDefault parses a Go duration string, falling back to def when
// empty. A non-empty but invalid or non-positive value is an error.
func parseDurationDefault(s string, def time.Duration) (time.Duration, error) {
	if s == "" {
		return def, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, err
	}
	if d <= 0 {
		return 0, fmt.Errorf("must be positive")
	}
	return d, nil
}
