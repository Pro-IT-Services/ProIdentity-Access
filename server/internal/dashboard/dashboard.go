// Package dashboard holds the rules for dashboard tiles and builds what one
// person sees: the dashboards assigned to them (directly or through a role),
// and the tiles of the resources and bundles they can reach.
package dashboard

import (
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/jmoiron/sqlx"
)

// Owner types of an item.
const (
	OwnerDashboard = "dashboard"
	OwnerResource  = "resource"
	OwnerBundle    = "bundle"
)

// Kinds of item.
const (
	KindLink    = "link"    // opens a web address (or mail/phone) in the browser
	KindLaunch  = "launch"  // desktop: opens a program, a network share or an app link
	KindHeading = "heading" // a section title
	KindText    = "text"    // a short note
)

// Icons is the built-in icon set. Each app maps these names to its own icons
// (lucide on the web and desktop, Material on Android, SF Symbols on iOS).
var Icons = []string{
	"globe", "link", "mail", "calendar", "file-text", "folder", "database", "server",
	"monitor", "terminal", "shield", "lock", "key", "users", "user", "bar-chart",
	"book", "help-circle", "settings", "cloud", "phone", "message-square", "video",
	"printer", "wifi", "home", "building", "briefcase", "clipboard", "credit-card",
	"shopping-cart", "wrench", "code", "git-branch", "hard-drive", "camera", "map",
	"bell", "star", "headphones",
}

// Colors are the tile accent colors the apps know.
var Colors = []string{"blue", "green", "amber", "red", "violet", "slate", "teal", "pink"}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// Item is one tile, heading or note.
type Item struct {
	ID          string  `db:"id" json:"id"`
	OwnerType   string  `db:"owner_type" json:"owner_type"`
	OwnerID     string  `db:"owner_id" json:"owner_id"`
	Kind        string  `db:"kind" json:"kind"`
	Title       string  `db:"title" json:"title"`
	Description *string `db:"description" json:"description"`
	URL         string  `db:"url" json:"url"`
	Icon        string  `db:"icon" json:"icon"`
	ImageID     *string `db:"image_id" json:"image_id"`
	Color       string  `db:"color" json:"color"`
	NeedsVPN    bool    `db:"needs_vpn" json:"needs_vpn"`
	ServerID    *string `db:"server_id" json:"server_id"`
	SortOrder   int     `db:"sort_order" json:"sort_order"`
}

// ItemColumns is the SELECT list matching Item.
const ItemColumns = "id, owner_type, owner_id, kind, title, description, url, icon, image_id, color, needs_vpn, server_id, sort_order"

// MaxURLLength is what the url column holds.
const MaxURLLength = 2048

var schemeRE = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9+.\-]*):`)

// LaunchSchemes are the app links a launcher may open. It's a list of known
// apps on purpose: handlers like search-ms:, ms-msdt:, ms-officecmd: or file:
// have been used to run code on a click.
var LaunchSchemes = []string{
	"rdp", "ms-rd", "ssh", "sftp", "vnc", "smb", "afp",
	"ms-teams", "msteams", "zoommtg", "zoomus", "webex", "slack", "sip", "sips",
	"ms-word", "ms-excel", "ms-powerpoint", "onenote",
}

// Validate checks an item an admin sends and normalises it.
func Validate(it *Item) error {
	it.Title = strings.TrimSpace(it.Title)
	it.URL = strings.TrimSpace(it.URL)
	if it.Description != nil {
		d := strings.TrimSpace(*it.Description)
		if d == "" {
			it.Description = nil
		} else {
			it.Description = &d
		}
	}
	switch it.OwnerType {
	case OwnerDashboard, OwnerResource, OwnerBundle:
	default:
		return fmt.Errorf("owner_type must be dashboard, resource or bundle")
	}
	if len([]rune(it.Title)) > 120 {
		return fmt.Errorf("the title can have at most 120 characters")
	}
	if it.Description != nil && len([]rune(*it.Description)) > 1000 {
		return fmt.Errorf("the description can have at most 1000 characters")
	}
	if len(it.URL) > MaxURLLength {
		return fmt.Errorf("the address can have at most 2048 characters")
	}
	if it.Icon != "" && !contains(Icons, it.Icon) {
		return fmt.Errorf("unknown icon %q", it.Icon)
	}
	if it.Color != "" && !contains(Colors, it.Color) {
		return fmt.Errorf("unknown color %q", it.Color)
	}
	if hasHiddenChars(it.URL) {
		return fmt.Errorf("the address can't contain control or invisible characters")
	}
	switch it.Kind {
	case KindLink:
		if it.Title == "" {
			return fmt.Errorf("a tile needs a title")
		}
		u, err := url.Parse(it.URL)
		if err != nil || u.Scheme == "" {
			return fmt.Errorf("enter a full address, e.g. https://intranet.example.com")
		}
		switch strings.ToLower(u.Scheme) {
		case "http", "https":
			if u.Host == "" {
				return fmt.Errorf("enter a full address, e.g. https://intranet.example.com")
			}
		case "mailto":
			if err := checkMailto(u); err != nil {
				return err
			}
		case "tel":
		default:
			return fmt.Errorf("a link opens http, https, mailto or tel addresses; use an app launcher for other kinds")
		}
		it.URL = EncodeLink(it.URL)
	case KindLaunch:
		if it.Title == "" {
			return fmt.Errorf("a tile needs a title")
		}
		if err := validateLaunch(it.URL); err != nil {
			return err
		}
		it.URL = EncodeLink(it.URL)
	case KindHeading:
		if it.Title == "" {
			return fmt.Errorf("a heading needs a title")
		}
		it.URL, it.Icon, it.ImageID, it.Color, it.NeedsVPN, it.ServerID = "", "", nil, "", false, nil
	case KindText:
		if it.Description == nil && it.Title == "" {
			return fmt.Errorf("a note needs some text")
		}
		it.URL, it.Icon, it.ImageID, it.Color, it.NeedsVPN, it.ServerID = "", "", nil, "", false, nil
	default:
		return fmt.Errorf("kind must be link, launch, heading or text")
	}
	if !it.NeedsVPN || it.OwnerType != OwnerDashboard {
		// A resource's or bundle's tiles go through the servers that reach it.
		it.ServerID = nil
	}
	if it.ImageID != nil && *it.ImageID == "" {
		it.ImageID = nil
	}
	return nil
}

// A launcher opens, on the desktop: a network share (\\host\share), a full
// path to a program or file, or a link for a known app (rdp://, ssh://,
// ms-teams:...). It can start programs on people's computers, so only a full
// admin adds one or changes its target (see the admin handler), and the apps ask
// before opening it.
func validateLaunch(target string) error {
	if target == "" {
		return fmt.Errorf("enter what the tile opens")
	}
	if hasHiddenChars(target) {
		return fmt.Errorf("the target can't contain control or invisible characters")
	}
	if strings.HasPrefix(target, "-") {
		return fmt.Errorf("a target can't start with '-'")
	}
	// Any two leading slashes are a UNC path to Windows (\\, //, \/, /\), so
	// only the plain form is accepted, and device paths (\\?\, \\.\) are not.
	if len(target) >= 2 && isSlash(target[0]) && isSlash(target[1]) {
		rest := target[2:]
		if target[:2] != `\\` || len(rest) < 2 || rest[0] == '?' || rest[0] == '.' || isSlash(rest[0]) {
			return fmt.Errorf("enter a share as \\\\server\\share")
		}
		return checkPath(target)
	}
	if target[0] == '/' {
		return checkPath(target) // macOS/Linux path
	}
	if len(target) >= 3 && isLetter(target[0]) && target[1] == ':' && isSlash(target[2]) {
		if strings.Contains(target[2:], ":") {
			return fmt.Errorf("a path can't contain ':' after the drive")
		}
		return checkPath(target) // Windows path
	}
	m := schemeRE.FindStringSubmatch(target)
	if m == nil {
		return fmt.Errorf("enter a share (\\\\server\\share), a full path, or an app link like rdp://host")
	}
	scheme := strings.ToLower(m[1])
	if !contains(LaunchSchemes, scheme) {
		return fmt.Errorf("%s: links can't be used in a launcher; allowed: %s", scheme, strings.Join(LaunchSchemes, ", "))
	}
	return nil
}

// Server is a VPN server a tile can be reached through.
type Server struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// ViewItem is an item as an app shows it.
type ViewItem struct {
	ID          string   `json:"id"`
	Kind        string   `json:"kind"`
	Title       string   `json:"title"`
	Description string   `json:"description,omitempty"`
	URL         string   `json:"url,omitempty"`
	Icon        string   `json:"icon,omitempty"`
	ImageID     string   `json:"image_id,omitempty"`
	Color       string   `json:"color,omitempty"`
	NeedsVPN    bool     `json:"needs_vpn"`
	ServerIDs   []string `json:"server_ids,omitempty"`
}

// Section groups the tiles of one bundle or resource the person reaches.
type Section struct {
	Type  string     `json:"type"` // bundle or resource
	ID    string     `json:"id"`
	Name  string     `json:"name"`
	Items []ViewItem `json:"items"`
}

// View is one dashboard as an app shows it.
type View struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	Description string     `json:"description,omitempty"`
	Items       []ViewItem `json:"items"`
	Sections    []Section  `json:"sections"`
}

// Payload is everything one person's apps get.
type Payload struct {
	Dashboards []View            `json:"dashboards"`
	Images     map[string]string `json:"images"`  // image id -> data URL
	Servers    map[string]string `json:"servers"` // server id -> name, for "connect first"
	Version    string            `json:"version"` // changes whenever anything above does
}

type dashRow struct {
	ID                string         `db:"id"`
	Name              string         `db:"name"`
	Description       sql.NullString `db:"description"`
	ShowResourceItems bool           `db:"show_resource_items"`
	SortOrder         int            `db:"sort_order"`
}

// Build returns the dashboards one person sees. With none assigned, the list
// is empty and the apps show no dashboard at all.
func Build(db *sqlx.DB, userID string) (*Payload, error) {
	p := &Payload{Dashboards: []View{}, Images: map[string]string{}, Servers: map[string]string{}}
	var dashes []dashRow
	if err := db.Select(&dashes, `
		SELECT DISTINCT d.id, d.name, d.description, d.show_resource_items, d.sort_order
		FROM dashboards d
		LEFT JOIN dashboard_users du ON du.dashboard_id = d.id AND du.user_id = ?
		LEFT JOIN dashboard_groups dg ON dg.dashboard_id = d.id
		LEFT JOIN user_groups ug ON ug.group_id = dg.group_id AND ug.user_id = ?
		WHERE du.user_id IS NOT NULL OR ug.user_id IS NOT NULL
		ORDER BY d.sort_order, d.name`, userID, userID); err != nil {
		return nil, err
	}
	if len(dashes) == 0 {
		p.Version = version(p)
		return p, nil
	}

	// Servers this person may use, and through which servers they reach each
	// bundle (only bundles the server still allows count, as for the firewall).
	var servers []struct {
		ID   string `db:"id"`
		Name string `db:"name"`
	}
	if err := db.Select(&servers, `
		SELECT s.id, s.name FROM user_server_access usa
		JOIN wg_servers s ON s.id = usa.server_id
		WHERE usa.user_id = ? AND s.is_active = 1 ORDER BY s.name`, userID); err != nil {
		return nil, err
	}
	allowed := map[string]bool{}
	allServerIDs := []string{}
	for _, s := range servers {
		allowed[s.ID] = true
		allServerIDs = append(allServerIDs, s.ID)
	}
	var reach []struct {
		ServerID string `db:"server_id"`
		BundleID string `db:"bundle_id"`
		Name     string `db:"name"`
	}
	if err := db.Select(&reach, `
		SELECT uba.server_id, uba.bundle_id, rg.name
		FROM user_bundle_access uba
		JOIN server_bundle_access sba ON sba.server_id = uba.server_id AND sba.bundle_id = uba.bundle_id
		JOIN resource_groups rg ON rg.id = uba.bundle_id
		WHERE uba.user_id = ?`, userID); err != nil {
		return nil, err
	}
	bundleServers := map[string][]string{}
	bundleName := map[string]string{}
	for _, r := range reach {
		if !allowed[r.ServerID] {
			continue
		}
		bundleServers[r.BundleID] = appendUnique(bundleServers[r.BundleID], r.ServerID)
		bundleName[r.BundleID] = r.Name
	}
	resourceServers := map[string][]string{}
	resourceName := map[string]string{}
	if len(bundleServers) > 0 {
		ids := keys(bundleServers)
		q, args, err := sqlx.In(`
			SELECT rgm.resource_group_id AS bundle_id, r.id, r.name
			FROM resource_group_members rgm JOIN resources r ON r.id = rgm.resource_id
			WHERE rgm.resource_group_id IN (?)`, ids)
		if err != nil {
			return nil, err
		}
		var members []struct {
			BundleID string `db:"bundle_id"`
			ID       string `db:"id"`
			Name     string `db:"name"`
		}
		if err := db.Select(&members, db.Rebind(q), args...); err != nil {
			return nil, err
		}
		for _, m := range members {
			for _, sid := range bundleServers[m.BundleID] {
				resourceServers[m.ID] = appendUnique(resourceServers[m.ID], sid)
			}
			resourceName[m.ID] = m.Name
		}
	}

	// All items that can show: the dashboards' own, and those of reachable
	// bundles and resources.
	dashIDs := make([]string, len(dashes))
	for i, d := range dashes {
		dashIDs[i] = d.ID
	}
	items, err := loadItems(db, OwnerDashboard, dashIDs)
	if err != nil {
		return nil, err
	}
	bundleItems, err := loadItems(db, OwnerBundle, keys(bundleServers))
	if err != nil {
		return nil, err
	}
	resourceItems, err := loadItems(db, OwnerResource, keys(resourceServers))
	if err != nil {
		return nil, err
	}

	images := map[string]bool{}
	usedServers := map[string]bool{}
	view := func(it Item, via []string) ViewItem {
		v := ViewItem{ID: it.ID, Kind: it.Kind, Title: it.Title, URL: it.URL, Icon: it.Icon, Color: it.Color, NeedsVPN: it.NeedsVPN}
		if it.Description != nil {
			v.Description = *it.Description
		}
		if it.ImageID != nil {
			v.ImageID = *it.ImageID
			images[*it.ImageID] = true
		}
		if it.NeedsVPN {
			switch {
			case it.OwnerType != OwnerDashboard:
				v.ServerIDs = via
			case it.ServerID != nil:
				if allowed[*it.ServerID] {
					v.ServerIDs = []string{*it.ServerID}
				} else {
					v.ServerIDs = []string{} // its server isn't one of theirs
				}
			default:
				v.ServerIDs = allServerIDs
			}
			for _, s := range v.ServerIDs {
				usedServers[s] = true
			}
		}
		return v
	}

	var sections []Section
	for _, id := range sortedByName(bundleItems, bundleName) {
		s := Section{Type: OwnerBundle, ID: id, Name: bundleName[id]}
		for _, it := range bundleItems[id] {
			s.Items = append(s.Items, view(it, bundleServers[id]))
		}
		sections = append(sections, s)
	}
	for _, id := range sortedByName(resourceItems, resourceName) {
		s := Section{Type: OwnerResource, ID: id, Name: resourceName[id]}
		for _, it := range resourceItems[id] {
			s.Items = append(s.Items, view(it, resourceServers[id]))
		}
		sections = append(sections, s)
	}

	for _, d := range dashes {
		v := View{ID: d.ID, Name: d.Name, Items: []ViewItem{}, Sections: []Section{}}
		if d.Description.Valid {
			v.Description = d.Description.String
		}
		for _, it := range items[d.ID] {
			v.Items = append(v.Items, view(it, nil))
		}
		if d.ShowResourceItems && sections != nil {
			v.Sections = sections
		}
		p.Dashboards = append(p.Dashboards, v)
	}

	for _, s := range servers {
		if usedServers[s.ID] {
			p.Servers[s.ID] = s.Name
		}
	}
	if len(images) > 0 {
		q, args, err := sqlx.In(`SELECT id, content_type, data FROM dashboard_images WHERE id IN (?)`, keys(images))
		if err != nil {
			return nil, err
		}
		var rows []struct {
			ID          string `db:"id"`
			ContentType string `db:"content_type"`
			Data        []byte `db:"data"`
		}
		if err := db.Select(&rows, db.Rebind(q), args...); err != nil {
			return nil, err
		}
		for _, r := range rows {
			p.Images[r.ID] = DataURL(r.ContentType, r.Data)
		}
	}
	p.Version = version(p)
	return p, nil
}

// DataURL encodes an image for JSON.
func DataURL(contentType string, data []byte) string {
	return "data:" + contentType + ";base64," + base64.StdEncoding.EncodeToString(data)
}

func loadItems(db *sqlx.DB, ownerType string, ownerIDs []string) (map[string][]Item, error) {
	out := map[string][]Item{}
	if len(ownerIDs) == 0 {
		return out, nil
	}
	q, args, err := sqlx.In(`SELECT `+ItemColumns+` FROM dashboard_items
		WHERE owner_type = ? AND owner_id IN (?) ORDER BY sort_order, created_at`, ownerType, ownerIDs)
	if err != nil {
		return nil, err
	}
	var rows []Item
	if err := db.Select(&rows, db.Rebind(q), args...); err != nil {
		return nil, err
	}
	for _, it := range rows {
		// Checked again on the way out: a tile stored under older, looser
		// rules is left out rather than sent to the apps. One from before links
		// were stored encoded is sent encoded.
		check := it
		if Validate(&check) != nil {
			continue
		}
		it.URL = check.URL
		out[it.OwnerID] = append(out[it.OwnerID], it)
	}
	return out, nil
}

func sortedByName(m map[string][]Item, names map[string]string) []string {
	ids := make([]string, 0, len(m))
	for id := range m {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool {
		a, b := strings.ToLower(names[ids[i]]), strings.ToLower(names[ids[j]])
		if a != b {
			return a < b
		}
		return ids[i] < ids[j]
	})
	return ids
}

func keys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func appendUnique(list []string, v string) []string {
	if contains(list, v) {
		return list
	}
	return append(list, v)
}

func version(p *Payload) string {
	cp := *p
	cp.Version = ""
	b, _ := json.Marshal(cp)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:8])
}

func isLetter(b byte) bool { return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') }
