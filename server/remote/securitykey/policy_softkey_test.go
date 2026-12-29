//go:build softkey

package securitykey_test

import (
	"path/filepath"
	"testing"

	"proidentity/remote/approval"
	"proidentity/remote/securitykey"
	"proidentity/remote/securitykey/softkey"
	"proidentity/remote/text"
)

// On a test machine the app has the software key in a file, and server and device accept it,
// each in its own process.
func TestSoftwareKeyInAFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "keys", "one.json")
	open := func() securitykey.Token {
		k, err := softkey.OpenToken(path)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	v := text.ApprovalRegisterKey{Server: text.ID{1}, Person: "ann", Username: "ann", OneTimeValue: text.OneTimeValue{Random: text.Random{1}}}
	object, err := open().Register(t.Context(), v, nil)
	if err != nil {
		t.Fatal(err)
	}
	k, err := securitykey.Policy().Check(v, object, nil)
	if err != nil {
		t.Fatal(err)
	}
	s, _, err := open().Sign(t.Context(), v, []approval.Key{k.Key}, nil) // the next day
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := approval.Check([]approval.Key{k.Key}, v, s); err != nil {
		t.Error(err)
	}
	if _, err := open().Register(t.Context(), v, [][]byte{k.Credential}); err == nil {
		t.Error("registered twice")
	}
}

// Two people use the same key: each registers it for himself, and then signs only with his own registration.
func TestOneKeyForTwo(t *testing.T) {
	key := softkey.File(filepath.Join(t.TempDir(), "keys", "one.json"))
	var keys []approval.Key
	for _, person := range []string{"ann", "bob"} {
		v := text.ApprovalRegisterKey{Server: text.ID{1}, Person: person, Username: person, OneTimeValue: text.OneTimeValue{Random: text.Random{1}}}
		object, err := key.Register(t.Context(), v, nil)
		if err != nil {
			t.Fatal(err)
		}
		k, err := securitykey.Policy().Check(v, object, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := key.Register(t.Context(), v, [][]byte{k.Credential}); err == nil {
			t.Error(person, "has registered it twice")
		}
		keys = append(keys, k.Key)
	}
	for i := range keys {
		v := text.ApprovalRegisterKey{Server: text.ID{2}, Person: keys[i].Person, Username: keys[i].Person, OneTimeValue: text.OneTimeValue{Random: text.Random{2}}}
		s, _, err := key.Sign(t.Context(), v, keys[i:i+1], nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := approval.Check(keys[i:i+1], v, s); err != nil {
			t.Error(err)
		}
		if _, _, err := approval.Check(keys[1-i:2-i], v, s); err == nil {
			t.Error("the yes of one counts for the other")
		}
	}
}
