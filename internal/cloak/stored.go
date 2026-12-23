package cloak

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// Stored copies. A client's APPEND (Sent, Drafts) reaches the provider
// encrypted to the sender, so it is crypto mail. When such a copy comes
// back as new mail in a folder that sender authentication checks, it has
// no verdict: the provider did not deliver it. A provider can do that
// itself, for example Dovecot's lazy_expunge, which copies each message a
// client deletes to a folder of its own, so every draft Mail replaces
// came back. Without a verdict, crypto mail waits in Junk, so those
// drafts went to Junk and stayed there.
//
// The bridge puts HeaderStored first on each copy it encrypts, with an
// HMAC of the rest of the message, keyed with a secret in state_dir.
// Only the bridge can make it, so a copy that carries a valid one is the
// user's own and is exempt from the strict check. Its keys are not
// learned: that needs a DMARC pass, which a stored copy never has.
const HeaderStored = "X-Mailcloak-Stored"

// storedKeyFile is the HMAC secret's file in state_dir.
const storedKeyFile = "stored-key"

// loadStoredKey reads the HMAC secret from dir, and makes it on first use.
func loadStoredKey(dir string) ([]byte, error) {
	path := filepath.Join(dir, storedKeyFile)
	b, err := os.ReadFile(path)
	if err == nil {
		if len(b) != sha256.Size {
			return nil, fmt.Errorf("%s: %d bytes, want %d", path, len(b), sha256.Size)
		}
		return b, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	b = make([]byte, sha256.Size)
	rand.Read(b)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return nil, err
	}
	if err := os.Rename(tmp, path); err != nil {
		return nil, err
	}
	return b, nil
}

func (c *Cloak) storedTag(msg []byte) string {
	m := hmac.New(sha256.New, c.StoredKey)
	m.Write(msg)
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// markStored puts HeaderStored on a copy the bridge encrypted. Without a
// secret (no state_dir), it returns msg as it is.
func (c *Cloak) markStored(msg []byte) []byte {
	if c.StoredKey == nil {
		return msg
	}
	return append([]byte(HeaderStored+": "+c.storedTag(msg)+"\r\n"), msg...)
}

// unmarkStored reports whether raw starts with a valid HeaderStored, and
// returns raw without it if so.
func (c *Cloak) unmarkStored(raw []byte) ([]byte, bool) {
	if c.StoredKey == nil {
		return raw, false
	}
	prefix := []byte(HeaderStored + ": ")
	if len(raw) < len(prefix) || !bytes.EqualFold(raw[:len(prefix)], prefix) {
		return raw, false
	}
	end := bytes.IndexByte(raw, '\n')
	if end < 0 {
		return raw, false
	}
	tag := bytes.TrimRight(raw[len(prefix):end], "\r")
	rest := raw[end+1:]
	if !hmac.Equal(tag, []byte(c.storedTag(rest))) {
		return raw, false
	}
	return rest, true
}
