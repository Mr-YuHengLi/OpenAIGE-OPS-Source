package state

// A 5188 declaration is evidence, not a new grant. The original service owns
// outstanding requests, replay protection, clocks, expiry and staged releases.
// No code in the request signer or the capability checks consumes these fields.
import (
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

type LegacyRegistration struct {
	Name, Witness                                string
	Recorded, Granted, LastAck, Revoked, Deleted int64
	Actions                                      []string
	Site, Mode                                   string
	Expires                                      int64
	Stage, Back, StaticGeneration                bool
}

func (client oldClient) validDeclaration(site string) bool {
	record := client.Registration
	hasKey := digestPattern.MatchString(client.Fingerprint)
	if record == nil {
		return oldSlot.MatchString(client.Slot) && hasKey && slices.Contains([]string{"active", "expired", "revoked", "pending"}, client.Status)
	}
	if client.Slot != "default" && !oldSlot.MatchString(client.Slot) {
		return false
	}
	if len(record.Name) > 120 || !utf8.ValidString(record.Name) || record.Name != strings.TrimSpace(record.Name) ||
		strings.IndexFunc(record.Name, func(r rune) bool { return !unicode.IsPrint(r) }) >= 0 ||
		!digestPattern.MatchString(record.Witness) || record.Recorded <= 0 || record.Recorded > 253402300799 ||
		record.Actions == nil {
		return false
	}
	for _, ts := range []int64{record.Granted, record.LastAck, record.Revoked, record.Deleted} {
		if ts < 0 || ts > record.Recorded {
			return false
		}
	}
	if record.LastAck != 0 && (record.Granted == 0 || record.LastAck < record.Granted) {
		return false
	}
	if client.Status == "active" {
		if !hasKey || record.Granted == 0 || record.Revoked != 0 || record.Deleted != 0 {
			return false
		}
	} else {
		if client.Fingerprint != "" || record.Granted > record.Revoked || record.LastAck > record.Revoked ||
			record.Mode != "" {
			return false
		}
		switch client.Status {
		case "pending":
			if record.Revoked != 0 || record.Deleted != 0 {
				return false
			}
		case "revoked":
			if record.Revoked == 0 || record.Deleted != 0 {
				return false
			}
		case "deleted":
			if record.Deleted == 0 || record.Deleted < record.Revoked {
				return false
			}
		default:
			return false
		}
	}
	if record.Mode == "" {
		return len(record.Actions) == 0 && record.Site == "" && record.Expires == 0 &&
			!record.Stage && !record.Back && !record.StaticGeneration
	}
	if record.Site != site || record.Expires < 1 || record.Expires > 253402300799 || len(record.Actions) == 0 ||
		!slices.IsSorted(record.Actions) || record.Stage && record.Back {
		return false
	}
	has := func(k string) bool { return slices.Contains(record.Actions, k) }
	if record.Back && !has("rollback") || record.Stage && !has("publish") ||
		record.StaticGeneration && !has("site.file.write") && !has("site.file.organize") {
		return false
	}
	readable := []string{"read"}
	switch record.Mode {
	case "inspect":
		return slices.Equal(readable, record.Actions)
	case "restart":
		return slices.Equal([]string{"read", "restart"}, record.Actions)
	case "publish":
		return slices.Equal([]string{"publish", "read", "rollback"}, record.Actions)
	case "operate":
		return slices.Equal([]string{"publish", "read", "restart", "rollback"}, record.Actions)
	case "custom":
		for i, key := range record.Actions {
			if i > 0 && key == record.Actions[i-1] {
				return false
			}
			switch key {
			case "read", "restart", "publish", "rollback", "site.file.write", "site.file.organize":
			default:
				return false
			}
		}
		return !has("rollback") || has("publish")
	default:
		return false
	}
}
