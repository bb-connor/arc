package invariants

// Authority roles a binding verifier pins keys for. The text values match
// chio_core_types::crypto::AuthorityRole::as_str.
const (
	RoleReceipt    = "receipt"
	RoleCapability = "capability"
)

type pinnedKey struct {
	role string
	key  PublicKey
}

// TrustedKeys is a verifier's own policy: a key table and the role each pinned key may sign
// for. It mirrors chio-binding-helpers trusted_keys. Keys an artifact carries are never a
// trust input.
type TrustedKeys struct {
	pins map[KeyID]pinnedKey
}

// NewTrustedKeys builds the policy from key-table entries [key id, pk1. text] and pins
// [role, key id]. Every entry's id must be the id of its key, no id may repeat, the pin list
// must be non-empty, every pin must name a key in the table, and one key may serve only one
// role.
func NewTrustedKeys(keys [][2]string, pins [][2]string) (*TrustedKeys, error) {
	table := make(map[KeyID]PublicKey, len(keys))
	for _, entry := range keys {
		claimed, err := ParseKeyID(entry[0])
		if err != nil {
			return nil, err
		}
		key, err := ParsePublicKey(entry[1])
		if err != nil {
			return nil, err
		}
		if key.ID() != claimed {
			return nil, newInvariantError("invalid_key_id", "key set entry holds a key with another id")
		}
		if _, repeated := table[claimed]; repeated {
			return nil, newInvariantError("invalid_key_id", "key set repeats a key id")
		}
		table[claimed] = key
	}
	if len(pins) == 0 {
		return nil, newInvariantError("invalid_key_id", "empty trust policy")
	}
	trusted := &TrustedKeys{pins: make(map[KeyID]pinnedKey, len(pins))}
	for _, pin := range pins {
		id, err := ParseKeyID(pin[1])
		if err != nil {
			return nil, err
		}
		key, ok := table[id]
		if !ok {
			return nil, newInvariantError("unresolved_signer", "pinned key is not in the key table")
		}
		if _, repeated := trusted.pins[id]; repeated {
			return nil, newInvariantError("invalid_key_id", "duplicate role key")
		}
		trusted.pins[id] = pinnedKey{role: pin[0], key: key}
	}
	return trusted, nil
}

// resolve returns the key pinned for role under id.
func (trusted *TrustedKeys) resolve(role string, signer string) (PublicKey, error) {
	id, err := ParseKeyID(signer)
	if err != nil {
		return PublicKey{}, err
	}
	if trusted == nil {
		return PublicKey{}, newInvariantError("unresolved_signer", "no trust policy")
	}
	pinned, ok := trusted.pins[id]
	if !ok || pinned.role != role {
		return PublicKey{}, newInvariantError("unresolved_signer", "signer is not pinned for role "+role)
	}
	if pinned.key.ID() != id {
		return PublicKey{}, newInvariantError("signer_key_mismatch", "pinned key does not have the signer's id")
	}
	return pinned.key, nil
}
