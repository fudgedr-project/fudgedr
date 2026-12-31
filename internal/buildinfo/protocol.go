package buildinfo

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
)

// ProtocolVersion is the compiled coordinator-to-peer protocol version.
const ProtocolVersion = 1

// ErrProtocolVersion is wrapped by every coordinator-to-peer protocol version
// validation error so callers can map them to exit code 2.
var ErrProtocolVersion = errors.New("coordinator-to-peer protocol version mismatch")

const syncRemediation = "rerun 'fudgectl sync' until it exits 0 to converge all hosts"

// PeerProtocolError returns the fail-closed error for a peer rejecting a
// coordinator-supplied protocol version.
func PeerProtocolError(coordinatorVersion string) error {
	return fmt.Errorf("%w: coordinator protocol version %s, peer protocol version %d; %s",
		ErrProtocolVersion, coordinatorVersion, ProtocolVersion, syncRemediation)
}

// CoordinatorProtocolError returns the fail-closed error for a coordinator
// rejecting a peer-reported protocol version.
func CoordinatorProtocolError(peerVersion string) error {
	return fmt.Errorf("%w: coordinator protocol version %d, peer protocol version %s; %s",
		ErrProtocolVersion, ProtocolVersion, peerVersion, syncRemediation)
}

// ValidateProtocolFlagValues validates exactly one --protocol-version flag
// value against the compiled peer protocol version.
func ValidateProtocolFlagValues(values []string) error {
	if len(values) == 0 {
		return PeerProtocolError("missing")
	}
	if len(values) > 1 {
		return PeerProtocolError("duplicate")
	}
	value := values[0]
	parsed, err := strconv.Atoi(value)
	if err != nil {
		return PeerProtocolError(fmt.Sprintf("malformed %q", value))
	}
	if parsed != ProtocolVersion {
		return PeerProtocolError(strconv.Itoa(parsed))
	}
	return nil
}

// ValidateOptionalProtocolFlagValues validates --protocol-version when present
// and accepts its absence for direct handler invocations that rely on the
// payload field.
func ValidateOptionalProtocolFlagValues(values []string) error {
	if len(values) == 0 {
		return nil
	}
	return ValidateProtocolFlagValues(values)
}

// ValidatePeerPayloadProtocolVersion validates the top-level protocol_version
// field in a JSON object request payload. Missing, duplicate, malformed, and
// mismatched values fail closed.
func ValidatePeerPayloadProtocolVersion(payload []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(payload))
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delim, ok := token.(json.Delim)
	if !ok || delim != '{' {
		return PeerProtocolError("missing")
	}
	found := 0
	value := ""
	for decoder.More() {
		keyToken, err := decoder.Token()
		if err != nil {
			return err
		}
		key, ok := keyToken.(string)
		if !ok {
			return fmt.Errorf("malformed JSON payload")
		}
		if key != "protocol_version" {
			var discard json.RawMessage
			if err := decoder.Decode(&discard); err != nil {
				return err
			}
			continue
		}
		found++
		var raw json.RawMessage
		if err := decoder.Decode(&raw); err != nil {
			return err
		}
		value = payloadProtocolValue(raw)
	}
	if found == 0 {
		return PeerProtocolError("missing")
	}
	if found > 1 {
		return PeerProtocolError("duplicate")
	}
	if value != strconv.Itoa(ProtocolVersion) {
		return PeerProtocolError(value)
	}
	return nil
}

func payloadProtocolValue(raw json.RawMessage) string {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		return "malformed"
	}
	var parsed int64
	if err := json.Unmarshal(trimmed, &parsed); err != nil {
		return fmt.Sprintf("malformed %s", string(trimmed))
	}
	return strconv.FormatInt(parsed, 10)
}

// ValidateCoordinatorResponseProtocol validates the protocol_version echoed by
// a peer response against the compiled coordinator version.
func ValidateCoordinatorResponseProtocol(version int) error {
	if version == 0 {
		return CoordinatorProtocolError("missing")
	}
	if version != ProtocolVersion {
		return CoordinatorProtocolError(strconv.Itoa(version))
	}
	return nil
}
