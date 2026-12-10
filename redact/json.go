package redact

import (
	"bytes"
	"encoding/json"
)

// A JSONRule says which strings of a JSON document are matched. Nil matches
// every string, keys included: a request body, which is all conversation.
type JSONRule struct {
	// Own are the keys whose values AgentBus made itself (an event's kind and
	// ids): their values are never matched, a list's or an object's whole, so a value that was remembered
	// by mistake cannot change them. A key's name is AgentBus's too, so keys
	// are not matched either, except under Free.
	Own map[string]bool
	// Free are the keys whose values are any JSON, made by someone else (a
	// program's data, a tool's input): every string under them is matched,
	// keys included, whatever its name.
	Free map[string]bool
}

// walkStrings is b, JSON, with each string the rule matches passed through
// f as its decoded text. A string f changes is encoded again; every other
// byte is kept as it was, so a number, a key, white space and escapes stay as
// they were. b that is not valid JSON is matched as plain text, whole.
func walkStrings(b []byte, rule *JSONRule, f func(string) string) []byte {
	if !json.Valid(b) {
		return []byte(f(string(b)))
	}
	type level struct {
		object  bool
		free    bool // under a Free key
		own     bool // under an Own key: nothing in it is matched
		freeVal bool // the current key's value is under a Free key
		ownVal  bool // the current key's value is AgentBus's own
	}
	var stackBuf [16]level
	stack := stackBuf[:0]
	free := rule == nil
	var out []byte
	copied := 0
	expectKey := false
	for i := 0; i < len(b); {
		c := b[i]
		switch c {
		case '"':
			j := i + 1
			hasEscape := false
			for b[j] != '"' {
				if b[j] == '\\' {
					hasEscape = true
					j++
				}
				j++
			}
			top := len(stack) - 1
			switch {
			case top >= 0 && stack[top].own:
				expectKey = false
			case expectKey:
				matchKey := free || (top >= 0 && stack[top].free)
				if matchKey {
					s := decodeJSONString(b[i:j+1], hasEscape)
					out, copied = maybeReplaceString(out, b, copied, i, j+1, s, f)
					if top >= 0 {
						stack[top].freeVal = rule != nil && rule.Free[s]
						stack[top].ownVal = false
					}
				} else if top >= 0 {
					if hasEscape {
						s := decodeJSONString(b[i:j+1], true)
						stack[top].freeVal = rule != nil && rule.Free[s]
						stack[top].ownVal = !stack[top].free && rule != nil && rule.Own[s]
					} else {
						raw := b[i+1 : j]
						stack[top].freeVal = rule != nil && rule.Free[string(raw)]
						stack[top].ownVal = !stack[top].free && rule != nil && rule.Own[string(raw)]
					}
				}
				expectKey = false
			case top >= 0 && stack[top].object && stack[top].ownVal:
				// own value: skip decoding and matching
			default:
				s := decodeJSONString(b[i:j+1], hasEscape)
				out, copied = maybeReplaceString(out, b, copied, i, j+1, s, f)
			}
			i = j + 1
			continue
		case '{', '[':
			fr, own := free, false
			if top := len(stack) - 1; top >= 0 {
				l := stack[top]
				fr = l.free || (l.object && l.freeVal)
				own = l.own || (l.object && l.ownVal)
			}
			stack = append(stack, level{object: c == '{', free: fr, own: own})
			expectKey = c == '{'
		case '}', ']':
			stack = stack[:len(stack)-1]
		case ',':
			expectKey = len(stack) > 0 && stack[len(stack)-1].object
		}
		i++
	}
	if out == nil {
		res := make([]byte, len(b))
		copy(res, b)
		return res
	}
	return append(out, b[copied:]...)
}

func decodeJSONString(tok []byte, hasEscape bool) string {
	if !hasEscape {
		return string(tok[1 : len(tok)-1])
	}
	var s string
	_ = json.Unmarshal(tok, &s) // valid: json.Valid held
	return s
}

func maybeReplaceString(out, b []byte, copied, start, end int, s string, f func(string) string) ([]byte, int) {
	r := f(s)
	if r == s {
		return out, copied
	}
	if out == nil {
		out = make([]byte, 0, len(b))
	}
	out = append(out, b[copied:start]...)
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(r)
	out = append(out, bytes.TrimRight(buf.Bytes(), "\n")...)
	return out, end
}
