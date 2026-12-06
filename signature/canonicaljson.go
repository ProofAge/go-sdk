package signature

import (
	"strconv"
	"strings"
	"unicode/utf8"
)

// CanonicalizeJSON re-encodes a JSON document the way JSON.stringify(JSON.parse(x))
// does, which is what the webhook sender's canonical form comes to (PHP's
// JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE, except for U+2028 and U+2029):
//
//   - whitespace outside strings is removed;
//   - object key order and duplicate keys are kept as written;
//   - strings are decoded and written again: quote and backslash escaped, \b \f \n \r \t
//     as such, other control characters as \u00xx (lower-case hex), everything else
//     (slash, non-ASCII, U+2028) as raw UTF-8; a lone surrogate escape stays escaped;
//   - numbers, true, false and null are copied as written.
//
// It returns ok == false when the input is not valid JSON, not valid UTF-8, or nested
// deeper than 64 levels (real payloads are under 6). The scanner is iterative, with an
// explicit stack, because it runs on unauthenticated input before the signature is known
// good and must not exhaust the stack of a small runtime such as TinyGo.
func CanonicalizeJSON(doc []byte) (canonical string, ok bool) {
	if !utf8.Valid(doc) {
		return "", false
	}
	p := &jsonScanner{src: doc}
	var stack []byte // '{' or '[' of each open container
	p.skipSpace()
	for {
		opened, ok := p.value(&stack)
		if !ok {
			return "", false
		}
		if opened {
			continue
		}
		// A value is complete: close containers and move to the next member.
		for {
			if len(stack) == 0 {
				p.skipSpace()
				if p.pos != len(p.src) {
					return "", false
				}
				return p.out.String(), true
			}
			p.skipSpace()
			if p.pos >= len(p.src) {
				return "", false
			}
			top := stack[len(stack)-1]
			c := p.src[p.pos]
			if c == ',' {
				p.pos++
				p.out.WriteByte(',')
				p.skipSpace()
				if top == '{' && !p.key() {
					return "", false
				}
				break
			}
			if (top == '{' && c == '}') || (top == '[' && c == ']') {
				p.pos++
				p.out.WriteByte(c)
				stack = stack[:len(stack)-1]
				continue
			}
			return "", false
		}
	}
}

const maxJSONDepth = 64

type jsonScanner struct {
	src []byte
	pos int
	out strings.Builder
}

func (p *jsonScanner) skipSpace() {
	for p.pos < len(p.src) {
		switch p.src[p.pos] {
		case ' ', '\t', '\n', '\r':
			p.pos++
		default:
			return
		}
	}
}

// key reads an object key and its colon, then the space before the member's value.
func (p *jsonScanner) key() bool {
	if p.pos >= len(p.src) || p.src[p.pos] != '"' || !p.str() {
		return false
	}
	p.skipSpace()
	if p.pos >= len(p.src) || p.src[p.pos] != ':' {
		return false
	}
	p.pos++
	p.out.WriteByte(':')
	p.skipSpace()
	return true
}

// value reads one value. A scalar or an empty container is complete (opened is false); a
// non-empty container is pushed on the stack, its opener written and, for an object, its
// first key read, so the caller reads the first member's value next (opened is true).
func (p *jsonScanner) value(stack *[]byte) (opened, ok bool) {
	if p.pos >= len(p.src) {
		return false, false
	}
	switch c := p.src[p.pos]; {
	case c == '{' || c == '[':
		closer := byte('}')
		if c == '[' {
			closer = ']'
		}
		if len(*stack) >= maxJSONDepth {
			return false, false
		}
		p.pos++
		p.out.WriteByte(c)
		p.skipSpace()
		if p.pos < len(p.src) && p.src[p.pos] == closer {
			p.pos++
			p.out.WriteByte(closer)
			return false, true
		}
		*stack = append(*stack, c)
		if c == '{' && !p.key() {
			return false, false
		}
		return true, true
	case c == '"':
		return false, p.str()
	case c == '-' || c >= '0' && c <= '9':
		return false, p.number()
	case c == 't':
		return false, p.literal("true")
	case c == 'f':
		return false, p.literal("false")
	case c == 'n':
		return false, p.literal("null")
	}
	return false, false
}

func (p *jsonScanner) literal(word string) bool {
	end := p.pos + len(word)
	if end > len(p.src) || string(p.src[p.pos:end]) != word {
		return false
	}
	p.pos += len(word)
	p.out.WriteString(word)
	return true
}

// number copies a JSON number as written, after checking the JSON grammar.
func (p *jsonScanner) number() bool {
	start := p.pos
	if p.src[p.pos] == '-' {
		p.pos++
	}
	if p.pos >= len(p.src) {
		return false
	}
	switch {
	case p.src[p.pos] == '0':
		p.pos++
	case p.src[p.pos] >= '1' && p.src[p.pos] <= '9':
		p.digits()
	default:
		return false
	}
	if p.pos < len(p.src) && p.src[p.pos] == '.' {
		p.pos++
		if p.digits() == 0 {
			return false
		}
	}
	if p.pos < len(p.src) && (p.src[p.pos] == 'e' || p.src[p.pos] == 'E') {
		p.pos++
		if p.pos < len(p.src) && (p.src[p.pos] == '+' || p.src[p.pos] == '-') {
			p.pos++
		}
		if p.digits() == 0 {
			return false
		}
	}
	p.out.Write(p.src[start:p.pos])
	return true
}

func (p *jsonScanner) digits() int {
	n := 0
	for p.pos < len(p.src) && p.src[p.pos] >= '0' && p.src[p.pos] <= '9' {
		p.pos++
		n++
	}
	return n
}

func (p *jsonScanner) hex4() (rune, bool) {
	if p.pos+4 > len(p.src) {
		return 0, false
	}
	var v rune
	for _, c := range p.src[p.pos : p.pos+4] {
		var d byte
		switch {
		case c >= '0' && c <= '9':
			d = c - '0'
		case c >= 'a' && c <= 'f':
			d = c - 'a' + 10
		case c >= 'A' && c <= 'F':
			d = c - 'A' + 10
		default:
			return 0, false
		}
		v = v<<4 | rune(d)
	}
	p.pos += 4
	return v, true
}

// str reads a string at p.pos (on the opening quote) and writes its canonical form.
func (p *jsonScanner) str() bool {
	p.pos++ // opening quote
	p.out.WriteByte('"')
	for {
		if p.pos >= len(p.src) {
			return false
		}
		c := p.src[p.pos]
		switch {
		case c == '"':
			p.pos++
			p.out.WriteByte('"')
			return true
		case c < 0x20:
			return false
		case c == '\\':
			p.pos++
			if p.pos >= len(p.src) {
				return false
			}
			esc := p.src[p.pos]
			p.pos++
			switch esc {
			case '"', '\\', '/', 'b', 'f', 'n', 'r', 't':
				p.writeRune(map[byte]rune{'"': '"', '\\': '\\', '/': '/', 'b': '\b', 'f': '\f', 'n': '\n', 'r': '\r', 't': '\t'}[esc])
			case 'u':
				r, ok := p.hex4()
				if !ok {
					return false
				}
				if r >= 0xD800 && r <= 0xDBFF {
					// A high surrogate pairs with a following \uDC00-\uDFFF escape.
					if p.pos+6 <= len(p.src) && p.src[p.pos] == '\\' && p.src[p.pos+1] == 'u' {
						save := p.pos
						p.pos += 2
						lo, ok := p.hex4()
						if ok && lo >= 0xDC00 && lo <= 0xDFFF {
							p.writeRune(0x10000 + (r-0xD800)<<10 + (lo - 0xDC00))
							continue
						}
						p.pos = save
					}
					p.writeLoneSurrogate(r)
				} else if r >= 0xDC00 && r <= 0xDFFF {
					p.writeLoneSurrogate(r)
				} else {
					p.writeRune(r)
				}
			default:
				return false
			}
		default:
			// Copy the raw UTF-8 sequence (the whole document was checked as UTF-8).
			_, size := utf8.DecodeRune(p.src[p.pos:])
			p.out.Write(p.src[p.pos : p.pos+size])
			p.pos += size
		}
	}
}

func (p *jsonScanner) writeLoneSurrogate(r rune) {
	p.out.WriteString(`\u`)
	p.out.WriteString(strconv.FormatInt(int64(r), 16))
}

func (p *jsonScanner) writeRune(r rune) {
	switch r {
	case '"':
		p.out.WriteString(`\"`)
	case '\\':
		p.out.WriteString(`\\`)
	case '\b':
		p.out.WriteString(`\b`)
	case '\f':
		p.out.WriteString(`\f`)
	case '\n':
		p.out.WriteString(`\n`)
	case '\r':
		p.out.WriteString(`\r`)
	case '\t':
		p.out.WriteString(`\t`)
	default:
		if r < 0x20 {
			const hexDigits = "0123456789abcdef"
			p.out.WriteString(`\u00`)
			p.out.WriteByte(hexDigits[r>>4])
			p.out.WriteByte(hexDigits[r&0xF])
			return
		}
		p.out.WriteRune(r)
	}
}
