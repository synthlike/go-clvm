package clvm

import (
	"encoding/hex"
	"fmt"
	"math/big"
	"strings"
	"unicode"
)

// keywords maps operator names to opcodes for the textual syntax.
var keywords = map[string][]byte{
	"q": {1}, "a": {2}, "i": {3}, "c": {4}, "f": {5}, "r": {6}, "l": {7}, "x": {8},
	"=": {9}, ">s": {10}, "sha256": {11}, "substr": {12}, "strlen": {13}, "concat": {14},
	"+": {16}, "-": {17}, "*": {18}, "/": {19}, "divmod": {20}, ">": {21}, "ash": {22},
	"lsh": {23}, "logand": {24}, "logior": {25}, "logxor": {26}, "lognot": {27},
	"point_add": {29}, "pubkey_for_exp": {30}, "not": {32}, "any": {33}, "all": {34},
	"softfork": {36}, "coinid": {48},
	"g1_add": {29}, "g1_subtract": {49}, "g1_multiply": {50}, "g1_negate": {51},
	"g2_add": {52}, "g2_subtract": {53}, "g2_multiply": {54}, "g2_negate": {55},
	"g1_map": {56}, "g2_map": {57}, "bls_pairing_identity": {58}, "bls_verify": {59},
	"modpow": {60}, "%": {61}, "keccak256": {62}, "sha256tree": {63},
	"secp256k1_verify": {0x13, 0xd6, 0x1f, 0x00},
	"secp256r1_verify": {0x1c, 0x3a, 0x8f, 0x00},
}

type sexpParser struct {
	s   string
	pos int
	// eofCloses lets end of input terminate an open list (used to read the
	// argument lists of the clvm_rs test vectors, which have no outer parens)
	eofCloses bool
}

func (p *sexpParser) skipSpace() {
	for p.pos < len(p.s) {
		c := p.s[p.pos]
		if c == ';' { // comment to end of line
			for p.pos < len(p.s) && p.s[p.pos] != '\n' {
				p.pos++
			}
			continue
		}
		if !unicode.IsSpace(rune(c)) {
			return
		}
		p.pos++
	}
}

// token returns the next token: "(", ")", a quoted string (with quotes), or
// a bare word. It returns "" at end of input.
func (p *sexpParser) token() (string, error) {
	p.skipSpace()
	if p.pos >= len(p.s) {
		return "", nil
	}
	start := p.pos
	switch c := p.s[p.pos]; c {
	case '(', ')':
		p.pos++
		return p.s[start:p.pos], nil
	case '"', '\'':
		end := strings.IndexByte(p.s[p.pos+1:], c)
		if end < 0 {
			return "", fmt.Errorf("unterminated string at offset %d", start)
		}
		p.pos += end + 2
		return p.s[start:p.pos], nil
	}
	for p.pos < len(p.s) {
		c := p.s[p.pos]
		if unicode.IsSpace(rune(c)) || c == '(' || c == ')' {
			break
		}
		p.pos++
	}
	return p.s[start:p.pos], nil
}

// atomBytes converts a word token to atom bytes.
func atomBytes(tok string) ([]byte, error) {
	if tok[0] == '"' || tok[0] == '\'' {
		return []byte(tok[1 : len(tok)-1]), nil
	}
	if len(tok) >= 2 && (tok[:2] == "0x" || tok[:2] == "0X") {
		h := tok[2:]
		if len(h)%2 == 1 {
			h = "0" + h
		}
		b, err := hex.DecodeString(h)
		if err != nil {
			return nil, fmt.Errorf("invalid hex atom %q", tok)
		}
		return b, nil
	}
	if n, ok := new(big.Int).SetString(tok, 10); ok {
		return NumberToBytes(n), nil
	}
	if op, ok := keywords[strings.TrimPrefix(tok, "#")]; ok {
		return op, nil
	}
	// like clvm_tools, other symbols are their own bytes
	return []byte(tok), nil
}

func (p *sexpParser) parseExp(a *Allocator, tok string) (NodePtr, error) {
	switch tok {
	case "":
		return Nil, fmt.Errorf("unexpected end of input")
	case ")":
		return Nil, fmt.Errorf("unexpected ')' at offset %d", p.pos-1)
	case "(":
		return p.parseList(a)
	}
	b, err := atomBytes(tok)
	if err != nil {
		return Nil, err
	}
	return a.NewAtom(b)
}

// parseList parses list elements after "(" up to and including ")".
func (p *sexpParser) parseList(a *Allocator) (NodePtr, error) {
	tok, err := p.token()
	if err != nil {
		return Nil, err
	}
	switch tok {
	case "":
		if p.eofCloses {
			return Nil, nil
		}
		return Nil, fmt.Errorf("missing ')'")
	case ")":
		return Nil, nil
	case ".":
		return Nil, fmt.Errorf("unexpected '.' at offset %d", p.pos-1)
	}
	head, err := p.parseExp(a, tok)
	if err != nil {
		return Nil, err
	}
	// peek for a dotted tail
	save := p.pos
	next, err := p.token()
	if err != nil {
		return Nil, err
	}
	var tail NodePtr
	if next == "." {
		t, err := p.token()
		if err != nil {
			return Nil, err
		}
		if tail, err = p.parseExp(a, t); err != nil {
			return Nil, err
		}
		if t, err = p.token(); err != nil {
			return Nil, err
		}
		if t != ")" {
			return Nil, fmt.Errorf("expected ')' after dotted tail")
		}
	} else {
		p.pos = save
		if tail, err = p.parseList(a); err != nil {
			return Nil, err
		}
	}
	return a.NewPair(head, tail)
}

// ParseSExp parses the textual syntax used by clvm_tools and the clvm_rs
// test files: lists in parentheses with optional dotted tails, decimal
// integers, 0x-prefixed hex, quoted strings, and operator keywords such as
// q, a, + or sha256 (optionally prefixed with #). Other symbols become atoms
// holding their own bytes.
func ParseSExp(a *Allocator, s string) (NodePtr, error) {
	p := &sexpParser{s: s}
	tok, err := p.token()
	if err != nil {
		return Nil, err
	}
	n, err := p.parseExp(a, tok)
	if err != nil {
		return Nil, err
	}
	if tok, err = p.token(); err != nil {
		return Nil, err
	}
	if tok != "" {
		return Nil, fmt.Errorf("trailing input at offset %d", p.pos-len(tok))
	}
	return n, nil
}

func isPrintable(b []byte) bool {
	for _, c := range b {
		if c < 0x20 || c > 0x7e || c == '"' {
			return false
		}
	}
	return true
}

func formatAtom(b []byte) string {
	switch {
	case len(b) == 0:
		return "()"
	case len(b) > 2 && isPrintable(b):
		return `"` + string(b) + `"`
	case len(b) <= 2 && string(NumberToBytes(NumberFromBytes(b))) == string(b):
		return NumberFromBytes(b).String()
	}
	return "0x" + hex.EncodeToString(b)
}

// FormatSExp renders n in the textual syntax. Atoms print as integers when
// short and canonical, as quoted strings when printable, and as hex
// otherwise; operators are not converted back to keywords.
func FormatSExp(a *Allocator, n NodePtr) string {
	var sb strings.Builder
	var write func(NodePtr)
	write = func(n NodePtr) {
		f, r, ok := a.Pair(n)
		if !ok {
			sb.WriteString(formatAtom(a.Atom(n)))
			return
		}
		sb.WriteByte('(')
		write(f)
		for {
			f2, r2, ok := a.Pair(r)
			if !ok {
				break
			}
			sb.WriteByte(' ')
			write(f2)
			r = r2
		}
		if a.AtomLen(r) != 0 {
			sb.WriteString(" . ")
			write(r)
		}
		sb.WriteByte(')')
	}
	write(n)
	return sb.String()
}

// disassemblyKeywords is clvm's KEYWORD_FROM_ATOM table, used by clvm_tools
// when it prints programs. It stops at softfork, so later operators print as
// numbers, exactly as brun shows them.
var disassemblyKeywords = map[string]string{
	"\x01": "q", "\x02": "a", "\x03": "i", "\x04": "c", "\x05": "f", "\x06": "r", "\x07": "l",
	"\x08": "x", "\x09": "=", "\x0a": ">s", "\x0b": "sha256", "\x0c": "substr", "\x0d": "strlen",
	"\x0e": "concat", "\x10": "+", "\x11": "-", "\x12": "*", "\x13": "/", "\x14": "divmod",
	"\x15": ">", "\x16": "ash", "\x17": "lsh", "\x18": "logand", "\x19": "logior",
	"\x1a": "logxor", "\x1b": "lognot", "\x1d": "point_add", "\x1e": "pubkey_for_exp",
	"\x20": "not", "\x21": "any", "\x22": "all", "\x24": "softfork",
}

// Disassemble renders n like clvm_tools' disassemble: as FormatSExp, but
// the first element of each list is printed as an operator keyword when it
// names one.
func Disassemble(a *Allocator, n NodePtr) string {
	var sb strings.Builder
	var write func(n NodePtr, keyword bool)
	write = func(n NodePtr, keyword bool) {
		f, r, ok := a.Pair(n)
		if !ok {
			b := a.Atom(n)
			if kw, found := disassemblyKeywords[string(b)]; keyword && found {
				sb.WriteString(kw)
			} else {
				sb.WriteString(formatAtom(b))
			}
			return
		}
		sb.WriteByte('(')
		write(f, true)
		for {
			f2, r2, ok := a.Pair(r)
			if !ok {
				break
			}
			sb.WriteByte(' ')
			write(f2, false)
			r = r2
		}
		if a.AtomLen(r) != 0 {
			sb.WriteString(" . ")
			write(r, false)
		}
		sb.WriteByte(')')
	}
	write(n, false)
	return sb.String()
}
