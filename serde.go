package clvm

import (
	"bytes"
	"crypto/sha256"
	"math/bits"
)

// Serialization format:
//
//	0xff            a pair; the first and rest follow
//	0xfe            a back-reference (only with back-references enabled):
//	                an atom follows, used as a path into the parse stack
//	0x00..0x7f      a one-byte atom holding that byte
//	0x80            the empty atom
//	10xxxxxx        an atom of up to 63 bytes; the low 6 bits are the length
//	110xxxxx +1     2 length bytes (13 bits), and so on up to 5 length bytes
//
// Lengths must use the shortest encoding, and one-byte atoms below 0x80 must
// use the single-byte form.

const (
	consBoxMarker = 0xff
	backReference = 0xfe
	maxSingleByte = 0x7f

	// DefaultSerializeLimit is the output size limit of NodeToBytes, the
	// same as clvm_rs's node_to_bytes.
	DefaultSerializeLimit = 2_000_000
)

type byteReader struct {
	b   []byte
	pos int
}

func (r *byteReader) readByte() (byte, error) {
	if r.pos >= len(r.b) {
		return 0, ErrSerialization
	}
	c := r.b[r.pos]
	r.pos++
	return c, nil
}

// decodeSize decodes an atom length prefix whose first byte (with the top bit
// set) has already been read.
func (r *byteReader) decodeSize(initial byte) (uint64, error) {
	offset := bits.LeadingZeros8(^initial)
	if offset >= 7 {
		return 0, ErrSerialization
	}
	size := uint64(initial & (0xff >> offset))
	for i := 1; i < offset; i++ {
		c, err := r.readByte()
		if err != nil {
			return 0, err
		}
		size = size<<8 | uint64(c)
	}
	if size >= 0x400000000 {
		return 0, ErrSerialization
	}
	minSize := [...]uint64{0, 0, 1 << 6, 1 << 13, 1 << 20, 1 << 27, 1 << 34}[offset]
	if size < minSize {
		return 0, ErrNonCanonical
	}
	if size == 1 {
		if r.pos >= len(r.b) {
			return 0, ErrSerialization
		}
		if r.b[r.pos] < 0x80 {
			return 0, ErrNonCanonical
		}
	}
	return size, nil
}

// atomBlob reads an atom's bytes given its first byte.
func (r *byteReader) atomBlob(first byte) ([]byte, error) {
	if first <= maxSingleByte {
		return r.b[r.pos-1 : r.pos], nil
	}
	size, err := r.decodeSize(first)
	if err != nil {
		return nil, err
	}
	if uint64(len(r.b)-r.pos) < size {
		return nil, ErrSerialization
	}
	blob := r.b[r.pos : r.pos+int(size)]
	r.pos += int(size)
	return blob, nil
}

func (r *byteReader) parseAtom(a *Allocator, first byte) (NodePtr, error) {
	switch first {
	case 0x01:
		return a.One(), nil
	case 0x80:
		return Nil, nil
	}
	blob, err := r.atomBlob(first)
	if err != nil {
		return Nil, err
	}
	return a.NewAtom(blob)
}

// NodeFromBytes deserializes a node. The whole input must be consumed.
func NodeFromBytes(a *Allocator, b []byte) (NodePtr, error) {
	r := &byteReader{b: b}
	var values []NodePtr
	ops := []uint8{0} // 0: parse an expression, 1: cons the top two values
	for len(ops) > 0 {
		o := ops[len(ops)-1]
		ops = ops[:len(ops)-1]
		if o == 1 { // cons
			n := len(values)
			p, err := a.NewPair(values[n-2], values[n-1])
			if err != nil {
				return Nil, err
			}
			values = append(values[:n-2], p)
			continue
		}
		c, err := r.readByte()
		if err != nil {
			return Nil, err
		}
		if c == consBoxMarker {
			ops = append(ops, 1, 0, 0)
			continue
		}
		n, err := r.parseAtom(a, c)
		if err != nil {
			return Nil, err
		}
		values = append(values, n)
	}
	if r.pos != len(b) {
		return Nil, ErrSerialization
	}
	return values[0], nil
}

// bufferedValue is a parse-stack entry for back-reference decoding: the value
// and, lazily, the pair representing the stack from this entry downwards.
type bufferedValue struct {
	node    NodePtr
	stack   NodePtr
	hasList bool
}

// NodeFromBytesBackrefs deserializes a node that may contain
// back-references. The parse stack is kept as a slice; pair accounting
// matches the original implementation that kept it as a CLVM list.
func NodeFromBytesBackrefs(a *Allocator, b []byte) (NodePtr, error) {
	r := &byteReader{b: b}
	var values []bufferedValue
	ops := []uint8{0}
	for len(ops) > 0 {
		o := ops[len(ops)-1]
		ops = ops[:len(ops)-1]
		if o == 1 {
			n := len(values)
			p, err := a.NewPair(values[n-2].node, values[n-1].node)
			if err != nil {
				return Nil, err
			}
			if err := a.AddGhostPair(1); err != nil {
				return Nil, err
			}
			values = append(values[:n-2], bufferedValue{node: p})
			continue
		}
		c, err := r.readByte()
		if err != nil {
			return Nil, err
		}
		switch c {
		case consBoxMarker:
			ops = append(ops, 1, 0, 0)
			continue
		case backReference:
			pc, err := r.readByte()
			if err != nil {
				return Nil, err
			}
			path, err := r.atomBlob(pc)
			if err != nil {
				return Nil, err
			}
			n, err := traversePathWithStack(a, path, values)
			if err != nil {
				return Nil, err
			}
			if err := a.AddGhostPair(1); err != nil {
				return Nil, err
			}
			values = append(values, bufferedValue{node: n})
		default:
			n, err := r.parseAtom(a, c)
			if err != nil {
				return Nil, err
			}
			if err := a.AddGhostPair(1); err != nil {
				return Nil, err
			}
			values = append(values, bufferedValue{node: n})
		}
	}
	if r.pos != len(b) {
		return Nil, ErrSerialization
	}
	return values[0].node, nil
}

// traversePathWithStack follows path through the parse stack viewed as a
// CLVM list (top of stack first), materializing list pairs only when the path
// ends on the stack itself.
func traversePathWithStack(a *Allocator, path []byte, stack []bufferedValue) (NodePtr, error) {
	parsingSexp := len(stack) == 0
	argIndex := 0
	if !parsingSexp {
		argIndex = len(stack) - 1
	}
	firstBitByte := firstNonZero(path)
	if firstBitByte >= len(path) {
		return Nil, nil
	}
	lastBitmask := msbMask(path[firstBitByte])
	byteIdx := len(path) - 1
	bitmask := byte(0x01)
	sexp := Nil
	for byteIdx > firstBitByte || bitmask < lastBitmask {
		isSet := path[byteIdx]&bitmask != 0
		switch {
		case parsingSexp:
			left, right, ok := a.Pair(sexp)
			if !ok {
				return Nil, ErrBackreference
			}
			if isSet {
				sexp = right
			} else {
				sexp = left
			}
		case isSet:
			if argIndex == 0 {
				parsingSexp = true // past the bottom of the stack: nil
			} else {
				argIndex--
			}
		default:
			parsingSexp = true
			sexp = stack[argIndex].node
		}
		if bitmask == 0x80 {
			bitmask = 0x01
			byteIdx--
		} else {
			bitmask <<= 1
		}
	}
	if parsingSexp {
		return sexp, nil
	}
	// the path ends on the stack: build the list from the bottom up to
	// argIndex, reusing lists built earlier
	list := Nil
	for i := 0; i <= argIndex; i++ {
		if stack[i].hasList {
			list = stack[i].stack
			continue
		}
		if err := a.RemoveGhostPair(1); err != nil {
			return Nil, err
		}
		p, err := a.NewPair(stack[i].node, list)
		if err != nil {
			return Nil, err
		}
		list = p
		stack[i].stack = p
		stack[i].hasList = true
	}
	return list, nil
}

// limitedWriter fails once more than limit bytes are written.
type limitedWriter struct {
	buf   bytes.Buffer
	limit int
}

func (w *limitedWriter) write(b ...byte) error {
	if w.buf.Len()+len(b) > w.limit {
		return ErrOutOfMemory
	}
	w.buf.Write(b)
	return nil
}

func (w *limitedWriter) writeAtom(atom []byte) error {
	size := uint64(len(atom))
	var prefix []byte
	switch {
	case size == 0:
		return w.write(0x80)
	case size == 1 && atom[0] <= maxSingleByte:
		return w.write(atom[0])
	case size < 0x40:
		prefix = []byte{0x80 | byte(size)}
	case size < 0x2000:
		prefix = []byte{0xc0 | byte(size>>8), byte(size)}
	case size < 0x100000:
		prefix = []byte{0xe0 | byte(size>>16), byte(size >> 8), byte(size)}
	case size < 0x8000000:
		prefix = []byte{0xf0 | byte(size>>24), byte(size >> 16), byte(size >> 8), byte(size)}
	case size < 0x400000000:
		prefix = []byte{0xf8 | byte(size>>32), byte(size >> 24), byte(size >> 16), byte(size >> 8), byte(size)}
	default:
		return ErrSerialization
	}
	if err := w.write(prefix...); err != nil {
		return err
	}
	return w.write(atom...)
}

// NodeToBytes serializes n without back-references, failing with
// ErrOutOfMemory beyond DefaultSerializeLimit bytes.
func NodeToBytes(a *Allocator, n NodePtr) ([]byte, error) {
	return NodeToBytesLimit(a, n, DefaultSerializeLimit)
}

// NodeToBytesLimit serializes n without back-references, failing with
// ErrOutOfMemory if the output would exceed limit bytes.
func NodeToBytesLimit(a *Allocator, n NodePtr, limit int) ([]byte, error) {
	w := &limitedWriter{limit: limit}
	stack := []NodePtr{n}
	for len(stack) > 0 {
		v := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if f, r, ok := a.Pair(v); ok {
			if err := w.write(consBoxMarker); err != nil {
				return nil, err
			}
			stack = append(stack, r, f)
			continue
		}
		if err := w.writeAtom(a.Atom(v)); err != nil {
			return nil, err
		}
	}
	return w.buf.Bytes(), nil
}

// serializedLengthAtom is the encoded size of an atom.
func serializedLengthAtom(b []byte) uint64 {
	l := uint64(len(b))
	switch {
	case l == 0 || (l == 1 && b[0] <= maxSingleByte):
		return 1
	case l < 0x40:
		return 1 + l
	case l < 0x2000:
		return 2 + l
	case l < 0x100000:
		return 3 + l
	case l < 0x8000000:
		return 4 + l
	}
	return 5 + l
}

// atomLengthBits is the encoded size of an atom with numBits significant
// bits, or false if too long.
func atomLengthBits(numBits uint64) (uint64, bool) {
	if numBits < 8 {
		return 1, true
	}
	n := (numBits + 7) / 8
	switch {
	case n < 0x40:
		return 1 + n, true
	case n < 0x2000:
		return 2 + n, true
	case n < 0x100000:
		return 3 + n, true
	case n < 0x8000000:
		return 4 + n, true
	case n < 0x400000000:
		return 5 + n, true
	}
	return 0, false
}

// SerializedLength returns the length of the plain serialization of n.
func SerializedLength(a *Allocator, n NodePtr) uint64 {
	var total uint64
	stack := []NodePtr{n}
	for len(stack) > 0 {
		v := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if f, r, ok := a.Pair(v); ok {
			total++
			stack = append(stack, r, f)
			continue
		}
		total += serializedLengthAtom(a.Atom(v))
	}
	return total
}

// nodeCache memoizes tree hashes and serialized lengths per NodePtr, computed
// without recursion.
type nodeCache struct {
	hashes  map[NodePtr][32]byte
	lengths map[NodePtr]uint64
}

func (c *nodeCache) compute(a *Allocator, root NodePtr) {
	if _, ok := c.hashes[root]; ok {
		return
	}
	stack := []NodePtr{root}
	for len(stack) > 0 {
		n := stack[len(stack)-1]
		if _, ok := c.hashes[n]; ok {
			stack = stack[:len(stack)-1]
			continue
		}
		f, r, ok := a.Pair(n)
		if !ok {
			b := a.Atom(n)
			c.hashes[n] = treeHashAtom(b)
			c.lengths[n] = serializedLengthAtom(b)
			stack = stack[:len(stack)-1]
			continue
		}
		hf, okf := c.hashes[f]
		hr, okr := c.hashes[r]
		if okf && okr {
			c.hashes[n] = treeHashPair(&hf, &hr)
			c.lengths[n] = 1 + c.lengths[f] + c.lengths[r]
			stack = stack[:len(stack)-1]
			continue
		}
		stack = append(stack, f, r)
	}
}

// NodeToBytesBackrefs serializes n, replacing repeated subtrees with
// back-references where that is shorter. The output is the same as
// clvm_rs's node_to_bytes_backrefs.
func NodeToBytesBackrefs(a *Allocator, n NodePtr) ([]byte, error) {
	return NodeToBytesBackrefsLimit(a, n, int(^uint(0)>>1))
}

// NodeToBytesBackrefsLimit is NodeToBytesBackrefs with an output size limit.
func NodeToBytesBackrefsLimit(a *Allocator, n NodePtr, limit int) ([]byte, error) {
	w := &limitedWriter{limit: limit}
	const (
		readParse = iota
		readCons
	)
	readOps := []uint8{readParse}
	writeStack := []NodePtr{n}
	rcl := newReadCacheLookup()
	cache := &nodeCache{hashes: map[NodePtr][32]byte{}, lengths: map[NodePtr]uint64{}}
	for len(writeStack) > 0 {
		node := writeStack[len(writeStack)-1]
		writeStack = writeStack[:len(writeStack)-1]
		readOps = readOps[:len(readOps)-1] // always readParse
		cache.compute(a, node)
		h := cache.hashes[node]
		if path, ok := rcl.findPath(h, cache.lengths[node]); ok {
			if err := w.write(backReference); err != nil {
				return nil, err
			}
			if err := w.writeAtom(path); err != nil {
				return nil, err
			}
			rcl.push(h)
		} else if f, r, ok := a.Pair(node); ok {
			if err := w.write(consBoxMarker); err != nil {
				return nil, err
			}
			writeStack = append(writeStack, r, f)
			readOps = append(readOps, readCons, readParse, readParse)
		} else {
			if err := w.writeAtom(a.Atom(node)); err != nil {
				return nil, err
			}
			rcl.push(h)
		}
		for len(readOps) > 0 && readOps[len(readOps)-1] == readCons {
			readOps = readOps[:len(readOps)-1]
			rcl.pop2AndCons()
		}
	}
	return w.buf.Bytes(), nil
}

// readCacheLookup tracks, by tree hash, the parse stack a deserializer would
// build, so the serializer can find the shortest back-reference path to an
// already-written subtree. Port of clvm_rs serde/read_cache_lookup.rs.
type readCacheLookup struct {
	rootHash    [32]byte
	readStack   [][2][32]byte // (object hash, previous root hash)
	count       map[[32]byte]int
	parentPaths map[[32]byte][]parentPath
}

type parentPath struct {
	parent [32]byte
	right  bool
}

func hashBlobs(parts ...[]byte) [32]byte {
	h := sha256.New()
	for _, p := range parts {
		h.Write(p)
	}
	var out [32]byte
	h.Sum(out[:0])
	return out
}

func newReadCacheLookup() *readCacheLookup {
	root := hashBlobs([]byte{1})
	return &readCacheLookup{
		rootHash:    root,
		count:       map[[32]byte]int{root: 1},
		parentPaths: map[[32]byte][]parentPath{},
	}
}

func (c *readCacheLookup) push(id [32]byte) {
	newRoot := hashBlobs([]byte{2}, id[:], c.rootHash[:])
	c.readStack = append(c.readStack, [2][32]byte{id, c.rootHash})
	c.count[id]++
	c.count[newRoot]++
	c.parentPaths[id] = append(c.parentPaths[id], parentPath{newRoot, false})
	c.parentPaths[c.rootHash] = append(c.parentPaths[c.rootHash], parentPath{newRoot, true})
	c.rootHash = newRoot
}

func (c *readCacheLookup) pop() [2][32]byte {
	item := c.readStack[len(c.readStack)-1]
	c.readStack = c.readStack[:len(c.readStack)-1]
	c.count[item[0]]--
	c.count[c.rootHash]--
	c.rootHash = item[1]
	return item
}

func (c *readCacheLookup) pop2AndCons() {
	right := c.pop()
	left := c.pop()
	c.count[left[0]]++
	c.count[right[0]]++
	newRoot := hashBlobs([]byte{2}, left[0][:], right[0][:])
	c.parentPaths[left[0]] = append(c.parentPaths[left[0]], parentPath{newRoot, false})
	c.parentPaths[right[0]] = append(c.parentPaths[right[0]], parentPath{newRoot, true})
	c.push(newRoot)
}

// findPath returns the lexicographically smallest shortest path to an
// object with hash id, if one exists and encoding it saves space.
func (c *readCacheLookup) findPath(id [32]byte, serializedLength uint64) ([]byte, bool) {
	if serializedLength < 4 {
		return nil, false
	}
	maxBytes := serializedLength - 1 // 1 byte for 0xfe
	maxPathLen := maxBytes*8 - 1
	seen := map[[32]byte]bool{id: true}
	type partial struct {
		node [32]byte
		path []bool
	}
	partials := []partial{{id, nil}}
	var found [][]byte
	for len(partials) > 0 {
		var next []partial
		for _, p := range partials {
			if p.node == c.rootHash {
				if l, ok := atomLengthBits(uint64(len(p.path)) + 1); ok && l <= maxBytes {
					found = append(found, reversedPathToBytes(p.path))
				}
				continue
			}
			for _, pp := range c.parentPaths[p.node] {
				if c.count[pp.parent] > 0 && !seen[pp.parent] {
					if uint64(len(p.path)) > maxPathLen {
						return smallestPath(found)
					}
					if uint64(len(p.path)) < maxPathLen {
						np := make([]bool, len(p.path), len(p.path)+1)
						copy(np, p.path)
						next = append(next, partial{pp.parent, append(np, pp.right)})
					}
				}
				seen[pp.parent] = true
			}
		}
		if len(found) > 0 {
			break
		}
		partials = next
	}
	return smallestPath(found)
}

func smallestPath(paths [][]byte) ([]byte, bool) {
	if len(paths) == 0 {
		return nil, false
	}
	best := paths[0]
	for _, p := range paths[1:] {
		if bytes.Compare(p, best) < 0 {
			best = p
		}
	}
	return best, true
}

// reversedPathToBytes converts a list of left(false)/right(true) steps taken
// from the target up to the root into a CLVM path atom.
func reversedPathToBytes(path []bool) []byte {
	byteCount := (len(path) + 1 + 7) >> 3
	v := make([]byte, byteCount)
	index := byteCount - 1
	mask := byte(1)
	for i := len(path) - 1; i >= 0; i-- {
		if path[i] {
			v[index] |= mask
		}
		if mask == 0x80 {
			index--
			mask = 1
		} else {
			mask <<= 1
		}
	}
	v[index] |= mask
	return v
}
