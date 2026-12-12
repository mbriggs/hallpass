package gitpolicy

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"crypto/sha1" //nolint:gosec // git object IDs are SHA-1; this checks them, it doesn't protect anything with them
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"github.com/mbriggs/hallpass/internal/gitref"
)

// ObjectKind identifies a Git object type using its pack header code.
type ObjectKind uint8

const (
	KindCommit ObjectKind = 1
	KindTree   ObjectKind = 2
	KindBlob   ObjectKind = 3
	KindTag    ObjectKind = 4
)

func (k ObjectKind) String() string {
	switch k {
	case KindCommit:
		return "commit"
	case KindTree:
		return "tree"
	case KindBlob:
		return "blob"
	case KindTag:
		return "tag"
	default:
		return "unknown"
	}
}

// Pack is the commits and trees in a git packfile, keyed by 20-byte OID. The
// workflow check never needs blob contents, so blobs are read only to resolve
// deltas and then dropped.
type Pack struct {
	Objects map[gitref.OID]Object
	// Size is how many bytes the pack took, trailer included.
	Size int64
}

// Object is a commit or tree stored in a Pack or fetched from GitHub.
type Object struct {
	Kind ObjectKind
	Data []byte
}

// maxKept bounds the inflated size of one object the reader keeps, and
// maxTotal all of them, with perObject charged for each object on top of
// its data. maxInflated bounds every object the reader inflates, kept or
// not, so a small pack of highly compressed blobs can't make it inflate
// without end. A push that needs more can't be checked, so it's refused.
const (
	maxKept     = 8 << 20
	maxTotal    = 1 << 30
	maxInflated = 4 << 30
	perObject   = 512
)

type rawObject struct {
	typ     byte
	data    []byte     // inflated: content, or delta instructions
	base    gitref.OID // ref-delta base ID
	ofs     int64      // base offset, absolute
	baseIdx int32      // resolved index into raws/resolved for deltas
	big     bool       // too large to keep
}

type countingReader struct {
	r *bufio.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

func (c *countingReader) ReadByte() (byte, error) {
	b, err := c.r.ReadByte()
	if err == nil {
		c.n++
	}
	return b, err
}

// ReadPack reads a packfile from r, stopping right after its trailer, so a
// stream may continue after it.
func ReadPack(r io.Reader) (*Pack, error) {
	cr := &countingReader{r: bufio.NewReaderSize(r, 64<<10)}
	h := sha1.New() //nolint:gosec // git object IDs are SHA-1
	var hdr [12]byte
	if _, err := io.ReadFull(cr, hdr[:]); err != nil {
		return nil, errorf("truncated pack")
	}
	h.Write(hdr[:])
	if string(hdr[:4]) != "PACK" {
		return nil, errorf("not a pack")
	}
	if v := binary.BigEndian.Uint32(hdr[4:8]); v != 2 && v != 3 {
		return nil, errorf("pack version %d", v)
	}
	count := binary.BigEndian.Uint32(hdr[8:12])
	if count > 10_000_000 {
		return nil, errorf("pack has too many objects")
	}

	// The header's count is the sender's claim, so cap initial allocations.
	initCap := int(min(count, 1<<12))
	raws := make([]rawObject, 0, initCap)
	byOffset := make(map[int64]int32, initCap)
	total := 0
	inflate := uint64(maxInflated)
	for range count {
		off := cr.n
		obj, err := readEntry(cr, h, off, &inflate)
		if err != nil {
			return nil, err
		}
		if total += len(obj.data) + perObject; total > maxTotal {
			return nil, errorf("this push is too large for hallpass to check")
		}
		idx := int32(len(raws)) //nolint:gosec // count is bounded to 10_000_000
		byOffset[off] = idx
		raws = append(raws, obj)
	}
	var trailer [20]byte
	if _, err := io.ReadFull(cr, trailer[:]); err != nil {
		return nil, errorf("truncated pack")
	}
	var sum [20]byte
	h.Sum(sum[:0])
	if sum != trailer {
		return nil, errorf("pack checksum doesn't match")
	}

	p := &Pack{Objects: map[gitref.OID]Object{}, Size: cr.n}
	// Resolve each object once, after its base: whole objects first, then
	// each delta when the object it builds on resolves.
	onIdx := map[int32][]int32{}
	onID := map[gitref.OID][]int32{}
	var ready []int32
	for i := range raws {
		idx := int32(i)
		switch raws[i].typ {
		case 6:
			baseIdx, ok := byOffset[raws[i].ofs]
			if !ok {
				return nil, errorf("pack delta points outside the pack")
			}
			raws[i].baseIdx = baseIdx
			onIdx[baseIdx] = append(onIdx[baseIdx], idx)
		case 7:
			onID[raws[i].base] = append(onID[raws[i].base], idx)
		default:
			ready = append(ready, idx)
		}
	}

	resolved := make([]resolvedObject, len(raws))
	doneCount := 0
	for len(ready) > 0 {
		idx := ready[len(ready)-1]
		ready = ready[:len(ready)-1]
		ro, err := resolve(&raws[idx], resolved)
		if err != nil {
			return nil, err
		}
		// Deltas expand to new data, which counts against the same bound
		// as the entries, so a small pack can't make the broker hold a lot.
		if t := raws[idx].typ; t == 6 || t == 7 {
			if total += len(ro.data); total > maxTotal {
				return nil, errorf("this push is too large for hallpass to check")
			}
		}
		resolved[idx] = ro
		doneCount++
		ready = append(ready, onIdx[idx]...)
		delete(onIdx, idx)
		if ro.known {
			if ro.kind == KindCommit || ro.kind == KindTree {
				p.Objects[ro.id] = Object{Kind: ro.kind, Data: ro.data}
			}
			for _, d := range onID[ro.id] {
				raws[d].baseIdx = idx
				ready = append(ready, d)
			}
			delete(onID, ro.id)
		}
	}
	if doneCount < len(raws) {
		return nil, errorf("pack has a delta whose base isn't in the pack")
	}
	return p, nil
}

type resolvedObject struct {
	kind  ObjectKind
	data  []byte // nil for big objects
	id    gitref.OID
	known bool // false when the content was too big to keep
}

// resolve returns object o. For a delta, ReadPack has resolved its base,
// at o.baseIdx, first.
func resolve(o *rawObject, done []resolvedObject) (resolvedObject, error) {
	if o.typ >= 1 && o.typ <= 4 {
		kind := ObjectKind(o.typ)
		if o.big {
			if kind != KindBlob {
				return resolvedObject{}, errorf("this push has a %s too large for hallpass to check", kind)
			}
			return resolvedObject{kind: kind}, nil
		}
		return resolvedObject{kind: kind, data: o.data, id: objectID(kind, o.data), known: true}, nil
	}
	base := done[o.baseIdx]
	if o.big || !base.known {
		if base.kind != KindBlob {
			return resolvedObject{}, errorf("this push has a %s too large for hallpass to check", base.kind)
		}
		return resolvedObject{kind: base.kind}, nil
	}
	data, err := applyDelta(base.data, o.data)
	if err != nil {
		return resolvedObject{}, err
	}
	return resolvedObject{kind: base.kind, data: data, id: objectID(base.kind, data), known: true}, nil
}

func objectID(kind ObjectKind, data []byte) gitref.OID {
	h := sha1.New() //nolint:gosec // git object IDs are SHA-1
	fmt.Fprintf(h, "%s %d\x00", kind, len(data))
	h.Write(data)
	var out gitref.OID
	h.Sum(out[:0])
	return out
}

// readEntry reads one object entry, hashing every byte it consumes, and
// takes its inflated size from the budget at inflate.
func readEntry(cr *countingReader, h io.Writer, off int64, inflate *uint64) (rawObject, error) {
	tee := &hashingReader{cr: cr, h: h}
	b, err := tee.ReadByte()
	if err != nil {
		return rawObject{}, errorf("truncated pack")
	}
	typ := (b >> 4) & 7
	size := uint64(b & 15)
	shift := uint(4)
	for b&0x80 != 0 {
		if b, err = tee.ReadByte(); err != nil {
			return rawObject{}, errorf("truncated pack")
		}
		size |= uint64(b&0x7f) << shift
		shift += 7
		if shift > 63 {
			return rawObject{}, errorf("malformed pack")
		}
	}
	o := rawObject{typ: typ}
	switch typ {
	case 1, 2, 3, 4:
	case 6:
		b, err := tee.ReadByte()
		if err != nil {
			return rawObject{}, errorf("truncated pack")
		}
		rel := int64(b & 0x7f)
		for b&0x80 != 0 {
			if b, err = tee.ReadByte(); err != nil {
				return rawObject{}, errorf("truncated pack")
			}
			rel = ((rel + 1) << 7) | int64(b&0x7f)
		}
		o.ofs = off - rel
		if rel <= 0 || o.ofs < 12 {
			return rawObject{}, errorf("malformed pack delta")
		}
	case 7:
		if _, err := io.ReadFull(tee, o.base[:]); err != nil {
			return rawObject{}, errorf("truncated pack")
		}
	default:
		return rawObject{}, errorf("pack has an object of unknown type %d", typ)
	}
	// The entry declares its size, and nothing reads past it, so charging
	// the declared size bounds the work before any of it is done.
	if size > *inflate {
		return rawObject{}, errorf("this push is too large for hallpass to check")
	}
	*inflate -= size
	zr, err := zlib.NewReader(tee)
	if err != nil {
		return rawObject{}, errorf("malformed pack data")
	}
	keep := size <= maxKept
	if keep {
		// Read into a slice of exactly the declared size. A bytes.Buffer
		// grows to twice that plus 512 bytes, past what maxTotal counts.
		o.data = make([]byte, size)
		n := 0
		for n < len(o.data) && err == nil {
			var k int
			k, err = zr.Read(o.data[n:])
			n += k
		}
		switch {
		case err != nil && !errors.Is(err, io.EOF):
			// zlib's checksum error can come with the last bytes.
			return rawObject{}, errorf("malformed pack data")
		case n < len(o.data):
			return rawObject{}, errorf("pack object size doesn't match")
		}
	} else {
		// Stopping at the declared size means an object can't inflate past
		// what its header claims; the read below catches any excess.
		o.big = true
		n, err := io.Copy(io.Discard, io.LimitReader(zr, int64(size)+1))
		if err != nil || uint64(n) != size { //nolint:gosec // io.Copy never returns a negative count
			return rawObject{}, errorf("malformed pack data")
		}
	}
	// Reading to EOF makes zlib check its trailer.
	var one [1]byte
	n, err := zr.Read(one[:])
	if n != 0 {
		return rawObject{}, errorf("pack object is longer than it says")
	}
	if err != nil && !errors.Is(err, io.EOF) {
		return rawObject{}, errorf("malformed pack data")
	}
	return o, nil
}

// hashingReader passes reads through to the pack, hashing them for the
// trailer check. It implements io.ByteReader so zlib doesn't read ahead past
// the object.
type hashingReader struct {
	cr *countingReader
	h  io.Writer
}

func (t *hashingReader) Read(p []byte) (int, error) {
	n, err := t.cr.Read(p)
	_, _ = t.h.Write(p[:n])
	return n, err
}

func (t *hashingReader) ReadByte() (byte, error) {
	b, err := t.cr.ReadByte()
	if err == nil {
		_, _ = t.h.Write([]byte{b})
	}
	return b, err
}

func applyDelta(base, delta []byte) ([]byte, error) {
	bad := errors.New("malformed pack delta")
	varint := func() (uint64, error) {
		var v uint64
		var shift uint
		for {
			if len(delta) == 0 || shift > 63 {
				return 0, bad
			}
			b := delta[0]
			delta = delta[1:]
			v |= uint64(b&0x7f) << shift
			shift += 7
			if b&0x80 == 0 {
				return v, nil
			}
		}
	}
	srcSize, err := varint()
	if err != nil || srcSize != uint64(len(base)) {
		return nil, bad
	}
	dstSize, err := varint()
	if err != nil || dstSize > maxKept {
		return nil, bad
	}
	out := make([]byte, 0, dstSize)
	for len(delta) > 0 {
		op := delta[0]
		delta = delta[1:]
		if op&0x80 != 0 {
			var off, n uint64
			for i := range 4 {
				if op&(1<<i) != 0 {
					if len(delta) == 0 {
						return nil, bad
					}
					off |= uint64(delta[0]) << (8 * i)
					delta = delta[1:]
				}
			}
			for i := range 3 {
				if op&(1<<(4+i)) != 0 {
					if len(delta) == 0 {
						return nil, bad
					}
					n |= uint64(delta[0]) << (8 * i)
					delta = delta[1:]
				}
			}
			if n == 0 {
				n = 0x10000
			}
			if off+n > uint64(len(base)) || uint64(len(out))+n > dstSize {
				return nil, bad
			}
			out = append(out, base[off:off+n]...)
		} else if op != 0 {
			if int(op) > len(delta) || uint64(len(out))+uint64(op) > dstSize {
				return nil, bad
			}
			out = append(out, delta[:op]...)
			delta = delta[op:]
		} else {
			return nil, bad
		}
	}
	if uint64(len(out)) != dstSize {
		return nil, bad
	}
	return out, nil
}

// Commit is the part of a commit the workflow and ancestry checks read.
type Commit struct {
	Tree    gitref.OID
	Parents []gitref.OID
}

// ParseCommit reads a commit's tree and parents.
//
// It reads the header the way git does: the first line is the tree, and the
// parent lines follow it directly. git ignores a tree or parent line anywhere
// else, so a commit carrying one is refused rather than read two ways.
func ParseCommit(data []byte) (Commit, error) {
	var c Commit
	head, _, _ := bytes.Cut(data, []byte("\n\n"))
	lines := bytes.Split(head, []byte("\n"))
	treeBytes, ok := bytes.CutPrefix(lines[0], []byte("tree "))
	if !ok {
		return Commit{}, errorf("malformed commit")
	}
	treeOID, err := gitref.ParseOIDBytes(treeBytes)
	if err != nil {
		return Commit{}, errorf("malformed commit")
	}
	c.Tree = treeOID
	i := 1
	for ; i < len(lines); i++ {
		parentBytes, ok := bytes.CutPrefix(lines[i], []byte("parent "))
		if !ok {
			break
		}
		parentOID, err := gitref.ParseOIDBytes(parentBytes)
		if err != nil {
			return Commit{}, errorf("malformed commit")
		}
		c.Parents = append(c.Parents, parentOID)
	}
	for ; i < len(lines); i++ {
		if bytes.HasPrefix(lines[i], []byte("tree ")) || bytes.HasPrefix(lines[i], []byte("parent ")) {
			return Commit{}, errorf("a commit in this push has a tree or parent line where git doesn't read it")
		}
	}
	return c, nil
}
