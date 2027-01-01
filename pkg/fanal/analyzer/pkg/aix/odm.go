package aix

import (
	"bytes"
	"encoding/binary"
	"fmt"

	"golang.org/x/xerrors"
)

// The ODM (Object Data Manager) stores each object class in a file of its own.
// The file describes its own structure. All numbers are big-endian:
//
//	0   magic number
//	4   number of objects, including the deleted ones
//	16  file offset of the name of the class
//	20  size of an object
//	24  number of fields
//	28  file offset of the field descriptors
//	44  file offset of the first object
//
// A field descriptor has 40 bytes:
//
//	0   file offset of the name of the field
//	4   type
//	8   offset in the object
//	12  size
//
// An object begins with its ID, which is -1 if it was deleted.
// Strings of variable length are in another file, with the extension ".vc",
// and are not supported here.
const (
	odmMagic          = 0x000dcfac
	odmHeaderSize     = 48
	odmDescriptorSize = 40
	odmDeleted        = 0xffffffff

	odmTypeChar  = 0
	odmTypeShort = 3

	// maxODMFields is far more than any class has.
	maxODMFields = 1000
)

var errNotODM = xerrors.New("not an ODM object class")

type odmField struct {
	typ    uint32
	offset uint32
	size   uint32
}

type odmClass struct {
	name    string
	fields  map[string]odmField
	objects [][]byte
}

func parseODM(data []byte) (*odmClass, error) {
	if len(data) < odmHeaderSize || binary.BigEndian.Uint32(data) != odmMagic {
		return nil, errNotODM
	}

	u32 := func(offset uint64) uint64 { return uint64(binary.BigEndian.Uint32(data[offset:])) }
	size := uint64(len(data))
	count, objectSize, numFields := u32(4), u32(20), u32(24)
	descriptors, objects := u32(28), u32(44)

	switch {
	case objectSize < 12 || numFields > maxODMFields:
		return nil, xerrors.Errorf("invalid header: object size %d, %d fields", objectSize, numFields)
	case descriptors+numFields*odmDescriptorSize > size:
		return nil, xerrors.New("truncated field descriptors")
	case objects+count*objectSize > size:
		return nil, xerrors.Errorf("truncated: %d objects of %d bytes do not fit", count, objectSize)
	}

	class := &odmClass{
		name:   cString(data, u32(16)),
		fields: make(map[string]odmField, numFields),
	}
	for i := range numFields {
		d := descriptors + i*odmDescriptorSize
		f := odmField{
			typ:    uint32(u32(d + 4)),
			offset: uint32(u32(d + 8)),
			size:   uint32(u32(d + 12)),
		}
		name := cString(data, u32(d))
		if f.typ == odmTypeChar || f.typ == odmTypeShort {
			if uint64(f.offset)+uint64(f.size) > objectSize || (f.typ == odmTypeShort && f.size != 2) {
				return nil, xerrors.Errorf("invalid field %q", name)
			}
		}
		class.fields[name] = f
	}
	for i := range count {
		object := data[objects+i*objectSize:][:objectSize]
		if binary.BigEndian.Uint32(object) != odmDeleted {
			class.objects = append(class.objects, object)
		}
	}
	return class, nil
}

// field returns a field of the class, and an error if it does not exist or has another type.
func (c *odmClass) field(name string, typ uint32) (odmField, error) {
	f, ok := c.fields[name]
	if !ok || f.typ != typ {
		return odmField{}, fmt.Errorf("class %q has no field %q of type %d", c.name, name, typ)
	}
	return f, nil
}

func (f odmField) str(object []byte) string {
	return cString(object[:f.offset+f.size], uint64(f.offset))
}

func (f odmField) short(object []byte) int {
	return int(int16(binary.BigEndian.Uint16(object[f.offset:])))
}

// cString returns the string that begins at offset and ends with a NUL or the end of data.
func cString(data []byte, offset uint64) string {
	if offset >= uint64(len(data)) {
		return ""
	}
	s, _, _ := bytes.Cut(data[offset:], []byte{0})
	return string(s)
}
