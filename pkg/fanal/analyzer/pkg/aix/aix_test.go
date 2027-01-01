package aix

import (
	"encoding/binary"
	"path"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aquasecurity/trivy/pkg/fanal/analyzer"
	"github.com/aquasecurity/trivy/pkg/fanal/types"
	"github.com/aquasecurity/trivy/pkg/mapfs"
)

type fileset struct {
	name    string
	level   [4]int16
	deleted bool
}

// productFile creates a file of the ODM class "product" with the fields that AIX 7.2 has, except for
// the strings of variable length.
func productFile(filesets ...fileset) []byte {
	type field struct {
		name              string
		typ, offset, size uint32
	}
	fields := []field{
		{"lpp_name", 0, 12, 145},
		{"update", 3, 178, 2},
		{"cp_flag", 4, 180, 4},
		{"state", 3, 200, 2},
		{"ver", 3, 202, 2},
		{"rel", 3, 204, 2},
		{"mod", 3, 206, 2},
		{"fix", 3, 208, 2},
	}
	const objectSize = 248
	be := binary.BigEndian

	strings := odmHeaderSize + len(fields)*odmDescriptorSize
	names := []byte("product\x00")
	descriptors := make([]byte, len(fields)*odmDescriptorSize)
	for i, f := range fields {
		d := descriptors[i*odmDescriptorSize:]
		be.PutUint32(d[0:], uint32(strings+len(names)))
		be.PutUint32(d[4:], f.typ)
		be.PutUint32(d[8:], f.offset)
		be.PutUint32(d[12:], f.size)
		names = append(names, f.name+"\x00"...)
	}

	header := make([]byte, odmHeaderSize)
	be.PutUint32(header[0:], odmMagic)
	be.PutUint32(header[4:], uint32(len(filesets)))
	be.PutUint32(header[12:], odmMagic)
	be.PutUint32(header[16:], uint32(strings))
	be.PutUint32(header[20:], objectSize)
	be.PutUint32(header[24:], uint32(len(fields)))
	be.PutUint32(header[28:], odmHeaderSize)
	be.PutUint32(header[44:], uint32(strings+len(names)))

	data := append(append(header, descriptors...), names...)
	for i, f := range filesets {
		object := make([]byte, objectSize)
		be.PutUint32(object, uint32(i))
		if f.deleted {
			be.PutUint32(object, odmDeleted)
		}
		copy(object[12:], f.name)
		for j, v := range f.level {
			be.PutUint16(object[202+2*j:], uint16(v))
		}
		data = append(data, object...)
	}
	return append(data, make([]byte, 100)...) // files are padded
}

func Test_aixAnalyzer_PostAnalyze(t *testing.T) {
	usr := productFile(
		fileset{name: "bos.rte", level: [4]int16{7, 2, 4, 1}},
		fileset{name: "bos.acct", level: [4]int16{7, 2, 4, 0}, deleted: true},
		fileset{name: "rsct.core.rmc", level: [4]int16{3, 2, 5, 0}},
		fileset{name: "openssl.base", level: [4]int16{1, 1, 2, 2400}},
		fileset{name: "openssl.base", level: [4]int16{1, 1, 2, 800}},
		fileset{name: "rsct.core.rmc", level: [4]int16{3, 2, 5, 2}}, // an update
	)
	root := productFile(fileset{name: "bos.rte", level: [4]int16{7, 2, 4, 1}})

	bosRte := types.Package{ID: "bos.rte@7.2.4.1", Name: "bos.rte", Version: "7.2.4.1"}
	rmc := types.Package{ID: "rsct.core.rmc@3.2.5.2", Name: "rsct.core.rmc", Version: "3.2.5.2"}
	openssl := types.Package{ID: "openssl.base@1.1.2.2400", Name: "openssl.base", Version: "1.1.2.2400"}

	tests := []struct {
		name  string
		files map[string][]byte
		want  *analyzer.AnalysisResult
	}{
		{
			name: "complete system",
			files: map[string][]byte{
				"usr/lpp/bos/aix_release.level": []byte("7.2.4.0\n"),
				"usr/lib/objrepos/product":      usr,
				"etc/objrepos/product":          root,
			},
			want: &analyzer.AnalysisResult{
				OS: types.OS{Family: types.AIX, Name: "7.2.4.1"},
				PackageInfos: []types.PackageInfo{
					{FilePath: "usr/lib/objrepos/product", Packages: types.Packages{bosRte, rmc, openssl}},
					{FilePath: "etc/objrepos/product", Packages: types.Packages{bosRte}},
				},
			},
		},
		{
			name:  "root file system only",
			files: map[string][]byte{"etc/objrepos/product": root},
			want: &analyzer.AnalysisResult{
				OS: types.OS{Family: types.AIX, Name: "7.2.4.1"},
				PackageInfos: []types.PackageInfo{
					{FilePath: "etc/objrepos/product", Packages: types.Packages{bosRte}},
				},
			},
		},
		{
			name: "damaged database",
			files: map[string][]byte{
				"usr/lpp/bos/aix_release.level": []byte("7.3.1.0\n"),
				"usr/lib/objrepos/product":      usr[:700],
			},
			want: &analyzer.AnalysisResult{
				OS: types.OS{Family: types.AIX, Name: "7.3.1.0"},
			},
		},
		{
			name:  "something else",
			files: map[string][]byte{"etc/objrepos/product": []byte("hello")},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a, err := newAIXAnalyzer(analyzer.AnalyzerOptions{})
			require.NoError(t, err)

			mfs := mapfs.New()
			for name, content := range tt.files {
				assert.True(t, a.Required(name, nil))
				require.NoError(t, mfs.MkdirAll(path.Dir(name), 0o700))
				require.NoError(t, mfs.WriteVirtualFile(name, content, 0o600))
			}

			got, err := a.PostAnalyze(t.Context(), analyzer.PostAnalysisInput{FS: mfs})
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func Test_parseODM_invalid(t *testing.T) {
	valid := productFile(fileset{name: "bos.rte"})
	_, err := parseODM(valid)
	require.NoError(t, err)

	set := func(offset int, value uint32) []byte {
		b := append([]byte{}, valid...)
		binary.BigEndian.PutUint32(b[offset:], value)
		return b
	}
	for name, data := range map[string][]byte{
		"empty":              nil,
		"magic":              set(0, 0),
		"number of objects":  set(4, 0xffffffff),
		"object size":        set(20, 4),
		"large object size":  set(20, 0xffffffff),
		"number of fields":   set(24, 0xffffffff),
		"descriptors":        set(28, 0xfffffff0),
		"offset of a field":  set(odmHeaderSize+8, 190),
		"offset of a field2": set(odmHeaderSize+8, 0xffffffff),
		"objects":            set(44, 0xfffffff0),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := parseODM(data)
			require.Error(t, err)
		})
	}

	// Names that are out of bounds are empty.
	class, err := parseODM(set(16, 0xffffffff))
	require.NoError(t, err)
	assert.Empty(t, class.name)
}
