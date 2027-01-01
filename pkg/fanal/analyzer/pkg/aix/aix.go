// Package aix detects AIX and its installed filesets from the files of a system,
// without running commands such as lslpp, so that it works for images and for
// the root directories of other systems, too.
package aix

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"

	"golang.org/x/xerrors"

	"github.com/aquasecurity/trivy/pkg/fanal/analyzer"
	"github.com/aquasecurity/trivy/pkg/fanal/types"
	"github.com/aquasecurity/trivy/pkg/log"
)

func init() {
	analyzer.RegisterPostAnalyzer(analyzer.TypeAIXFileset, newAIXAnalyzer)
}

const (
	analyzerVersion = 1

	// releaseFile has the version that the system was installed with or migrated to.
	releaseFile = "usr/lpp/bos/aix_release.level"

	// baseFileset is always installed and has the version of the system.
	baseFileset = "bos.rte"
)

// databases are the files of the ODM class "product" in the software vital product database.
// Unlike the class "lpp", it has the updates of a fileset, too.
// The one in /etc only has the filesets that have a part in the root file system,
// and usually repeats those in /usr. The applier removes the duplicates.
var databases = []string{
	"usr/lib/objrepos/product",
	"usr/share/lib/objrepos/product",
	"etc/objrepos/product",
}

type aixAnalyzer struct {
	logger *log.Logger
}

func newAIXAnalyzer(_ analyzer.AnalyzerOptions) (analyzer.PostAnalyzer, error) {
	return &aixAnalyzer{
		logger: log.WithPrefix("aix"),
	}, nil
}

func (a *aixAnalyzer) PostAnalyze(_ context.Context, input analyzer.PostAnalysisInput) (*analyzer.AnalysisResult, error) {
	var found bool
	var release, base string
	if b, err := fs.ReadFile(input.FS, releaseFile); err == nil {
		found = true
		release = strings.TrimSpace(string(b))
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, xerrors.Errorf("unable to read %s: %w", releaseFile, err)
	}

	var infos []types.PackageInfo
	for _, file := range databases {
		b, err := fs.ReadFile(input.FS, file)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		} else if err != nil {
			return nil, xerrors.Errorf("unable to read %s: %w", file, err)
		}

		pkgs, err := parseFilesets(b)
		if errors.Is(err, errNotODM) && !found {
			a.logger.Debug("Not the software database of AIX", log.FilePath(file))
			continue
		}
		found = true
		if err != nil {
			a.logger.Warn("Unable to read the software database, AIX filesets are missing in the result",
				log.FilePath(file), log.Err(err))
			continue
		}

		for _, pkg := range pkgs {
			if pkg.Name == baseFileset && base == "" {
				base = pkg.Version
			}
		}
		if len(pkgs) > 0 {
			infos = append(infos, types.PackageInfo{
				FilePath: file,
				Packages: pkgs,
			})
		}
	}
	if !found {
		return nil, nil
	}

	if base != "" {
		release = base
	}
	return &analyzer.AnalysisResult{
		OS: types.OS{
			Family: types.AIX,
			Name:   release,
		},
		PackageInfos: infos,
	}, nil
}

// parseFilesets returns the filesets in a file of the ODM class "product". It has an object for the base
// level of a fileset and one for each update. Like lslpp, only the highest level is returned.
func parseFilesets(data []byte) (types.Packages, error) {
	class, err := parseODM(data)
	if err != nil {
		return nil, xerrors.Errorf("unable to parse ODM file: %w", err)
	}

	name, err := class.field("lpp_name", odmTypeChar)
	if err != nil {
		return nil, err
	}
	var fields [4]odmField
	for i, n := range []string{"ver", "rel", "mod", "fix"} {
		if fields[i], err = class.field(n, odmTypeShort); err != nil {
			return nil, err
		}
	}

	var names []string
	levels := make(map[string][]int)
	for _, object := range class.objects {
		n := name.str(object)
		if n == "" {
			continue
		}
		var level []int
		for _, f := range fields {
			level = append(level, f.short(object))
		}
		if installed, ok := levels[n]; !ok {
			names = append(names, n)
		} else if slices.Compare(level, installed) <= 0 {
			continue
		}
		levels[n] = level
	}

	var pkgs types.Packages
	for _, n := range names {
		l := levels[n]
		ver := fmt.Sprintf("%d.%d.%d.%d", l[0], l[1], l[2], l[3])
		pkgs = append(pkgs, types.Package{
			ID:      fmt.Sprintf("%s@%s", n, ver),
			Name:    n,
			Version: ver,
		})
	}
	return pkgs, nil
}

func (a *aixAnalyzer) Required(filePath string, _ os.FileInfo) bool {
	return slices.Contains(a.StaticPaths(), path.Clean(filePath))
}

func (a *aixAnalyzer) Type() analyzer.Type {
	return analyzer.TypeAIXFileset
}

func (a *aixAnalyzer) Version() int {
	return analyzerVersion
}

// StaticPaths returns a list of static file paths to analyze
func (a *aixAnalyzer) StaticPaths() []string {
	return append([]string{releaseFile}, databases...)
}
