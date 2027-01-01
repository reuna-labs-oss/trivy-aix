package jar

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/xerrors"

	"github.com/aquasecurity/trivy/pkg/dependency/parser/java/jar"
	"github.com/aquasecurity/trivy/pkg/fanal/analyzer"
	"github.com/aquasecurity/trivy/pkg/fanal/analyzer/language"
	"github.com/aquasecurity/trivy/pkg/fanal/types"
	"github.com/aquasecurity/trivy/pkg/javadb"
	"github.com/aquasecurity/trivy/pkg/parallel"
	xio "github.com/aquasecurity/trivy/pkg/x/io"
)

func init() {
	analyzer.RegisterPostAnalyzer(analyzer.TypeJar, newJavaLibraryAnalyzer)
}

const version = 3

var requiredExtensions = []string{
	".jar",
	".war",
	".ear",
	".par",
}

// javaLibraryAnalyzer analyzes jar/war/ear/par files
type javaLibraryAnalyzer struct {
	parallel                         int
	licenseClassifierConfidenceLevel float64
}

func newJavaLibraryAnalyzer(options analyzer.AnalyzerOptions) (analyzer.PostAnalyzer, error) {
	return &javaLibraryAnalyzer{
		parallel:                         options.Parallel,
		licenseClassifierConfidenceLevel: options.LicenseScannerOption.ClassifierConfidenceLevel,
	}, nil
}

func (a *javaLibraryAnalyzer) PostAnalyze(ctx context.Context, input analyzer.PostAnalysisInput) (*analyzer.AnalysisResult, error) {
	// TODO: think about the sonatype API and "--offline"
	client, err := javadb.NewClient()
	if err != nil {
		return nil, xerrors.Errorf("Unable to initialize the Java DB: %s", err)
	}
	defer func() { _ = client.Close() }()

	// Skip analyzing JAR files as the nil client means the Java DB was not downloaded successfully.
	if client == nil {
		return nil, nil
	}

	// Errors on a JAR file are only logged at the debug level, and the file is skipped.
	// If it is the Java DB that fails, e.g. because it is locked, it is not about the file,
	// and the result would lack packages without notice.
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	dbClient := &strictClient{
		Client: client,
		fail:   cancel,
	}

	// It will be called on each JAR file
	onFile := func(path string, info fs.FileInfo, r xio.ReadSeekerAt) (*types.Application, error) {
		p := jar.NewParser(dbClient, jar.WithSize(info.Size()), jar.WithFilePath(path),
			jar.WithChecksum(input.Options.FileChecksum),
			jar.WithLicenseClassifierConfidenceLevel(a.licenseClassifierConfidenceLevel))
		// The jar parser calculates a per-file digest for every (possibly nested)
		// artifact itself, so language.ParsePackage must not overwrite them with
		// the enclosing archive's digest.
		return language.ParsePackage(ctx, types.Jar, path, r, p, false)
	}

	var apps []types.Application
	onResult := func(app *types.Application) error {
		if app == nil {
			return nil
		}
		apps = append(apps, *app)
		return nil
	}

	err = parallel.WalkDir(ctx, input.FS, ".", a.parallel, onFile, onResult)
	if cause := context.Cause(ctx); cause != nil {
		return nil, xerrors.Errorf("unable to identify JAR files: %w", cause)
	}
	if err != nil {
		return nil, xerrors.Errorf("walk dir error: %w", err)
	}

	return &analyzer.AnalysisResult{
		Applications: apps,
	}, nil
}

func (a *javaLibraryAnalyzer) Required(filePath string, _ os.FileInfo) bool {
	ext := filepath.Ext(filePath)
	for _, required := range requiredExtensions {
		if strings.EqualFold(ext, required) {
			return true
		}
	}
	return false
}

func (a *javaLibraryAnalyzer) Type() analyzer.Type {
	return analyzer.TypeJar
}

func (a *javaLibraryAnalyzer) Version() int {
	return version
}

// strictClient reports failed queries to the Java DB, which are not the same as queries without a result.
type strictClient struct {
	jar.Client
	fail context.CancelCauseFunc
}

func (c *strictClient) Exists(groupID, artifactID string) (bool, error) {
	ok, err := c.Client.Exists(groupID, artifactID)
	return ok, c.check(err)
}

func (c *strictClient) SearchBySHA1(sha1 string) (jar.Properties, error) {
	props, err := c.Client.SearchBySHA1(sha1)
	return props, c.check(err)
}

func (c *strictClient) SearchByArtifactID(artifactID, version string) (string, error) {
	groupID, err := c.Client.SearchByArtifactID(artifactID, version)
	return groupID, c.check(err)
}

func (c *strictClient) check(err error) error {
	if err != nil && !errors.Is(err, jar.ArtifactNotFoundErr) {
		c.fail(xerrors.Errorf("Java DB error: %w", err))
	}
	return err
}
