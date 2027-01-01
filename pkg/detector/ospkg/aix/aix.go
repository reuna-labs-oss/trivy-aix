package aix

import (
	"context"

	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
	"github.com/aquasecurity/trivy/pkg/log"
	"github.com/aquasecurity/trivy/pkg/types"
)

// Scanner implements the AIX scanner. It only exists to have the packages listed:
// there is no source of advisories for AIX in the vulnerability DB.
// Users are told about it where the report is made, see pkg/scan.
type Scanner struct{}

// NewScanner is the factory method for Scanner
func NewScanner() *Scanner {
	return &Scanner{}
}

// Detect never finds anything.
func (s *Scanner) Detect(ctx context.Context, _ string, _ *ftypes.Repository, pkgs []ftypes.Package) ([]types.DetectedVulnerability, error) {
	log.DebugContext(ctx, "Not detecting vulnerabilities, there are no advisories", log.Int("pkg_num", len(pkgs)))
	return nil, nil
}

// IsSupportedVersion returns true, as Trivy has no information about the end of support of AIX.
func (s *Scanner) IsSupportedVersion(context.Context, ftypes.OSType, string) bool {
	return true
}
