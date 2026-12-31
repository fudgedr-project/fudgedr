//go:build !release

package provision

import (
	"fmt"
	"io"
)

type disabledEmbeddedSource struct{}

func newPlatformEmbeddedSource() embeddedBinarySource { return disabledEmbeddedSource{} }

func (disabledEmbeddedSource) Has(string, string) bool { return false }

func (disabledEmbeddedSource) Open(tool, arch string) (io.ReadCloser, error) {
	return nil, fmt.Errorf("embedded %s linux/%s binary is unavailable in a build without the release tag", tool, arch)
}
