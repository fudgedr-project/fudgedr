//go:build release

package provision

import (
	"embed"
	"io"
	"io/fs"
)

//go:embed assets/fudge-linux-amd64.gz assets/fudge-linux-arm64.gz assets/restic-linux-amd64.gz assets/restic-linux-arm64.gz
var embeddedAssets embed.FS

type releaseEmbeddedSource struct{}

func newPlatformEmbeddedSource() embeddedBinarySource { return releaseEmbeddedSource{} }

func (releaseEmbeddedSource) Has(tool, arch string) bool {
	_, err := fs.Stat(embeddedAssets, embeddedAssetPath(tool, arch))
	return err == nil
}

func (releaseEmbeddedSource) Open(tool, arch string) (io.ReadCloser, error) {
	return embeddedAssets.Open(embeddedAssetPath(tool, arch))
}
