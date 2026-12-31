package provision

import (
	"compress/gzip"
	"fmt"
	"io"
)

type embeddedBinarySource interface {
	Has(tool, arch string) bool
	Open(tool, arch string) (io.ReadCloser, error)
}

var embeddedBinaries embeddedBinarySource = newPlatformEmbeddedSource()

func embeddedAssetPath(tool, arch string) string {
	return "assets/" + tool + "-linux-" + arch + ".gz"
}

func readEmbeddedBinary(tool, arch string) ([]byte, error) {
	compressed, err := embeddedBinaries.Open(tool, arch)
	if err != nil {
		return nil, err
	}
	defer compressed.Close()
	reader, err := gzip.NewReader(compressed)
	if err != nil {
		return nil, fmt.Errorf("decompress embedded %s linux/%s binary: %w", tool, arch, err)
	}
	defer reader.Close()
	data, err := io.ReadAll(reader)
	if err != nil {
		return nil, fmt.Errorf("decompress embedded %s linux/%s binary: %w", tool, arch, err)
	}
	return data, nil
}
