package protocol

import (
	"fmt"

	"github.com/klauspost/compress/zstd"
	"google.golang.org/protobuf/proto"
)

// Compressor handles compression and decompression of protobuf messages.
type Compressor struct {
	encoder *zstd.Encoder
	decoder *zstd.Decoder
	level   zstd.EncoderLevel
}

// NewCompressor creates a new compressor with default settings.
// Level 3 provides good balance between compression ratio and speed.
func NewCompressor() (*Compressor, error) {
	return NewCompressorWithLevel(zstd.SpeedDefault)
}

// NewCompressorWithLevel creates a new compressor with custom compression level.
// Available levels:
// - SpeedFastest: Fastest compression, lower ratio
// - SpeedDefault: Balanced (Level 3)
// - SpeedBetterCompression: Better ratio, slower
// - SpeedBestCompression: Best ratio, slowest
func NewCompressorWithLevel(level zstd.EncoderLevel) (*Compressor, error) {
	encoder, err := zstd.NewWriter(nil, zstd.WithEncoderLevel(level))
	if err != nil {
		return nil, fmt.Errorf("failed to create zstd encoder: %w", err)
	}

	decoder, err := zstd.NewReader(nil)
	if err != nil {
		encoder.Close()
		return nil, fmt.Errorf("failed to create zstd decoder: %w", err)
	}

	return &Compressor{
		encoder: encoder,
		decoder: decoder,
		level:   level,
	}, nil
}

// Compress serializes a protobuf message and compresses it with zstd.
// Returns compressed bytes ready for transmission.
func (c *Compressor) Compress(msg proto.Message) ([]byte, error) {
	// Marshal protobuf to bytes
	data, err := proto.Marshal(msg)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal protobuf: %w", err)
	}

	// Compress with zstd
	compressed := c.encoder.EncodeAll(data, make([]byte, 0, len(data)))

	return compressed, nil
}

// Decompress decompresses zstd data and deserializes into a protobuf message.
func (c *Compressor) Decompress(compressed []byte, msg proto.Message) error {
	// Decompress with zstd
	decompressed, err := c.decoder.DecodeAll(compressed, nil)
	if err != nil {
		return fmt.Errorf("failed to decompress zstd: %w", err)
	}

	// Unmarshal protobuf
	if err := proto.Unmarshal(decompressed, msg); err != nil {
		return fmt.Errorf("failed to unmarshal protobuf: %w", err)
	}

	return nil
}

// Close releases resources used by the compressor.
func (c *Compressor) Close() {
	if c.encoder != nil {
		c.encoder.Close()
	}
	if c.decoder != nil {
		c.decoder.Close()
	}
}

// CompressBytes compresses raw bytes with zstd.
// Useful for non-protobuf data.
func (c *Compressor) CompressBytes(data []byte) ([]byte, error) {
	compressed := c.encoder.EncodeAll(data, make([]byte, 0, len(data)))
	return compressed, nil
}

// DecompressBytes decompresses raw bytes with zstd.
func (c *Compressor) DecompressBytes(compressed []byte) ([]byte, error) {
	decompressed, err := c.decoder.DecodeAll(compressed, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to decompress: %w", err)
	}
	return decompressed, nil
}

// CompressionRatio calculates the compression ratio (compressed/original).
// Lower is better (e.g., 0.5 = 50% of original size).
func CompressionRatio(original, compressed []byte) float64 {
	if len(original) == 0 {
		return 0
	}
	return float64(len(compressed)) / float64(len(original))
}

// CompressionStats provides statistics about compression.
type CompressionStats struct {
	OriginalSize   int     // Size before compression (bytes)
	CompressedSize int     // Size after compression (bytes)
	Ratio          float64 // Compression ratio (compressed/original)
	Savings        float64 // Percentage saved (0-100)
}

// GetCompressionStats returns statistics about compression.
func GetCompressionStats(original, compressed []byte) CompressionStats {
	ratio := CompressionRatio(original, compressed)
	savings := (1 - ratio) * 100

	return CompressionStats{
		OriginalSize:   len(original),
		CompressedSize: len(compressed),
		Ratio:          ratio,
		Savings:        savings,
	}
}

// Global compressor instance (initialized on first use).
var defaultCompressor *Compressor

// CompressMessage is a convenience function using the default compressor.
func CompressMessage(msg proto.Message) ([]byte, error) {
	if defaultCompressor == nil {
		var err error
		defaultCompressor, err = NewCompressor()
		if err != nil {
			return nil, err
		}
	}
	return defaultCompressor.Compress(msg)
}

// DecompressMessage is a convenience function using the default compressor.
func DecompressMessage(compressed []byte, msg proto.Message) error {
	if defaultCompressor == nil {
		var err error
		defaultCompressor, err = NewCompressor()
		if err != nil {
			return err
		}
	}
	return defaultCompressor.Decompress(compressed, msg)
}
