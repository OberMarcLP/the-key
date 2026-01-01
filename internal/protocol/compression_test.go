package protocol

import (
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"
)

func TestNewCompressor(t *testing.T) {
	comp, err := NewCompressor()
	if err != nil {
		t.Fatalf("Failed to create compressor: %v", err)
	}
	defer comp.Close()

	if comp.encoder == nil {
		t.Errorf("Encoder is nil")
	}

	if comp.decoder == nil {
		t.Errorf("Decoder is nil")
	}
}

func TestCompressDecompressMessage(t *testing.T) {
	comp, err := NewCompressor()
	if err != nil {
		t.Fatalf("Failed to create compressor: %v", err)
	}
	defer comp.Close()

	// Create a test message
	original := NewHeartbeatToGate("test-gate-id", 42, "test-rotation-id")
	original.Nonce = []byte("test-nonce-12345")

	// Compress
	compressed, err := comp.Compress(original)
	if err != nil {
		t.Fatalf("Failed to compress: %v", err)
	}

	// Should be smaller (or at least not much larger for small messages)
	t.Logf("Original size: ~%d bytes, Compressed: %d bytes",
		len(original.GateId)+len(original.CurrentRotationId)+len(original.Nonce),
		len(compressed))

	// Decompress
	restored := &HeartbeatToGate{}
	if err := comp.Decompress(compressed, restored); err != nil {
		t.Fatalf("Failed to decompress: %v", err)
	}

	// Verify
	if restored.GateId != original.GateId {
		t.Errorf("GateId mismatch after compression")
	}

	if restored.CurrentRotationEpoch != original.CurrentRotationEpoch {
		t.Errorf("RotationEpoch mismatch after compression")
	}

	if restored.CurrentRotationId != original.CurrentRotationId {
		t.Errorf("RotationId mismatch after compression")
	}

	if string(restored.Nonce) != string(original.Nonce) {
		t.Errorf("Nonce mismatch after compression")
	}
}

func TestCompressDecompressLargeMessage(t *testing.T) {
	comp, err := NewCompressor()
	if err != nil {
		t.Fatalf("Failed to create compressor: %v", err)
	}
	defer comp.Close()

	// Create a message with lots of repetitive data (should compress well)
	original := NewGateResponse(true, 42)

	// Add many similar status entries
	for i := 0; i < 100; i++ {
		original.WaysStatus[strings.Repeat("way-id-", 10)] = "running"
	}

	// Compress
	compressed, err := comp.Compress(original)
	if err != nil {
		t.Fatalf("Failed to compress: %v", err)
	}

	t.Logf("Large message - Compressed: %d bytes", len(compressed))

	// Decompress
	restored := &GateResponse{}
	if err := comp.Decompress(compressed, restored); err != nil {
		t.Fatalf("Failed to decompress: %v", err)
	}

	// Verify
	if len(restored.WaysStatus) != len(original.WaysStatus) {
		t.Errorf("WaysStatus count mismatch: got %d, expected %d",
			len(restored.WaysStatus), len(original.WaysStatus))
	}
}

func TestCompressBytes(t *testing.T) {
	comp, err := NewCompressor()
	if err != nil {
		t.Fatalf("Failed to create compressor: %v", err)
	}
	defer comp.Close()

	// Test with repetitive data (compresses well)
	original := []byte(strings.Repeat("test data ", 100))

	compressed, err := comp.CompressBytes(original)
	if err != nil {
		t.Fatalf("Failed to compress bytes: %v", err)
	}

	// Should compress significantly
	if len(compressed) >= len(original) {
		t.Logf("Warning: Compressed size (%d) >= original size (%d)",
			len(compressed), len(original))
	}

	// Decompress
	decompressed, err := comp.DecompressBytes(compressed)
	if err != nil {
		t.Fatalf("Failed to decompress bytes: %v", err)
	}

	// Verify
	if string(decompressed) != string(original) {
		t.Errorf("Decompressed data doesn't match original")
	}
}

func TestCompressionRatio(t *testing.T) {
	original := []byte(strings.Repeat("test ", 20))
	comp, _ := NewCompressor()
	defer comp.Close()

	compressed, _ := comp.CompressBytes(original)

	ratio := CompressionRatio(original, compressed)

	if ratio < 0 || ratio > 1.5 {
		t.Errorf("Unexpected compression ratio: %f", ratio)
	}

	t.Logf("Compression ratio: %.2f (%.1f%% of original size)", ratio, ratio*100)
}

func TestGetCompressionStats(t *testing.T) {
	original := []byte(strings.Repeat("test data ", 50))
	comp, _ := NewCompressor()
	defer comp.Close()

	compressed, _ := comp.CompressBytes(original)

	stats := GetCompressionStats(original, compressed)

	if stats.OriginalSize != len(original) {
		t.Errorf("OriginalSize mismatch")
	}

	if stats.CompressedSize != len(compressed) {
		t.Errorf("CompressedSize mismatch")
	}

	if stats.Ratio <= 0 {
		t.Errorf("Invalid ratio: %f", stats.Ratio)
	}

	if stats.Savings < 0 || stats.Savings > 100 {
		t.Errorf("Invalid savings percentage: %f", stats.Savings)
	}

	t.Logf("Compression stats: %d -> %d bytes (%.1f%% savings)",
		stats.OriginalSize, stats.CompressedSize, stats.Savings)
}

func TestCompressMessageConvenience(t *testing.T) {
	// Test convenience functions
	original := NewHeartbeatToGate("gate-123", 1, "rotation-456")

	compressed, err := CompressMessage(original)
	if err != nil {
		t.Fatalf("CompressMessage failed: %v", err)
	}

	restored := &HeartbeatToGate{}
	if err := DecompressMessage(compressed, restored); err != nil {
		t.Fatalf("DecompressMessage failed: %v", err)
	}

	if restored.GateId != original.GateId {
		t.Errorf("Convenience functions failed to preserve data")
	}
}

func TestCompressorLevels(t *testing.T) {
	data := []byte(strings.Repeat("test data for compression ", 100))

	levels := []zstd.EncoderLevel{
		zstd.SpeedFastest,
		zstd.SpeedDefault,
		zstd.SpeedBetterCompression,
		zstd.SpeedBestCompression,
	}

	for _, level := range levels {
		comp, err := NewCompressorWithLevel(level)
		if err != nil {
			t.Fatalf("Failed to create compressor with level %v: %v", level, err)
		}

		compressed, err := comp.CompressBytes(data)
		if err != nil {
			t.Fatalf("Failed to compress: %v", err)
		}

		stats := GetCompressionStats(data, compressed)
		t.Logf("Level %v: %d -> %d bytes (%.1f%% savings)",
			level, stats.OriginalSize, stats.CompressedSize, stats.Savings)

		comp.Close()
	}
}

func TestDecompressInvalidData(t *testing.T) {
	comp, _ := NewCompressor()
	defer comp.Close()

	// Try to decompress invalid data
	invalid := []byte("not compressed data")
	_, err := comp.DecompressBytes(invalid)

	if err == nil {
		t.Errorf("Should fail to decompress invalid data")
	}
}

// Benchmark tests
func BenchmarkCompressMessage(b *testing.B) {
	comp, _ := NewCompressor()
	defer comp.Close()

	msg := NewHeartbeatToGate("gate-123", 42, "rotation-456")
	msg.Nonce = make([]byte, 16)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		comp.Compress(msg)
	}
}

func BenchmarkDecompressMessage(b *testing.B) {
	comp, _ := NewCompressor()
	defer comp.Close()

	msg := NewHeartbeatToGate("gate-123", 42, "rotation-456")
	compressed, _ := comp.Compress(msg)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		restored := &HeartbeatToGate{}
		comp.Decompress(compressed, restored)
	}
}

func BenchmarkCompressBytes(b *testing.B) {
	comp, _ := NewCompressor()
	defer comp.Close()

	data := []byte(strings.Repeat("benchmark data ", 100))

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		comp.CompressBytes(data)
	}
}

func BenchmarkDecompressBytes(b *testing.B) {
	comp, _ := NewCompressor()
	defer comp.Close()

	data := []byte(strings.Repeat("benchmark data ", 100))
	compressed, _ := comp.CompressBytes(data)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		comp.DecompressBytes(compressed)
	}
}
