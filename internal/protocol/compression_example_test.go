package protocol_test

import (
	"fmt"

	"github.com/andrinjud/the-key/internal/protocol"
)

func ExampleCompressor_Compress() {
	// Create compressor
	comp, err := protocol.NewCompressor()
	if err != nil {
		panic(err)
	}
	defer comp.Close()

	// Create a heartbeat message
	heartbeat := protocol.NewHeartbeatToGate("gate-123", 42, "rotation-456")

	// Compress it
	compressed, err := comp.Compress(heartbeat)
	if err != nil {
		panic(err)
	}

	fmt.Printf("Compressed size: %d bytes\n", len(compressed))
	// Output format will vary, but compression works
}

func ExampleCompressMessage() {
	// Convenience function for one-off compression
	heartbeat := protocol.NewHeartbeatToGate("gate-123", 42, "rotation-456")

	// Compress
	compressed, err := protocol.CompressMessage(heartbeat)
	if err != nil {
		panic(err)
	}

	// Decompress
	restored := &protocol.HeartbeatToGate{}
	if err := protocol.DecompressMessage(compressed, restored); err != nil {
		panic(err)
	}

	fmt.Printf("Gate ID: %s\n", restored.GateId)
	// Output:
	// Gate ID: gate-123
}

func ExampleGetCompressionStats() {
	comp, _ := protocol.NewCompressor()
	defer comp.Close()

	// Some data to compress
	original := []byte("test data test data test data")
	compressed, _ := comp.CompressBytes(original)

	// Get statistics
	stats := protocol.GetCompressionStats(original, compressed)

	fmt.Printf("Original: %d bytes\n", stats.OriginalSize)
	fmt.Printf("Compressed: %d bytes\n", stats.CompressedSize)
	fmt.Printf("Savings: %.1f%%\n", stats.Savings)
	// Output will show compression statistics
}
