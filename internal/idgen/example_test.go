package idgen_test

import (
	"fmt"

	"github.com/andrinjud/the-key/internal/idgen"
)

func ExampleGenerateGateID() {
	// Generate a new gate ID
	gateID := idgen.GenerateGateID()

	// Validate it
	if idgen.ValidateGateID(gateID) {
		fmt.Println("Valid gate ID generated")
	}

	// Output:
	// Valid gate ID generated
}

func ExampleGenerateWayID() {
	// Generate a new way ID
	wayID := idgen.GenerateWayID()

	// Validate it
	if idgen.ValidateWayID(wayID) {
		fmt.Println("Valid way ID generated")
	}

	// Output:
	// Valid way ID generated
}

func ExampleGenerateSessionToken() {
	// Generate a new session token
	token, err := idgen.GenerateSessionToken()
	if err != nil {
		panic(err)
	}

	// Token is 64 hex characters
	fmt.Printf("Token length: %d\n", len(token))

	// Validate it
	if idgen.ValidateSessionToken(token) {
		fmt.Println("Valid token")
	}

	// Output:
	// Token length: 64
	// Valid token
}
