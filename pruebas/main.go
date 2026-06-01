package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"log"

	"github.com/example/lluvia"
)

func main() {
	userPub, userPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		log.Fatalf("generate user key: %v", err)
	}
	_ = userPriv

	p2p := make([]byte, 64)
	if _, err := rand.Read(p2p); err != nil {
		log.Fatalf("read p2p random: %v", err)
	}
	nodePriv := lluvia.DeriveIdentityKey(p2p)
	nodePub := nodePriv.Public().(ed25519.PublicKey)

	message := []byte("Example payload data")
	toSign, sig, err := lluvia.ComposeAndSign(message, userPub, nodePriv)
	if err != nil {
		log.Fatalf("ComposeAndSign failed: %v", err)
	}

	ok, err := lluvia.Verify(toSign, sig, nodePub)
	if err != nil {
		log.Fatalf("Verify failed: %v", err)
	}

	fmt.Println("Signature valid:", ok)
	fmt.Printf("Payload length: %d\n", len(toSign))
	fmt.Printf("Signature length: %d\n", len(sig))
	fmt.Printf("User pub key len: %d\n", len(userPub))
}
